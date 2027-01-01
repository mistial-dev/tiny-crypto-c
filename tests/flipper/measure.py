# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run preset known answers and check linked Cortex-M4 flash and GCC frame budgets."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_sources import FLAGS, ROOT


SELECT = [sys.executable, str(ROOT / "tools/select_sources.py")]
PROBE = ROOT / "ports/flipper/template"
# Bytes of linked flash, static RAM, largest frame and sum of reported frames.
# See docs/flipper-resources.md for coverage and interpretation.
LIMITS = {
    "none": (192, 4, 48, 128),
    "sha256-hmac": (3520, 4, 256, 2688),
    "sha512-hmac": (4864, 4, 432, 3712),
    "hkdf-sha256": (3584, 4, 408, 1984),
    "pbkdf2-sha512": (4800, 4, 656, 2304),
    "chacha20": (1344, 4, 304, 576),
    "salsa20": (1344, 4, 304, 608),
    "blake2": (3136, 4, 392, 1088),
    "aes128-cbc": (2368, 4, 336, 928),
    "aes128-ecb": (1728, 4, 304, 704),
    "sha1-hmac": (3392, 4, 224, 2496),
    "aes128-cmac": (2560, 4, 304, 2240),
    "3des-cbc": (3072, 4, 432, 1152),
    "p256-verify": (4608, 4, 1216, 2048),
    "desfire": (7680, 4, 576, 3328),
}
# Test variants of shipped presets. Keep their budgets separate from the defaults.
# Each row contains scalar and wide fast AES limits, in that order.
FAST_LIMITS = {
    "aes128-ecb": ((2048, 4, 304, 640), (2560, 4, 304, 608)),
    "aes128-decrypt": ((1664, 4, 256, 512), (1920, 4, 256, 480)),
    "aes128-cbc": ((2688, 4, 336, 848), (3200, 4, 336, 800)),
    "aes128-cmac": ((2624, 4, 304, 2176), (2752, 4, 304, 2176)),
    "desfire": ((8064, 4, 576, 3328), (8576, 4, 576, 3328)),
}
METRICS = ("flash", "static RAM", "largest frame", "frame sum")


def run(command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def stack_frames(objects):
    for obj in objects:
        for line in obj.with_suffix(".su").read_text().splitlines():
            location, size, kind = line.split("\t")
            if kind not in ("static", "dynamic,bounded"):
                raise SystemExit(f"{location}: unbounded frame ({kind})")
            yield int(size), location.rsplit(":", 1)[-1]


def stack_usage(objects):
    frames = list(stack_frames(objects))
    if not any(name == "main" for _, name in frames):
        raise SystemExit("missing probe frame in GCC stack reports")
    return max(frames), sum(size for size, _ in frames)


def measure(name, build, cc, size, host, wide=None):
    decrypt = name == "aes128-decrypt"
    preset = "aes128-ecb" if decrypt else name
    command = [*SELECT, "--preset", preset, "--output-dir", build]
    if wide is not None:
        command.extend(["--define", "TC_AES_SBOX_MODE=fast", "--define", f"TC_AES_WIDE_OPS={wide}"])
    if decrypt:
        command.extend(["--define", "TC_AES_ENABLE_ECB=OFF", "--define", "TC_AES_ENABLE_ECB_ENCRYPT=OFF"])
    run(command)
    manifest = json.loads((build / "manifest.json").read_text())
    if manifest["preset"] != preset:
        raise SystemExit(f"{name}: unexpected generated preset")
    if wide is not None:
        defines = manifest["defines"]
        if defines["TC_AES_SBOX_MODE"] != 3 or defines["TC_AES_WIDE_OPS"] != wide:
            raise SystemExit(f"{name}: unexpected fast AES configuration")
    options = ["-I", build, "-I", PROBE]
    # The SCons manifest escapes quotes for shell use. GCC receives argv directly.
    for key, value in manifest["cdefines"]:
        options.append(f"-D{key}=" + value.replace(r'\"', '"'))
    if decrypt:
        entry = ROOT / "tests/flipper/aes_decrypt.c"
    else:
        entry = build / "entry.c"
        entry.write_text('#include "tc_probe.h"\nint main(void) { return tc_probe() != TC_OK; }\n')
    sources = [*manifest["sources"], entry]

    # A failed known answer invalidates the corresponding resource measurement.
    exe = build / "probe"
    run([host, "-std=c99", "-Os", "-Isrc", *options, *sources, "-o", exe])
    run([exe])

    objects = []
    for index, source in enumerate(sources):
        obj = build / f"{index}-{Path(source).stem}.o"
        run([cc, *FLAGS, "-fstack-usage", *options, "-c", source, "-o", obj])
        objects.append(obj)
    elf = build / "probe.elf"
    run([cc, *FLAGS, "-nostdlib", "-Wl,--gc-sections,-e,main", *objects,
         "-Wl,--start-group", "-lc_nano", "-lgcc", "-Wl,--end-group", "-o", elf])
    row = run([size, "--format=berkeley", elf]).splitlines()[-1]
    text, data, bss = map(int, row.split()[:3])
    if text <= 0:
        raise SystemExit(f"{name}: empty linked probe")
    (peak, function), total = stack_usage(objects)
    return (text + data, data + bss, peak, total), function


def cases():
    for name, limits in LIMITS.items():
        yield name, (name, None, limits)
    for name, variants in FAST_LIMITS.items():
        for wide, limits in enumerate(variants):
            suffix = "wide" if wide else "scalar"
            yield f"{name}-fast-{suffix}", (name, wide, limits)


def main():
    profiles = dict(cases())
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-j", type=int, default=2, help="parallel preset builds")
    parser.add_argument("--cc", default="arm-none-eabi-gcc", help="Arm GCC executable")
    parser.add_argument("--host-cc", default="cc")
    parser.add_argument("--preset", choices=profiles, help="check one preset (default: all)")
    parser.add_argument("--output-dir", type=Path, help="keep ELF files and stack reports")
    args = parser.parse_args()
    if args.j < 1:
        parser.error("-j must be positive")
    cc = shutil.which(args.cc)
    if not cc or not cc.endswith("gcc"):
        parser.error(f"expected Arm GCC, got {args.cc}")
    if run([cc, "-dumpmachine"]) != "arm-none-eabi":
        parser.error(f"{cc} is not an arm-none-eabi compiler")
    size = cc[:-3] + "size"
    print(f"{run([cc, '--version']).splitlines()[0]}, Cortex-M4 -Os", flush=True)
    presets = set(run([*SELECT, "--list-presets"]).splitlines())
    if presets != set(LIMITS):
        parser.error(f"preset and budget mismatch: {sorted(presets ^ set(LIMITS))}")
    print("preset                     flash   RAM   frame   sum   largest frame owner")
    failures = []
    with tempfile.TemporaryDirectory() as temporary, ThreadPoolExecutor(args.j) as pool:
        base = (args.output_dir or Path(temporary)).resolve()
        builds = {}
        for name, (preset, wide, _) in profiles.items():
            if not args.preset or name == args.preset:
                builds[name] = pool.submit(measure, preset, base / name, cc, size, args.host_cc, wide)
        for name, build in builds.items():
            values, function = build.result()
            print(f"{name:<26} {values[0]:5} {values[1]:5} {values[2]:5} {values[3]:5}   {function}",
                  flush=True)
            for label, actual, limit in zip(METRICS, values, profiles[name][2]):
                if actual > limit:
                    failures.append(f"{name}: {label} {actual} exceeds {limit} bytes")
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
