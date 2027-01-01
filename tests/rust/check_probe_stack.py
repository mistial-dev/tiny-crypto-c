# SPDX-License-Identifier: GPL-2.0-or-later
"""Run embedded Rust known answers and check their observed stack use."""

import argparse
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[2]
HARNESS = Path(__file__).resolve().with_name("stack")
ARM_TARGET = "thumbv7em-none-eabihf"
RV32_TARGET = "riscv32imac-unknown-none-elf"

# Leave room for compiler changes while catching large increases.
P256_VERIFY = ("p256-verify", "p256-ecdsa-verify-prehashed", 1920)
PROBES = (
    ("aes128", "aes128-block-encrypt", 896),
    ("gcm-mixed", "aes128-gcm-seal,aes256-gcm-open", 1216),
    ("kbkdf-counter", "kbkdf-hmac-sha256-counter,kbkdf-fixed-input", 1088),
    ("hmac-drbg", "drbg-hmac-sha256", 2240),
    ("ctr-drbg", "drbg-ctr-aes128-no-df", 1728),
    P256_VERIFY,
    ("rsa-public", "rsa2048-raw-public,footgun-rsa-raw", 4608),
    ("rsa-v15-prepared", "rsa2048-pkcs1v15-verify-prepared-sha256", 4480),
    ("rsa-private", "rsa2048-raw-private,footgun-rsa-raw", 5376),
)


def check_probe(target_dir, name, features, limit, rv32=False):
    obj = target_dir / "start.o"
    symbol = f"tc_{name.replace('-', '_')}_probe"
    if rv32:
        target = RV32_TARGET
        compiler = os.environ.get("CC_riscv32imac_unknown_none_elf", "riscv32-pico-elf-gcc")
        compiler_flags = ["-march=rv32imac_zicsr", "-mabi=ilp32"]
        startup, linker = "rv32.S", "virt.ld"
        emulator = ["qemu-system-riscv32", "-M", "virt", "-cpu", "rv32", "-smp", "1", "-m", "32M",
                    "-serial", "stdio", "-bios", "none"]
    else:
        target = ARM_TARGET
        compiler = "arm-none-eabi-gcc"
        compiler_flags = ["-mcpu=cortex-m4", "-mthumb"]
        startup, linker = "start.S", "mps2.ld"
        emulator = ["qemu-system-arm", "-M", "mps2-an386", "-serial", "none",
                    "-semihosting-config", "enable=on,target=native"]
    subprocess.run(
        [compiler, "-c", *compiler_flags, f"-DTC_PROBE={symbol}", HARNESS / startup, "-o", obj],
        check=True,
    )
    example = f"{name}-link"
    subprocess.run(
        ["cargo", "rustc", "--locked", "-p", "tiny-crypto-rust", "--release", "--target", target,
         "--features", features, "--example", example, "--",
         "-C", f"link-arg=-T{HARNESS / linker}", "-C", f"link-arg={obj}"],
        check=True, cwd=ROOT, env={**os.environ, "CARGO_TARGET_DIR": str(target_dir)},
    )
    image = target_dir / target / "release" / "examples" / example
    result = subprocess.run(
        [*emulator, "-nic", "none", "-display", "none", "-monitor", "none", "-kernel", image],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15,
    )
    if result.returncode:
        states = {1: "known answer failed", 2: "no stack writes observed", 3: "CPU fault"}
        reason = states.get(result.returncode, f"QEMU exited with {result.returncode}")
        raise SystemExit(f"{example}: {reason}\n{result.stdout}")
    depths = re.findall(r"^([0-9a-f]{4})$", result.stdout, re.MULTILINE)
    if len(depths) != 1:
        raise SystemExit(f"{example}: expected one stack measurement\n{result.stdout}")
    used = int(depths[0], 16)
    if used > limit:
        raise SystemExit(f"{example}: observed {used} stack bytes, limit {limit}")
    print(f"{example}: observed {used} stack bytes (limit {limit})", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rv32", action="store_true", help="run Hazard3-target AES-128 and ECDSA probes in QEMU virt")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="tc-probe-stack-") as directory:
        if args.rv32:
            check_probe(Path(directory), "aes128", "aes128-block-encrypt", 912, rv32=True)
            check_probe(Path(directory), *P256_VERIFY, rv32=True)
        else:
            for name, features, limit in PROBES:
                check_probe(Path(directory), name, features, limit)


if __name__ == "__main__":
    main()
