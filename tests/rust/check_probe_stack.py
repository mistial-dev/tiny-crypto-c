# SPDX-License-Identifier: GPL-2.0-or-later
"""Run embedded Rust known answers and check their observed stack use."""

import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[2]
HARNESS = Path(__file__).resolve().with_name("stack")
TARGET = "thumbv7em-none-eabihf"

# Leave room for compiler changes while catching large increases.
PROBES = (
    ("aes128", "aes128-block-encrypt", 896),
    ("gcm-mixed", "aes128-gcm-seal,aes256-gcm-open", 1216),
    ("kbkdf-counter", "kbkdf-hmac-sha256-counter,kbkdf-fixed-input", 1088),
    ("hmac-drbg", "drbg-hmac-sha256", 2240),
    ("ctr-drbg", "drbg-ctr-aes128-no-df", 1728),
    ("rsa-public", "rsa2048-raw-public", 4608),
    ("rsa-v15-prepared", "rsa2048-pkcs1v15-verify-prepared-sha256", 4480),
    ("rsa-private", "rsa2048-raw-private", 5376),
)


def check_probe(target_dir, name, features, limit):
    obj = target_dir / "start.o"
    symbol = f"tc_{name.replace('-', '_')}_probe"
    subprocess.run(
        ["arm-none-eabi-gcc", "-c", "-mcpu=cortex-m4", "-mthumb", f"-DTC_PROBE={symbol}",
         HARNESS / "start.S", "-o", obj],
        check=True,
    )
    example = f"{name}-link"
    subprocess.run(
        ["cargo", "rustc", "--locked", "-p", "tiny-crypto-rust", "--release", "--target", TARGET,
         "--features", features, "--example", example, "--",
         "-C", f"link-arg=-T{HARNESS / 'mps2.ld'}", "-C", f"link-arg={obj}"],
        check=True, cwd=ROOT, env={**os.environ, "CARGO_TARGET_DIR": str(target_dir)},
    )
    image = target_dir / TARGET / "release" / "examples" / example
    result = subprocess.run(
        ["qemu-system-arm", "-M", "mps2-an386", "-nic", "none", "-display", "none", "-serial", "none",
         "-monitor", "none", "-semihosting-config", "enable=on,target=native", "-kernel", image],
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
    with TemporaryDirectory(prefix="tc-probe-stack-") as directory:
        for name, features, limit in PROBES:
            check_probe(Path(directory), name, features, limit)


if __name__ == "__main__":
    main()
