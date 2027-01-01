# SPDX-License-Identifier: GPL-2.0-or-later
"""Every public constant of a full build appears in the raw Rust bindings."""

import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def build_output():
    """Build the raw crate with every feature and return its OUT_DIR."""
    command = ["cargo", "build", "--locked", "--package", "tiny-crypto-c-sys",
               "--features", "full", "--message-format=json"]
    result = subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True,
                            env=dict(os.environ))
    for line in result.stdout.splitlines():
        message = json.loads(line)
        if message.get("reason") == "build-script-executed" and "tiny-crypto-c-sys" in message["package_id"]:
            return Path(message["out_dir"])
    raise SystemExit("Cargo reported no build output for tiny-crypto-c-sys")


def missing(out):
    bound = set(re.findall(r"pub const (\w+)\s*:", (out / "bindings.rs").read_text()))
    absent = set()
    for header in (out / "include/tiny_crypto").glob("*.h"):
        text = re.sub(r"/\*.*?\*/", "", header.read_text(), flags=re.S).replace("\\\n", " ")
        undefined = set(re.findall(r"(?m)^\s*#\s*undef\s+(TC_\w+)", text))
        # Object-like macros with a value. Include guards have none.
        macros = set(re.findall(r"(?m)^\s*#\s*define\s+(TC_\w+)[ \t]+\S", text))
        absent |= macros - undefined - bound
        for body in re.findall(r"\benum\b[^{;]*\{(.*?)\}", text, flags=re.S):
            for name in re.findall(r"(?:^|,)\s*(TC_\w+)", body):
                # bindgen prefixes named enum constants with their type.
                if not any(entry == name or entry.endswith("_" + name) for entry in bound):
                    absent.add(name)
    return sorted(absent)


def main():
    absent = missing(build_output())
    if absent:
        raise SystemExit("Missing from the raw bindings: " + ", ".join(absent))
    print("Public constants are bound")


if __name__ == "__main__":
    main()
