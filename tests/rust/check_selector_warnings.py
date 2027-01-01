# SPDX-License-Identifier: GPL-2.0-or-later
"""Check that each Rust selector builds the safe crate without warnings.

A selector that needs companions is rejected by the sys build script and
counts as checked. Every other error or warning fails the run.
"""

import argparse
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib


ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("selectors", nargs="*", help="check only these selectors")
    args = parser.parse_args()
    registry = tomllib.loads((ROOT / "bindings/rust/sys/capabilities.toml").read_text())
    failed = []
    with TemporaryDirectory(prefix="tc-selector-warnings-") as directory:
        profile = Path(directory) / "profile.toml"
        environment = {
            **os.environ,
            "TINY_CRYPTO_CONFIG": str(profile),
            "RUSTFLAGS": "-D warnings",
        }
        for selector in args.selectors or registry["capabilities"]:
            profile.write_text(f'schema = 1\nselect = ["{selector}"]\n')
            result = subprocess.run(
                ["cargo", "check", "--locked", "-p", "tiny-crypto-rust", "--message-format=short"],
                cwd=ROOT, env=environment, stderr=subprocess.PIPE, text=True,
            )
            if result.returncode and "failed to run custom build command" not in result.stderr:
                print(f"{selector}:\n{result.stderr}", file=sys.stderr)
                failed.append(selector)
    if failed:
        raise SystemExit(f"selectors with errors or warnings: {', '.join(failed)}")


if __name__ == "__main__":
    main()
