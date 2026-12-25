# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Replay the CMS signer rule vectors through the example command."""
import argparse
from pathlib import Path
import subprocess

TIME = "20260601000000"
# RFC 8550 section 4.4.2, RFC 5035 section 3 and RFC 6211 section 3.1.
CASES = {
    "signing": "valid",
    "key-agreement": "invalid",
    "bound": "valid",
    "certificate-mismatch": "invalid",
    "algorithm-mismatch": "invalid",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--command", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    args = parser.parse_args()
    found = {path.stem for path in args.corpus.glob("*.p7s")}
    if found != set(CASES):
        raise AssertionError(f"Signer rule files differ from the cases: {sorted(found ^ set(CASES))}")
    # The command takes a root and an issuer. The root issued these signers.
    trust = [args.corpus / name for name in ("root.cer", "root.cer", "root.crl", "root.crl")]
    for name, expected in CASES.items():
        result = subprocess.run([args.command, args.corpus / f"{name}.p7s", *trust, TIME],
                                capture_output=True, text=True, timeout=60)
        outcome = result.returncode, result.stdout.strip()
        if outcome != (0 if expected == "valid" else 1, expected):
            raise AssertionError(f"{name}: {outcome}, expected {expected}\n{result.stderr}")
    print(f"Checked {len(CASES)} CMS signer rule vectors")


if __name__ == "__main__":
    main()
