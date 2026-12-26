#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Convert pinned NIST ACVP SHA-3, SHAKE and ML-DSA sigVer files to records.

The input directory holds <algorithm>-prompt.json and
<algorithm>-expectedResults.json for every algorithm named in SOURCES, taken
from usnistgov/ACVP-Server at COMMIT. Every file must match its digest.
"""

import argparse
import json
from pathlib import Path

from acvp_results import answers, text
from update_vector_manifests import digest

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "3adf0837732eab0f801b387692b2db2166687208"
# Keyed by <ACVP-Server directory name>-<file name>.
SOURCES = {
    "SHA3-256-2.0-prompt.json":
        "1dd47c747b93dfdef583d62074a2097f207753d94969766a84ce3e917a1e1446",
    "SHA3-256-2.0-expectedResults.json":
        "f3d600d1cd031bb339f8d32ff94e19a6ab5f4e82d3f6115e564ebbf521d22e70",
    "SHA3-512-2.0-prompt.json":
        "670801995987d9f80ec2a124477020242bbfee51d02d799b60fd05fc9147c2df",
    "SHA3-512-2.0-expectedResults.json":
        "a6bd247f6d0b45b0c41c11d6284fe8ac833c2bcfc8c9375361ee8493c2b56d82",
    "SHAKE-128-FIPS202-prompt.json":
        "afebc2a6b0366ff77d87d6824af64c5ff44a7dc50300af3e0fed417d85eedaa1",
    "SHAKE-128-FIPS202-expectedResults.json":
        "aa71446ad7a6f700b1f47a585d49b49ffbdca476c18a0f9a2dd37dbceeae1e9d",
    "SHAKE-256-FIPS202-prompt.json":
        "b9d6e0e74cbfe485e7f3c0ccec98d21f3e68216678b1486d0ac49e821310d662",
    "SHAKE-256-FIPS202-expectedResults.json":
        "7a346ad391c2e945d099eb8ad8fbb3d9d7f9526a3a2d094927c0055df8c0e068",
    "acvp-prompt.json":
        "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb",
    "acvp-expectedResults.json":
        "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013",
}


def load(directory, name):
    """Parse one downloaded file after checking its digest."""
    if digest(directory / name) != SOURCES[name]:
        raise SystemExit(f"{name}: unexpected SHA-256")
    return json.loads((directory / name).read_bytes())


def joined(directory, algorithm):
    """Yield (group, case, expected result) for one ACVP algorithm."""
    prompt = load(directory, f"{algorithm}-prompt.json")
    results = answers(load(directory, f"{algorithm}-expectedResults.json"))
    for group in prompt["testGroups"]:
        for case in group["tests"]:
            yield group, case, results[(group["tgId"], case["tcId"])]


def field(value):
    """A hex string of an ACVP file as a record field."""
    return text(bytes.fromhex(value))


def keccak_rows(directory):
    """Byte-aligned functional tests: algorithm, message, output, case ID."""
    for name, algorithm in (("sha3-256", "SHA3-256-2.0"), ("sha3-512", "SHA3-512-2.0"),
                            ("shake128", "SHAKE-128-FIPS202"), ("shake256", "SHAKE-256-FIPS202")):
        for group, case, result in joined(directory, algorithm):
            if group["testType"] != "AFT" or case["len"] % 8 or case.get("outLen", 8) % 8:
                continue
            message = case["msg"] if case["len"] else ""
            yield (name, field(message), field(result["md"]), str(case["tcId"]))


def write(path, rows):
    """Write rows as space-separated lines."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(" ".join(row) + "\n" for row in rows), encoding="ascii")


def mldsa_rows(directory):
    """External pure groups in the format of tests/support/signature_vectors.h."""
    for group, case, result in joined(directory, "acvp"):
        if group.get("signatureInterface") != "external" or group.get("preHash") != "pure":
            continue
        yield (group["parameterSet"].lower(), field(case["pk"]), field(case["message"]),
               field(case["signature"]), field(case["context"]),
               "valid" if result["testPassed"] else "invalid", str(case["tcId"]))


def main():
    """Convert the files in the directory named on the command line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory holding the downloaded files")
    args = parser.parse_args()
    write(ROOT / "tests/vectors/keccak/fips202.vectors", keccak_rows(args.directory))
    write(ROOT / "tests/vectors/ml_dsa/sigver.vectors", mldsa_rows(args.directory))


if __name__ == "__main__":
    main()
