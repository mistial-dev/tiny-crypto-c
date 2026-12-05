# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run NIST ACVP-AES-CTR-1.0 vectors across 128-, 192-, and 256-bit AES readers."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from munit_runner import run_reader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--reader", action="append", required=True, metavar="BITS:PATH")
    args = parser.parse_args()
    readers = {int(pair.split(":", 1)[0]): Path(pair.split(":", 1)[1]) for pair in args.reader}
    if set(readers) != {128, 192, 256}:
        raise AssertionError("Expected 128, 192, and 256-bit AES-CTR readers")
    prompt = json.loads((args.vectors / "prompt.json").read_text())
    expected = json.loads((args.vectors / "expectedResults.json").read_text())
    answers = {(g["tgId"], t["tcId"]): t for g in expected["testGroups"] for t in g["tests"]}
    by_bits = {128: [], 192: [], 256: []}
    for group in prompt["testGroups"]:
        if group["testType"] != "AFT":
            continue
        bits = group["keyLen"]
        direction = group["direction"]
        for test in group["tests"]:
            if test.get("payloadLen", 0) % 8 != 0:
                continue
            ans = answers[(group["tgId"], test["tcId"])]
            iv = test.get("iv") or ans["iv"]
            inp = test["pt"] if direction == "encrypt" else test["ct"]
            out = ans["ct"] if direction == "encrypt" else ans["pt"]
            by_bits[bits].append(
                f"{group['tgId']}:{test['tcId']} {test['key']} {iv} "
                f"{inp or '-'} {out or '-'}")
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-acvp-ctr-") as td:
        for bits, reader in sorted(readers.items()):
            if len(by_bits[bits]) < 10:
                raise AssertionError(f"Incomplete ACVP AES-{bits}-CTR vectors: {len(by_bits[bits])}")
            fixture = Path(td) / f"ctr_{bits}.txt"
            fixture.write_text("\n".join(by_bits[bits]) + "\n", encoding="ascii")
            run_reader([reader, "--vectors", fixture])
    print("Checked NIST ACVP-AES-CTR-1.0:",
          ", ".join(f"AES-{b}={len(by_bits[b])}" for b in (128, 192, 256)))


if __name__ == "__main__":
    main()
