# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check frozen algorithm and malformed DER certificate fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generate_x509_vectors import cert_parts, tbs_index

def check_fixture_shape(stem, data):
    if stem == "version_v255":
        _, tbs, _, _ = cert_parts(data)
        if tbs[0][0].value != b"\x00\xff":
            raise AssertionError("version_v255 must encode the positive integer 255")
    if stem == "ext_key_usage_no_bits_set":
        _, tbs, _, _ = cert_parts(data)
        extensions = tbs[tbs_index(tbs)["extensions"]][0].children
        usage = [extension.children[-1].value for extension in extensions
                 if extension[0].value == bytes.fromhex("551d0f")]
        if usage != [b"\x03\x01\x00"]:
            raise AssertionError("The fixture must have one keyUsage with an empty BIT STRING")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    args = parser.parse_args()
    entries = json.loads((args.corpus / "manifest.json").read_text())["entries"]
    checked = set()
    failures = []
    for entry in entries:
        path = args.corpus / entry["file"]
        if entry["kind"] != "cert" or path.suffix != ".der" or path.parent.name not in ("malformed", "algorithms"):
            continue
        data = path.read_bytes()
        if path in checked or len(data) != entry["size"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise AssertionError(f"Changed fixture: {path}")
        check_fixture_shape(path.stem, data)
        output = subprocess.check_output([str(args.reader), "-"], input=data).decode()
        fields = dict(line.split("=", 1) for line in output.splitlines())
        parsed = fields["result"] == "0"
        expected = entry["tiny_crypto_parse"]
        if type(expected) is not bool:
            raise AssertionError(f"Missing boolean parse expectation: {path}")
        if parsed != expected:
            failures.append(f"{path.name}: result {fields['result']}; {entry['reason']}")
        checked.add(path)
    fixtures = set(args.corpus.glob("algorithms/*.der")) | set(args.corpus.glob("malformed/*.der"))
    if checked != fixtures or len(checked) < 100:
        raise AssertionError("Incomplete malformed certificate corpus")
    if failures:
        raise AssertionError("\n".join(failures))
    print(f"Checked {len(checked)} frozen algorithm and malformed DER certificates")


if __name__ == "__main__":
    main()
