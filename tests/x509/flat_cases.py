# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Write the profile and anchor cases of the X.509 regression set as tab-separated lines.

The C++ and Rust host clients have no JSON reader. Each line holds: issue,
exception bits, clock skew, evaluation time (YYYYMMDDhhmmss), expected path
result, target, anchors, candidates and case name. Certificates are hex, lists
are comma separated and an empty list is "-".
"""
import argparse
import base64
from datetime import datetime
import json
from pathlib import Path

ISSUES = (99, 100, 101)
CASES = Path(__file__).resolve().parents[1] / "vectors/x509/regression/cases.json"


def anchor_cases(cases=CASES):
    """Return the recorded cases of ISSUES with decoded certificates and settings."""
    selected = []
    for case in json.loads(Path(cases).read_text())["cases"]:
        if case["issue"] not in ISSUES:
            continue
        settings = dict(case.get("settings") or {})
        flags = int(settings.pop("TC_X509_FLAGS", 0))
        skew = int(settings.pop("TC_X509_SKEW", 0))
        # A new setting or a CRL needs support in every client that reads these.
        if settings or case["crls"] or case["path"] not in ("valid", "invalid"):
            raise ValueError("unsupported anchor case: " + case["name"])
        decode = lambda values: [base64.b64decode(value, validate=True) for value in values]
        selected.append({**case, "flags": flags, "skew": skew,
                         "at": datetime.fromisoformat(case["at"]),
                         "target": decode([case["target"]])[0],
                         "anchors": decode(case["anchors"]),
                         "candidates": decode(case["candidates"])})
    if {case["issue"] for case in selected} != set(ISSUES):
        raise ValueError("missing exception regression cases")
    return selected


def lines(cases=CASES):
    """Format the anchor cases, one line each."""
    join = lambda values: ",".join(value.hex() for value in values) or "-"
    return "".join(
        "\t".join((str(case["issue"]), str(case["flags"]), str(case["skew"]),
                   case["at"].strftime("%Y%m%d%H%M%S"), case["path"], case["target"].hex(),
                   join(case["anchors"]), join(case["candidates"]), case["name"])) + "\n"
        for case in anchor_cases(cases))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(lines())


if __name__ == "__main__":
    main()
