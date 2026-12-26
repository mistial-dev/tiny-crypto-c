# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Replay the path and revocation cases kept for reported defects.

tools/generate_x509_regression_vectors.py writes the cases. Every case runs
before the test fails, so one result does not hide another.
"""
import argparse
import base64
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from path_corpus import CaseFailure, run_values

GROUPS = (("TC_X509_CANDIDATE", "candidates"), ("TC_X509_ANCHOR", "anchors"),
          ("TC_X509_CRL", "crls"))


def run_case(reader, case):
    values = [("TC_X509_TARGET", base64.b64decode(case["target"], validate=True))]
    for prefix, group in GROUPS:
        values += [(f"{prefix}_{index}", base64.b64decode(value, validate=True))
                   for index, value in enumerate(case[group])]
    run_values(reader, values, (case["path"], case.get("revocation")), case["at"],
               case.get("settings"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", required=True)
    parser.add_argument("--cases", required=True, type=Path)
    parser.add_argument("--issue", type=int, help="run the cases of one issue")
    parser.add_argument("--ml-dsa", action="store_true",
                        help="the reader verifies ML-DSA: run the cases that need it")
    args = parser.parse_args()
    cases = [case for case in json.loads(args.cases.read_text())["cases"]
             if args.issue in (None, case["issue"])
             and case.get("feature") == ("ml-dsa" if args.ml_dsa else None)]
    if not cases:
        raise SystemExit("No regression cases selected")

    def failure(case):
        try:
            run_case(args.reader, case)
        except CaseFailure as error:
            detail = next((line for line in str(error).splitlines() if "assertion failed" in line),
                          str(error))
            return f"#{case['issue']} {case['name']}: {detail}"
        return None

    # Each case is its own reader process, so threads are enough.
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
        failures = [text for text in pool.map(failure, cases) if text]
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"{len(cases)} X.509 regression cases passed")


if __name__ == "__main__":
    main()
