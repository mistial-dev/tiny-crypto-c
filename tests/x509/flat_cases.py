# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Write the exception and depth cases of the X.509 regression set as
tab-separated lines.

The C++ and Rust host clients have no JSON reader. Each line holds: issue,
exception bits, clock skew, evaluation time (YYYYMMDDhhmmss), path building
result (valid, invalid, limit or "-" to leave path building out), certificate
validation result (valid, invalid or "-"), target, anchors, candidates, maximum
depth, maximum path certificates, CRLs and case name. Certificates and CRLs are
hex, lists are comma separated, and "-" is an empty list or an unset limit.
"""
import argparse
import base64
from datetime import datetime
import json
from pathlib import Path

# 99 to 101 are the profile and anchor exceptions, 103 the depth limit, 111 the
# Baseline Requirements profile and 118 the weak key and SHA-1 exceptions.
ISSUES = (99, 100, 101, 103, 111, 118)
BASELINE_REQUIREMENTS = 16384  # TC_X509_PATH_BASELINE_REQUIREMENTS
CASES = Path(__file__).resolve().parents[1] / "vectors/x509/regression/cases.json"


def replay_cases(cases=CASES):
    """Return the recorded cases of ISSUES with decoded certificates and settings.

    "build" and "validate" hold the expected result of path building and of
    certificate validation, or None where that operation cannot run the case:
    path building takes no CRLs, and certificate validation takes no clock skew
    or certificate limit and requires revocation evidence for a CRL case."""
    selected = []
    for case in json.loads(Path(cases).read_text())["cases"]:
        # The CRL cases of issue 111 combine the path profile with revocation,
        # which these clients cannot do. The native reader replays them.
        if case["issue"] not in ISSUES or (case["issue"] == 111 and case["crls"]):
            continue
        settings = dict(case.get("settings") or {})
        flags = int(settings.pop("TC_X509_FLAGS", 0))
        skew = int(settings.pop("TC_X509_SKEW", 0))
        depth = settings.pop("TC_X509_MAX_DEPTH", None)
        maximum = settings.pop("TC_X509_MAX_CERTIFICATES", None)
        # A new setting or result needs support in every client that reads these.
        if settings or case["path"] not in ("valid", "invalid", "limit"):
            raise ValueError("unsupported regression case: " + case["name"])
        decode = lambda values: [base64.b64decode(value, validate=True) for value in values]
        build = None if case["crls"] else case["path"]
        # Certificate validation has no TLS server profile.
        validate = None if skew or maximum or flags & BASELINE_REQUIREMENTS else case["path"]
        if case["crls"] and case.get("revocation") != "unrevoked":
            validate = "invalid"
        selected.append({**case, "flags": flags, "skew": skew, "build": build,
                         "validate": validate,
                         "depth": None if depth is None else int(depth),
                         "max_certificates": None if maximum is None else int(maximum),
                         "at": datetime.fromisoformat(case["at"]),
                         "target": decode([case["target"]])[0],
                         "anchors": decode(case["anchors"]),
                         # Credential validation takes CRL issuers as candidates,
                         # anchors included (TC_FFI_trust).
                         "candidates": decode(case["candidates"] +
                                              (case["anchors"] if case["crls"] else [])),
                         "crls": decode(case["crls"])})
    if {case["issue"] for case in selected} != set(ISSUES):
        raise ValueError("missing regression cases")
    return selected


def lines(cases=CASES):
    """Format the replay cases, one line each."""
    join = lambda values: ",".join(value.hex() for value in values) or "-"
    text = lambda value: "-" if value is None else str(value)
    return "".join(
        "\t".join((str(case["issue"]), str(case["flags"]), str(case["skew"]),
                   case["at"].strftime("%Y%m%d%H%M%S"), text(case["build"]),
                   text(case["validate"]), case["target"].hex(), join(case["anchors"]),
                   join(case["candidates"]), text(case["depth"]),
                   text(case["max_certificates"]), join(case["crls"]), case["name"])) + "\n"
        for case in replay_cases(cases))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(lines())


if __name__ == "__main__":
    main()
