# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run all 223 vendored NIST PKITS end-entity path and revocation cases.

Every *EE.crt fixture under tests/vectors/x509/nist/pkits/certs/ must appear in
pkits_cases.PKITS_EE_CASES. Any missing, added, or disagreeing case fails.
"""
import argparse
import os
from pathlib import Path
import subprocess

from pkits_cases import PKITS_EE_CASES

PKITS_VALIDATION_TIME = "20110501000000"


def run_case(reader, pkits, ee, candidates, crls, delta, path_status, rev_status):
    environment = {name: value for name, value in os.environ.items()
                   if not name.startswith("TC_X509_")}
    environment["TC_X509_TARGET"] = str(pkits / "certs" / ee)
    environment["TC_X509_ANCHOR_0"] = str(pkits / "certs" / "TrustAnchorRootCertificate.crt")
    for index, name in enumerate(candidates):
        environment[f"TC_X509_CANDIDATE_{index}"] = str(pkits / "certs" / name)
    for index, name in enumerate(crls):
        environment[f"TC_X509_CRL_{index}"] = str(pkits / "crls" / name)
    environment["TC_X509_AT"] = PKITS_VALIDATION_TIME
    environment["TC_X509_EXPECT_PATH"] = path_status
    if rev_status is not None:
        environment["TC_X509_EXPECT_REVOCATION"] = rev_status
    if delta:
        environment["TC_X509_DELTA"] = "1"
    completed = subprocess.run([str(reader), "/x509/path-corpus/case"], env=environment,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    if completed.returncode:
        detail = completed.stderr.decode(errors="replace").strip().splitlines()
        raise AssertionError(f"PKITS {ee}: {detail[0] if detail else completed.returncode}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    args = parser.parse_args()
    present = sorted(p.name for p in (args.corpus / "certs").glob("*EE.crt"))
    listed = sorted(row[0] for row in PKITS_EE_CASES)
    if present != listed:
        raise AssertionError(f"PKITS EE mismatch: {set(present) ^ set(listed)}")
    for ee, candidates, crls, delta, path_status, rev_status in PKITS_EE_CASES:
        run_case(args.reader, args.corpus, ee, candidates, crls, delta, path_status, rev_status)
    print(f"Checked all {len(PKITS_EE_CASES)} NIST PKITS path and revocation cases")


if __name__ == "__main__":
    main()
