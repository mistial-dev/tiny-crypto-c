# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise DER certificate parsing across every vendored X.509 certificate corpus."""
import argparse
import base64
from pathlib import Path
import re
import subprocess

CERT_SUFFIXES = {".crt", ".cer", ".der", ".pem"}

# Certificates expected to fail strict RFC 5280 / DER parsing in test_x509_reader:
# - PKITS unaligned signature bitstrings (RFC 3279 sections 2.2.1/2.2.2)
# - Synthetic negative fixtures (pathLen without CA, empty subject without critical SAN,
#   extension count exceeding the reader's OID slot capacity)
# - Historical / malformed roots in nss_3.15_removed and eID testbed DS cert
EXPECTED_REJECT = {
    "nist/pkits/certs/BadSignedCACert.crt",
    "nist/pkits/certs/InvalidDSASignatureTest6EE.crt",
    "eid_testbeds/csca/CERT_ECARD_DS_1_A.DER",
    "truststores/nss_3.15_removed/Bogus_Global_Trustee.der",
    "truststores/nss_3.15_removed/NetLock_Business_Class_B_Root.der",
    "truststores/nss_3.15_removed/NetLock_Express_Class_C_Root.der",
    "truststores/nss_3.15_removed/NetLock_Notary_Class_A_Root.der",
    "truststores/nss_3.15_removed/TURKTRUST_Certificate_Services_Provider_Root_1.der",
    "truststores/nss_3.15_removed/TURKTRUST_Certificate_Services_Provider_Root_2.der",
    "synthetic/extensions/basic_constraints_pathlen_without_ca.pem",
    "synthetic/extensions/many_extensions.pem",
    "synthetic/fields/subject_empty_san_not_critical.pem",
}


def collect_files(corpus):
    files = []
    groups = (
        corpus / "nist/pkits/certs",
        corpus / "nist/pdts",
        corpus / "nist/x509tests_2001",
        corpus / "icam",
        corpus / "eid_testbeds",
        corpus / "letsencrypt",
        corpus / "piv",
        corpus / "ct/certs",
        corpus / "web",
        corpus / "truststores",
        corpus / "fpki",
        corpus / "historic",
        corpus / "rfc",
        corpus / "synthetic/chains",
        corpus / "synthetic/extensions",
        corpus / "synthetic/fields",
    )
    for root in groups:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if root.name == "certs" and root.parent.name == "ct":
                files.append(path)
                continue
            if path.suffix.lower() not in CERT_SUFFIXES:
                continue
            if path.name.startswith(("BLACKLIST_", "MASTERLIST_")):
                continue
            if root.name == "rfc" and not path.name.startswith("rfc5280_cert"):
                continue
            files.append(path)
    return sorted(set(files))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    args = parser.parse_args()
    files = collect_files(args.corpus)
    if len(files) < 2500:
        raise AssertionError(f"Incomplete certificate corpus: {len(files)} files")
    failures = []
    unaligned_signatures = {"BadSignedCACert.crt": 645, "InvalidDSASignatureTest6EE.crt": 789}
    seen_rejected = set()
    cert_count = 0
    for path in files:
        rel = path.relative_to(args.corpus).as_posix()
        raw = path.read_bytes()
        pems = re.findall(rb"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----",
                          raw, re.S)
        blobs = [base64.b64decode(re.sub(rb"\s", b"", b), validate=True) for b in pems] if pems else [raw]
        expected = "-1" if rel in EXPECTED_REJECT else "0"
        for data in blobs:
            if path.name in unaligned_signatures and data[unaligned_signatures[path.name]] != 1:
                raise AssertionError(f"Changed PKITS signature fixture: {path}")
            output = subprocess.check_output([str(args.reader), "-"], input=data).decode()
            fields = dict(line.split("=", 1) for line in output.splitlines())
            if fields["result"] != expected:
                failures.append(f"{rel}: got {fields['result']}, expected {expected}")
            if expected == "-1":
                seen_rejected.add(rel)
            cert_count += 1
    if seen_rejected != EXPECTED_REJECT:
        raise AssertionError(f"Stale EXPECTED_REJECT entries: {EXPECTED_REJECT - seen_rejected}")
    if failures:
        raise AssertionError("\n".join(failures))
    print(f"Checked {cert_count} certificates across {len(files)} files "
          f"({len(seen_rejected)} expected rejections)")


if __name__ == "__main__":
    main()
