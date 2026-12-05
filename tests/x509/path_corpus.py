# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run reviewed x509-limbo, NIST PKITS and synthetic path validation cases.

Every case in the pinned corpora has one reviewed classification: it runs with
the upstream verdict, runs with a recorded deviation, or is skipped with a
reason. A corpus change, an unclassified case or a stale table entry fails.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from path_corpus_review import (LIMBO_DEVIATIONS, LIMBO_FAILURE_STATUS, LIMBO_REVOCATION_CASES,
                                LIMBO_SKIPS, PKITS_CASES, SYNTHETIC_CASES)


LIMBO_SHA256 = {
    "limbo-core.json": "b9ad397ffefd3622dbf420fac3d45d156fabed69f5fabaa391c3b8bb91aae31f",
    "limbo-bettertls-sample.json":
        "4738b8d467c721cc8d348d8146e6220c574641bf9dff4139c9caefa7102f6806",
}
SYNTHETIC_MANIFEST_SHA256 = "1523379d357eb45dfc9050d151f426f47c80834adf77a76e392d359095c5b2f4"
MAX_CERTIFICATES = 16
MAX_CRLS = 16
DEFAULT_VALIDATION_TIME = "2024-01-01T00:00:00+00:00"
# Inside every synthetic path_violations validity window except the ones a
# scenario deliberately puts out of range.
SYNTHETIC_VALIDATION_TIME = "2027-01-01T00:00:00+00:00"
# extendedKeyUsage purposes as DER OID contents.
PURPOSES = {"serverAuth": "2b06010505070301", "clientAuth": "2b06010505070302"}
# TC_KEY_USAGE_* bits for x509-limbo key usage names.
KEY_USAGES = {"digitalSignature": 1}
PATH_STATUSES = ("valid", "invalid", "unsupported", "limit")


class CaseFailure(Exception):
    """A native reader run disagreed with the reviewed expectation."""


def der(pem, label):
    match = re.fullmatch(
        rf"\s*-----BEGIN {label}-----\s*(.*?)\s*-----END {label}-----\s*", pem, re.S)
    if not match:
        raise AssertionError(f"Invalid {label} PEM")
    return base64.b64decode(re.sub(r"\s", "", match.group(1)), validate=True)


def run_values(reader, values, expected, validation_time, settings=None):
    """Run one native case. expected is (path status, revocation status or None)."""
    environment = {name: value for name, value in os.environ.items()
                   if not name.startswith("TC_X509_")}
    environment.update(settings or {})
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-path-corpus-") as temporary:
        for name, data in values:
            path = Path(temporary) / name
            path.write_bytes(data)
            environment[name] = str(path)
        environment["TC_X509_EXPECT_PATH"] = expected[0]
        parsed_time = datetime.fromisoformat(validation_time)
        if parsed_time.utcoffset() != timezone.utc.utcoffset(parsed_time):
            raise AssertionError("Validation time must be UTC")
        environment["TC_X509_AT"] = parsed_time.strftime("%Y%m%d%H%M%S")
        if expected[1]:
            environment["TC_X509_EXPECT_REVOCATION"] = expected[1]
        completed = subprocess.run([str(reader), "/x509/path-corpus/case"], env=environment,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    if completed.returncode:
        detail = completed.stderr.decode(errors="replace").strip().splitlines()
        raise CaseFailure(detail[0] if detail else f"exit status {completed.returncode}")


def limbo_settings(case):
    """Map x509-limbo validation controls onto reader settings."""
    settings = {}
    if case["max_chain_depth"] is not None:
        # The library bound counts the target and every intermediate, up to
        # the reader capacity.
        settings["TC_X509_MAX_CERTIFICATES"] = str(
            min(case["max_chain_depth"] + 1, MAX_CERTIFICATES))
    purposes = case["extended_key_usage"]
    if len(purposes) > 1:
        raise AssertionError(f"Several extended key usages: {case['id']}")
    if purposes:
        settings["TC_X509_PURPOSE"] = PURPOSES[purposes[0]]
    usage = 0
    for name in case["key_usage"]:
        usage |= KEY_USAGES[name]
    if usage:
        settings["TC_X509_KEY_USAGE"] = str(usage)
    if case["signature_algorithms"]:
        raise AssertionError(f"Unmapped x509-limbo control: {case['id']}")
    return settings


def run_limbo_case(reader, case, expected):
    if (expected[1] and
            len(case["untrusted_intermediates"]) + len(case["trusted_certs"]) > MAX_CERTIFICATES):
        raise AssertionError("Revocation signer inputs exceed the reader limit")
    if len(case["crls"]) > MAX_CRLS:
        raise AssertionError("CRL inputs exceed the reader limit")
    values = [("TC_X509_TARGET", der(case["peer_certificate"], "CERTIFICATE"))]
    for prefix, key, label in (
            ("TC_X509_CANDIDATE", "untrusted_intermediates", "CERTIFICATE"),
            ("TC_X509_ANCHOR", "trusted_certs", "CERTIFICATE"),
            ("TC_X509_CRL", "crls", "X509 CRL")):
        for index, pem in enumerate(case[key]):
            values.append((f"{prefix}_{index}", der(pem, label)))
    run_values(reader, values, expected, case["validation_time"] or DEFAULT_VALIDATION_TIME,
               limbo_settings(case))


def combined_verdict(expected):
    """Collapse a (path, revocation) expectation to the x509-limbo verdict."""
    path, revocation = expected
    if path != "valid" or revocation in ("revoked", "invalid", "unsupported"):
        return "invalid"
    return "valid"


def limbo_expectation(case):
    """Return (path, revocation) for a case, or None for a reviewed skip."""
    case_id = case["id"]
    upstream = "valid" if case["expected_result"] == "SUCCESS" else "invalid"
    if case_id in LIMBO_SKIPS:
        return None
    if case_id in LIMBO_REVOCATION_CASES:
        path, revocation, _ = LIMBO_REVOCATION_CASES[case_id]
        expected = (path, revocation)
    elif case_id in LIMBO_DEVIATIONS:
        expected = (LIMBO_DEVIATIONS[case_id][0], None)
    elif upstream == "valid":
        expected = ("valid", None)
    else:
        expected = (LIMBO_FAILURE_STATUS.get(case_id, ("invalid",))[0], None)
    if (combined_verdict(expected) == upstream) == (case_id in LIMBO_DEVIATIONS):
        raise AssertionError(f"Changed upstream verdict: {case_id}")
    return expected


def check_limbo_tables(manifest):
    """Fail on table entries that name no case or overlap."""
    known = set(manifest)
    tables = {"LIMBO_SKIPS": LIMBO_SKIPS, "LIMBO_DEVIATIONS": LIMBO_DEVIATIONS,
              "LIMBO_FAILURE_STATUS": LIMBO_FAILURE_STATUS,
              "LIMBO_REVOCATION_CASES": LIMBO_REVOCATION_CASES}
    for name, table in tables.items():
        if not set(table) <= known:
            raise AssertionError(f"{name} names unknown cases: {sorted(set(table) - known)}")
    if set(LIMBO_SKIPS) & (set(LIMBO_DEVIATIONS) | set(LIMBO_FAILURE_STATUS) |
                           set(LIMBO_REVOCATION_CASES)):
        raise AssertionError("A skipped x509-limbo case also has an expectation")
    if set(LIMBO_FAILURE_STATUS) & set(LIMBO_DEVIATIONS):
        raise AssertionError("A deviation also has a failure status")
    for case_id, (status, reason) in {**LIMBO_DEVIATIONS, **LIMBO_FAILURE_STATUS}.items():
        if status not in PATH_STATUSES or not reason:
            raise AssertionError(f"Incomplete review entry: {case_id}")
    if any(not reason for reason in LIMBO_SKIPS.values()):
        raise AssertionError("A skipped x509-limbo case has no reason")


def load_limbo(corpus):
    manifest = {}
    for name, digest in LIMBO_SHA256.items():
        data = (corpus / "limbo" / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise AssertionError(f"C2SP x509-limbo corpus changed: {name}")
        for case in json.loads(data)["testcases"]:
            if case["id"] in manifest:
                raise AssertionError(f"Duplicate x509-limbo case: {case['id']}")
            manifest[case["id"]] = case
    return manifest


def checked_pkits_file(root, relative, expected_hash):
    data = (root / relative).read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_hash:
        raise AssertionError(f"NIST PKITS file changed: {relative}")
    return data


def run_pkits_case(reader, root, case):
    if len(case["candidates"]) + len(case["anchors"]) > MAX_CERTIFICATES:
        raise AssertionError("Revocation signer inputs exceed the reader limit")
    if len(case["crls"]) > MAX_CRLS:
        raise AssertionError("CRL inputs exceed the reader limit")
    hashes = case["sha256"]
    values = [("TC_X509_TARGET", checked_pkits_file(root, case["target"], hashes[case["target"]]))]
    for prefix, key in (("TC_X509_CANDIDATE", "candidates"),
                        ("TC_X509_ANCHOR", "anchors"), ("TC_X509_CRL", "crls")):
        for index, relative in enumerate(case[key]):
            values.append((f"{prefix}_{index}", checked_pkits_file(root, relative, hashes[relative])))
    run_values(reader, values, case["expected"][:2], case["validation_time"])


def load_synthetic(corpus):
    """Return the path_violations manifest entries that carry an OpenSSL verdict."""
    root = corpus / "synthetic"
    data = (root / "manifest.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != SYNTHETIC_MANIFEST_SHA256:
        raise AssertionError("Synthetic X.509 manifest changed")
    entries = {entry["file"]: entry for entry in json.loads(data)["entries"]}
    scenarios = {name: entry for name, entry in entries.items()
                 if name.startswith("path_violations/") and "openssl_verify" in entry}
    if scenarios.keys() != SYNTHETIC_CASES.keys():
        raise AssertionError("Synthetic path_violations scenarios are not all reviewed")
    return root, entries, scenarios


def synthetic_file(root, entries, relative):
    data = (root / relative).read_bytes()
    if hashlib.sha256(data).hexdigest() != entries[relative]["sha256"]:
        raise AssertionError(f"Synthetic X.509 file changed: {relative}")
    return der(data.decode("ascii"), "CERTIFICATE")


def run_synthetic_case(reader, root, entries, name, entry, review):
    if entry["openssl_verify"] != review["openssl"]:
        raise AssertionError(f"Changed OpenSSL verdict: {name}")
    if review["status"] not in PATH_STATUSES or not review["reason"]:
        raise AssertionError(f"Incomplete review entry: {name}")
    # The manifest chain lists intermediates, then the root. A scenario may
    # name a different anchor, such as the genuine self-signed certificate.
    chain = entry.get("chain", [])
    values = [("TC_X509_TARGET", synthetic_file(root, entries, name))]
    for index, relative in enumerate(chain[:-1]):
        values.append((f"TC_X509_CANDIDATE_{index}", synthetic_file(root, entries, relative)))
    for index, relative in enumerate(review.get("anchors", chain[-1:])):
        values.append((f"TC_X509_ANCHOR_{index}", synthetic_file(root, entries, relative)))
    run_values(reader, values, (review["status"], None), SYNTHETIC_VALIDATION_TIME,
               review.get("settings"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    args = parser.parse_args()
    failures = []

    manifest = load_limbo(args.corpus)
    check_limbo_tables(manifest)
    counts = {"run": 0, "deviation": 0, "skip": 0}
    for case_id, case in manifest.items():
        expected = limbo_expectation(case)
        if expected is None:
            counts["skip"] += 1
            continue
        counts["deviation" if case_id in LIMBO_DEVIATIONS else "run"] += 1
        try:
            run_limbo_case(args.reader, case, expected)
        except CaseFailure as error:
            failures.append(f"x509-limbo {case_id} expected {expected}: {error}")

    pkits_root = args.corpus / "nist" / "pkits"
    for case_id, case in PKITS_CASES.items():
        try:
            run_pkits_case(args.reader, pkits_root, case)
        except CaseFailure as error:
            failures.append(f"NIST PKITS {case_id}: {error}")

    root, entries, scenarios = load_synthetic(args.corpus)
    for name, entry in scenarios.items():
        try:
            run_synthetic_case(args.reader, root, entries, name, entry, SYNTHETIC_CASES[name])
        except CaseFailure as error:
            failures.append(f"synthetic {name} expected {SYNTHETIC_CASES[name]['status']}: {error}")

    if failures:
        raise AssertionError("Native corpus cases failed:\n" + "\n".join(failures))
    print(f"Checked {counts['run']} x509-limbo cases with the upstream verdict and "
          f"{counts['deviation']} reviewed deviations; skipped {counts['skip']}")
    print(f"Checked {len(PKITS_CASES)} NIST PKITS cases and {len(scenarios)} synthetic "
          f"path_violations scenarios")


if __name__ == "__main__":
    main()
