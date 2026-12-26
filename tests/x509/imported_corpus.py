# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Replay the cases imported from the BoringSSL and OpenSSL test suites.

tools/import_x509_suites.py writes the cases. A case expects the upstream
verdict unless imported_corpus_review.py records another outcome. Path cases
run in the native path reader, certificate parse cases in the certificate
reader and signature cases in the RSA and ECDSA vector readers. Every case
runs before the test fails.

--report prints the upstream verdict, the outcome of this library and the
recorded expectation of every case, then every omitted upstream item.
"""
import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from munit_runner import run_reader

from imported_corpus_review import DEVIATIONS, OMITTED
from path_corpus import PATH_STATUSES, CaseFailure, run_values

SUITES = ("boringssl", "openssl")
BASELINE_REQUIREMENTS = 16384  # TC_X509_PATH_BASELINE_REQUIREMENTS
BASELINE_VALID = "boringssl/verify/AllPaths"
BASELINE_CASES = 24
REVOCATION_STATUSES = ("unrevoked", "revoked", "invalid", "unsupported", "crl_invalid")
ACCEPTED = ("valid", "valid/unrevoked", "accept")
REJECTED_UPSTREAM = ("invalid", "reject", "valid/revoked", "unknown")
# crl_unittest.cc expects UNKNOWN: the CRL gives no verdict on the certificate.
DETERMINED = ("valid/unrevoked", "valid/revoked")
VECTOR_OPTIONS = {"rsa": "--signature-vectors", "ecdsa": "--der-vectors"}
# Cases of the name and message readers, by the operation they call.
NAME_KINDS = ("names", "equal", "within")
MESSAGE_KINDS = ("ocsp", "cms")


def load(corpus):
    """Return the cases by identifier with their objects, and the omissions."""
    cases, omitted = {}, {}
    for suite in SUITES:
        document = json.loads((corpus / suite / "cases.json").read_text())
        objects = {key: base64.b64decode(value, validate=True)
                   for key, value in document["objects"].items()}
        for case in document["cases"]:
            if case["id"] in cases:
                raise AssertionError(f"Duplicate case: {case['id']}")
            cases[case["id"]] = (case, objects)
        omitted.update(document["omitted"])
    return cases, omitted


def first_passing(candidates, run):
    """Return the first candidate outcome that the native reader confirms."""
    for outcome in dict.fromkeys(candidates):
        try:
            run(outcome)
            return outcome
        except (CaseFailure, AssertionError):
            continue
    return "error"


def path_outcome(reader, case, objects, expected):
    values = [("TC_X509_TARGET", objects[case["target"]])]
    for prefix, key in (("TC_X509_CANDIDATE", "candidates"), ("TC_X509_ANCHOR", "anchors"),
                        ("TC_X509_CRL", "crls")):
        values += [(f"{prefix}_{index}", objects[name])
                   for index, name in enumerate(case.get(key, ()))]

    def run(path, revocation=None):
        run_values(reader, values, (path, revocation), case["at"], case.get("settings"))

    expected_path, _, expected_revocation = expected.partition("/")
    first = (expected_path,) if expected_path in PATH_STATUSES else ()
    path = first_passing(first + PATH_STATUSES, run)
    if path != "valid" or not case.get("revocation"):
        return path
    first = (expected_revocation,) if expected_revocation in REVOCATION_STATUSES else ()
    revocation = first_passing(first + REVOCATION_STATUSES,
                               lambda status: run(path, status))
    return f"{path}/{revocation}"


def parse_outcome(reader, case, objects):
    """The certificate reader prints result= first and exits 0 unless its own
    output-unchanged check fails."""
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-imported-") as temporary:
        certificate = Path(temporary) / "certificate.der"
        certificate.write_bytes(objects[case["target"]])
        completed = subprocess.run([str(reader), str(certificate)], capture_output=True,
                                   text=True)
    if completed.returncode or not completed.stdout.startswith("result="):
        return "error"
    return "accept" if completed.stdout.startswith("result=0\n") else "reject"


def signature_outcome(reader, case, expected):
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-imported-") as temporary:
        vector = Path(temporary) / "vector.txt"

        def run(verdict):
            # The readers take the verdict and a case label after the fields.
            vector.write_text(" ".join(case["fields"] + [verdict, "0"]) + "\n")
            run_reader([reader, VECTOR_OPTIONS[case["kind"]], vector], echo=False,
                       expected_records=1)

        first = (expected,) if expected in ("valid", "invalid") else ()
        return first_passing(first + ("valid", "invalid"), run)


def object_outcome(reader, case, objects):
    """The name and message readers print one verdict for their input files."""
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-imported-") as temporary:
        paths = [Path(temporary) / f"{index}.der" for index in range(len(case["inputs"]))]
        for path, key in zip(paths, case["inputs"]):
            path.write_bytes(objects[key])
        completed = subprocess.run(
            [str(reader), case["kind"], *map(str, paths), *case.get("arguments", [])],
            capture_output=True, text=True)
    return "error" if completed.returncode else completed.stdout.strip()


def outcome_of(readers, case, objects, expected):
    if case["kind"] in NAME_KINDS:
        return object_outcome(readers["name"], case, objects)
    if case["kind"] in MESSAGE_KINDS:
        return object_outcome(readers["message"], case, objects)
    if case["kind"] == "path":
        return path_outcome(readers["path"], case, objects, expected)
    if case["kind"] == "parse":
        return parse_outcome(readers["parse"], case, objects)
    return signature_outcome(readers[case["kind"]], case, expected)


def matches_upstream(upstream, outcome):
    """Compare verdicts that upstream states less precisely than the reader.
    A CRL "unknown" holds for any valid path left without a revocation status.
    OpenSSL rejects a revoked certificate as an invalid chain."""
    if upstream == "unknown":
        return outcome.startswith("valid/") and outcome not in DETERMINED
    if upstream == "rejected":
        # A message upstream gives no positive answer for.
        return outcome in ("invalid", "unsupported", "unknown")
    return outcome == upstream or (upstream == "invalid" and outcome == "valid/revoked")


def matches(case, outcome):
    recorded = DEVIATIONS.get(case["id"])
    if recorded:
        return outcome == recorded[0]
    return matches_upstream(case["upstream"], outcome)


def check_review(cases, omitted):
    """Fail on review entries that name no case, restate upstream or lack a reason."""
    unknown = sorted(set(DEVIATIONS) - set(cases))
    if unknown:
        raise AssertionError(f"Review names unknown cases: {unknown}")
    for identifier, (outcome, reason) in DEVIATIONS.items():
        if not reason or matches_upstream(cases[identifier][0]["upstream"], outcome):
            raise AssertionError(f"Stale or incomplete review entry: {identifier}")
    counts = Counter(omitted.values())
    expected = {code: count for code, (count, _) in OMITTED.items()}
    if counts != expected:
        changed = sorted(code for code in set(counts) | set(expected)
                         if counts.get(code) != expected.get(code))
        raise AssertionError(f"Omitted items changed: {changed}")


def baseline_cases(cases):
    """The path cases the Baseline Requirements profile decides: those the
    default checks accept and upstream rejects, plus the one that stays valid."""
    accepted = {identifier: "invalid" for identifier, (case, _) in cases.items()
                if case["kind"] == "path" and case["upstream"] == "invalid"
                and DEVIATIONS.get(identifier, ("",))[0] == "valid"}
    return {**accepted, BASELINE_VALID: "valid"}


def check_baseline(reader, cases):
    """Run the cases of baseline_cases with TC_X509_PATH_BASELINE_REQUIREMENTS.
    The fixtures predate the profile and often break several of its rules, so
    the regression vectors test each rule on its own."""
    selected = baseline_cases(cases)
    if len(selected) != BASELINE_CASES:
        raise AssertionError(f"Changed profile case count: {len(selected)}")

    def failure(identifier):
        case, objects = cases[identifier]
        settings = dict(case.get("settings") or {})
        flags = int(settings.get("TC_X509_FLAGS", 0)) | BASELINE_REQUIREMENTS
        case = {**case, "settings": {**settings, "TC_X509_FLAGS": str(flags)}}
        outcome = path_outcome(reader, case, objects, selected[identifier])
        if outcome.partition("/")[0] != selected[identifier]:
            return f"{identifier} under the profile: {outcome}"
        return None

    with ThreadPoolExecutor(os.cpu_count()) as pool:
        return [text for text in pool.map(failure, selected) if text]


def report(cases, outcomes, omitted):
    print("case\tupstream\toutcome\trecorded\tflag")
    for identifier, (case, _) in cases.items():
        outcome = outcomes[identifier]
        recorded = DEVIATIONS.get(identifier, ("-",))[0]
        flags = []
        if not matches(case, outcome):
            flags.append("UNREVIEWED")
        if outcome in ACCEPTED and case["upstream"] in REJECTED_UPSTREAM:
            flags.append("ACCEPTS-REJECTED")
        print(identifier, case["upstream"], outcome, recorded, ",".join(flags) or "-",
              case.get("note", ""), sep="\t")
    print("\nomitted item\tcode\treason")
    for item, code in omitted.items():
        print(item, code, OMITTED.get(code, (0, "UNREVIEWED"))[1], sep="\t")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reader", type=Path, required=True, help="path corpus reader")
    parser.add_argument("--certificate-reader", type=Path, required=True)
    parser.add_argument("--name-reader", type=Path, required=True)
    parser.add_argument("--message-reader", type=Path, required=True)
    parser.add_argument("--rsa-signature-reader", type=Path, required=True)
    parser.add_argument("--ecdsa-reader", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True, help="tests/vectors/x509")
    parser.add_argument("--report", action="store_true")
    args = parser.parse_args()
    readers = {"path": args.reader, "parse": args.certificate_reader,
               "name": args.name_reader, "message": args.message_reader,
               "rsa": args.rsa_signature_reader, "ecdsa": args.ecdsa_reader}
    cases, omitted = load(args.corpus)

    def run(item):
        case, objects = item
        expected = DEVIATIONS.get(case["id"], (case["upstream"],))[0]
        return case["id"], outcome_of(readers, case, objects, expected)

    with ThreadPoolExecutor(os.cpu_count()) as pool:
        outcomes = dict(pool.map(run, cases.values()))
    if args.report:
        report(cases, outcomes, omitted)
        return
    failures = [f"{identifier}: upstream {case['upstream']}, got {outcomes[identifier]}, "
                f"recorded {DEVIATIONS.get(identifier, ('none',))[0]}"
                for identifier, (case, _) in cases.items()
                if not matches(case, outcomes[identifier])]
    failures += check_baseline(args.reader, cases)
    if failures:
        raise SystemExit("Imported cases failed:\n" + "\n".join(failures))
    check_review(cases, omitted)
    definitive = sum(1 for identifier in cases if identifier not in DEVIATIONS)
    closed = sum(1 for identifier in DEVIATIONS
                 if outcomes[identifier].split("/")[-1] in ("unsupported", "limit"))
    print(f"{len(cases)} imported cases: {definitive} match upstream, {closed} unsupported or "
          f"resource-limited, {len(DEVIATIONS) - closed} other reviewed deviations. "
          f"{len(omitted)} upstream items omitted.")


if __name__ == "__main__":
    main()
