#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Convert the BoringSSL and OpenSSL certificate tests into vendored cases.

Each suite becomes tests/vectors/x509/<suite>/cases.json with the upstream
license beside it. A case holds its DER objects, the validation controls, the
upstream verdict and the upstream file it came from. Signature cases hold
public keys only. Upstream items without a case are listed under "omitted" and
tests/x509/imported_corpus_review.py gives the reason.

Usage: tools/import_x509_suites.py [--source DIR] [--output DIR]
DIR holds existing checkouts named boringssl and openssl at the pinned
commits. Without it the commits are fetched with git into a temporary
directory. The conversion needs the Python "cryptography" package.
"""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509 import ocsp

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / name) for name in ("bindings/python", "tests", "tests/x509")]

from pki_fixtures import certificate, extension, oid, seq, tlv
from path_corpus import MAX_PATH_CERTIFICATES, PURPOSES, der
from piv.corpus import elements_of
from tiny_crypto_constants import Native as constants
from wycheproof import ecdsa_fields, rsa_signature_fields, signature_digest

SUITES = {
    "boringssl": {
        "repository": "https://github.com/google/boringssl",
        "commit": "9ad24e37bd811266de61a78e96e79b115c74ce1a",
        "license": "LICENSE",
        "paths": ["/LICENSE", "/pki/*.cc", "/pki/*.h", "/pki/testdata/", "/crypto/evp/test/"],
    },
    "openssl": {
        "repository": "https://github.com/openssl/openssl",
        "commit": "7c7d4fdd966d4b73fb65ca769f433797120854b3",
        "license": "LICENSE.txt",
        "paths": ["/LICENSE.txt", "/test/"],
    },
}

# id-kp purposes (RFC 5280 section 4.2.1.12) as DER OID contents.
SERVER_AUTH = PURPOSES["serverAuth"]
CLIENT_AUTH = PURPOSES["clientAuth"]
CODE_SIGNING = oid("1.3.6.1.5.5.7.3.3")[2:].hex()
EMAIL_PROTECTION = oid("1.3.6.1.5.5.7.3.4")[2:].hex()
TIME_STAMPING = oid("1.3.6.1.5.5.7.3.8")[2:].hex()
OCSP_SIGNING = oid("1.3.6.1.5.5.7.3.9")[2:].hex()
# tests/x509/path_corpus.c reader capacities.
MAX_CANDIDATES = 100
MAX_ANCHORS = 16
# Both CRL verifiers accept a CRL without cRLNumber, which the reader orders
# by thisUpdate only when asked.
CRL_ORDER = {"TC_X509_ORDER_THIS_UPDATE": "1"}
# crl_unittest.cc checks a CRL and validates no path. Its CA certificates lack
# basicConstraints and hold 1024-bit RSA keys, so the path step allows both.
ALLOW_PROFILE_VIOLATIONS, ALLOW_SHA1, ALLOW_WEAK_KEYS = 512, 4096, 8192  # x509_path.h
BORING_CRL_SETTINGS = {"TC_X509_FLAGS": str(ALLOW_PROFILE_VIOLATIONS | ALLOW_WEAK_KEYS),
                       **CRL_ORDER}
# Path exceptions for cases that test something other than the rule their
# certificates break. OpenSSL's level 0 cases ask for the exception themselves.
EXCEPTIONS = {
    # CA certificates without authorityKeyIdentifier (RFC 5280 section 4.2.1.1).
    "boringssl/path_builder/TestBacktracking": ALLOW_PROFILE_VIOLATIONS,
    "boringssl/path_builder/TestDepthLimit-5": ALLOW_PROFILE_VIOLATIONS,
    "boringssl/path_builder/TestLongChain": ALLOW_PROFILE_VIOLATIONS,
    "boringssl/verify/DepthLimit-5": ALLOW_PROFILE_VIOLATIONS,
    "boringssl/verify/ExtraIntermediates": ALLOW_PROFILE_VIOLATIONS,
    "boringssl/verify/GoogleChain": ALLOW_PROFILE_VIOLATIONS,
    # Name constraints that are not critical (RFC 5280 section 4.2.1.10).
    "openssl/verify/name-constraints-cns-permitted": ALLOW_PROFILE_VIOLATIONS,
    "openssl/verify/name-constraints-cns-permitted-no-san-extension": ALLOW_PROFILE_VIOLATIONS,
    "openssl/verify/name-constraints-dns-like-cn-not-checked-by-default": ALLOW_PROFILE_VIOLATIONS,
    "openssl/verify/name-constraints-uri-with-userinfo": ALLOW_PROFILE_VIOLATIONS,
    "openssl/verify/not-too-many-names-and-constraints-to-check-1": ALLOW_PROFILE_VIOLATIONS,
    "openssl/verify/not-too-many-names-and-constraints-to-check-2": ALLOW_PROFILE_VIOLATIONS,
    "openssl/verify/not-too-many-names-and-constraints-to-check-3": ALLOW_PROFILE_VIOLATIONS,
    "openssl/verify/too-many-names-and-constraints-to-check-1": ALLOW_PROFILE_VIOLATIONS,
    "openssl/verify/too-many-names-and-constraints-to-check-2": ALLOW_PROFILE_VIOLATIONS,
    # A CA certificate without keyUsage (RFC 5280 section 4.2.1.3).
    "openssl/verify/accept-dsa-cert-chain-with-sha-384-signatures": ALLOW_PROFILE_VIOLATIONS,
    "openssl/verify/accept-dsa-cert-chain-with-sha-512-signatures": ALLOW_PROFILE_VIOLATIONS,
    # SHA-1 signatures and RSA keys below 2048 bits (SP 800-131A Rev. 2).
    "boringssl/chain/intermediate-eku-server-gated-crypto/sha1-eku-any": ALLOW_SHA1,
    "boringssl/chain/issuer-and-subject-not-byte-for-byte-equal/target": ALLOW_SHA1,
    "openssl/verify/accept-pss-signature-using-sha1-at-auth-level-0": ALLOW_SHA1,
    "openssl/verify/accept-rsa-768-intermediate-at-auth-level-0": ALLOW_WEAK_KEYS,
    "openssl/verify/accept-rsa-768-leaf-at-auth-level-0": ALLOW_WEAK_KEYS,
    "openssl/verify/accept-rsa-768-root-at-auth-level-0": ALLOW_WEAK_KEYS,
}

BORING_DEFAULT_TIME = "2021-10-05T12:00:00+00:00"  # "DEFAULT" in the .test files
BORING_CRL_TIME = "2017-03-09T00:00:00+00:00"  # crl_unittest.cc kVerifyTime
# key-rollover/oldchain.test utc_time, which PathBuilderKeyRolloverTest uses.
BORING_ROLLOVER_TIME = "2015-03-02T12:00:00+00:00"
BORING_MULTI_ROOT_TIME = "2017-03-01T00:00:00+00:00"  # path_builder_unittest.cc
# The OpenSSL recipe uses the current time. Its certificates outlive this date.
OPENSSL_TIME = "2026-12-01T00:00:00+00:00"


class Omit(Exception):
    """An upstream item has no faithful conversion."""


class Suite:
    """Collect the cases, objects, sources and omissions of one upstream."""

    def __init__(self, name, root):
        self.name, self.root = name, root
        self.objects, self.cases, self.sources = {}, {}, {}
        self.omitted = {}

    def read(self, relative):
        data = (self.root / relative).read_bytes()
        self.sources[relative] = hashlib.sha256(data).hexdigest()
        return data

    def text(self, relative):
        return self.read(relative).decode("utf-8", errors="replace")

    def blocks(self, relative):
        """Return (label, DER) for every PEM block of one upstream file."""
        found = []
        for block, label in re.findall(
                r"^(-----BEGIN ([A-Z0-9 ]+)-----\r?\n.*?^-----END \2-----)", self.text(relative),
                re.S | re.M):
            # OpenSSL writes "Name: value" header lines inside some blocks.
            lines = [line for line in block.splitlines() if line.startswith("-----") or
                     ":" not in line]
            try:
                found.append((label, der("\n".join(lines), label)))
            except (AssertionError, ValueError) as error:
                raise Omit("broken PEM") from error
        return found

    def certificates(self, relative):
        found = []
        for label, data in self.blocks(relative):
            if label == "TRUSTED CERTIFICATE":
                raise Omit("auxiliary trust")
            if label == "CERTIFICATE":
                found.append(data)
        if not found:
            raise Omit("no certificate")
        return found

    def store(self, data):
        key = hashlib.sha256(data).hexdigest()[:16]
        value = base64.b64encode(data).decode("ascii")
        if self.objects.setdefault(key, value) != value:
            raise AssertionError("Object identifier collision")
        return key

    def add(self, identifier, case):
        if identifier in self.cases:
            raise AssertionError(f"Duplicate case: {identifier}")
        self.cases[identifier] = {"id": identifier, **case}

    def omit(self, item, reason):
        """Record an upstream item without a case. reason is a short code that
        tests/x509/imported_corpus_review.py explains."""
        self.omitted[item] = str(reason)

    def path_case(self, identifier, source, upstream, target, candidates, anchors, at,
                  settings=None, crls=(), revocation=False, note=None):
        if len(candidates) > MAX_CANDIDATES or len(anchors) > MAX_ANCHORS or not anchors:
            raise Omit("outside reader capacity")
        case = {"kind": "path", "source": source, "upstream": upstream, "at": at,
                "target": self.store(target),
                "candidates": [self.store(value) for value in candidates],
                "anchors": [self.store(value) for value in anchors]}
        settings = dict(settings or {})
        if identifier in EXCEPTIONS:
            settings["TC_X509_FLAGS"] = str(int(settings.get("TC_X509_FLAGS", "0")) |
                                            EXCEPTIONS[identifier])
        if settings:
            case["settings"] = settings
        if revocation:
            case["revocation"] = True
            case["crls"] = [self.store(value) for value in crls]
        if note:
            case["note"] = note
        self.add(identifier, case)

    def parse_case(self, identifier, source, upstream, data):
        self.add(identifier, {"kind": "parse", "source": source, "upstream": upstream,
                              "target": self.store(data)})

    def name_case(self, identifier, source, upstream, kind, left, right, note=None):
        case = {"kind": kind, "source": source, "upstream": upstream,
                "inputs": [self.store(left), self.store(right)]}
        if note:
            case["note"] = note
        self.add(identifier, case)

    def message_case(self, identifier, source, upstream, kind, inputs, arguments=(), note=None):
        case = {"kind": kind, "source": source, "upstream": upstream,
                "inputs": [self.store(value) for value in inputs]}
        if arguments:
            case["arguments"] = list(arguments)
        if note:
            case["note"] = note
        self.add(identifier, case)

    def document(self):
        info = SUITES[self.name]
        return {"suite": self.name, "repository": info["repository"], "commit": info["commit"],
                "sources": dict(sorted(self.sources.items())),
                "omitted": dict(sorted(self.omitted.items())),
                "objects": dict(sorted(self.objects.items())),
                "cases": [self.cases[key] for key in sorted(self.cases)]}


# BoringSSL ----------------------------------------------------------------

CHAIN_DIR = "pki/testdata/verify_certificate_chain_unittest"
BORING_PURPOSES = {
    "ANY_EKU": (None, False),
    "SERVER_AUTH": (SERVER_AUTH, False),
    "CLIENT_AUTH": (CLIENT_AUTH, False),
    "SERVER_AUTH_STRICT": (SERVER_AUTH, True),
    "CLIENT_AUTH_STRICT": (CLIENT_AUTH, True),
    "SERVER_AUTH_STRICT_LEAF": (SERVER_AUTH, True),
    "CLIENT_AUTH_STRICT_LEAF": (CLIENT_AUTH, True),
    "MLS_CLIENT_AUTH": ("678112020103", True),  # extended_key_usage.h kRcsMlsClient
}


def read_test_file(text):
    """Parse a verify_certificate_chain .test file."""
    fields, errors = {}, []
    lines = iter(text.splitlines())
    for line in lines:
        line = line.strip()
        if line == "expected_errors:":
            errors = [value.strip() for value in lines]
            break
        if line and not line.startswith("#"):
            key, _, value = line.partition(": ")
            fields[key] = value
    return fields, errors


def boring_time(value):
    if value == "DEFAULT":
        return BORING_DEFAULT_TIME
    return datetime.strptime(value, "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc).isoformat()


def boring_chain_case(suite, path):
    relative = path.relative_to(suite.root).as_posix()
    identifier = f"boringssl/chain/{path.parent.name}/{path.stem}"
    fields, errors = read_test_file(suite.text(relative))
    known = {"chain", "last_cert_trust", "utc_time", "key_purpose", "digest_policy",
             "expected_user_constrained_policy_set"}
    if not set(fields) <= known:
        raise AssertionError(f"Unknown keys in {relative}: {set(fields) - known}")
    trust = fields["last_cert_trust"]
    if not trust.startswith("TRUSTED_ANCHOR") or trust == "TRUSTED_ANCHOR_OR_LEAF":
        raise Omit("trust setting")
    if fields["key_purpose"] not in BORING_PURPOSES:
        raise Omit("purpose")
    purpose, strict = BORING_PURPOSES[fields["key_purpose"]]
    chain = suite.certificates(f"{path.parent.relative_to(suite.root).as_posix()}/"
                               f"{fields['chain']}")
    settings = {}
    if purpose:
        settings["TC_X509_PURPOSE"] = purpose
    if strict:
        flags = constants.X509_PATH_REQUIRE_EXTENDED_KEY_USAGE | constants.X509_PATH_INHIBIT_ANY_PURPOSE
        settings["TC_X509_FLAGS"] = str(flags)
    failures = [line for line in errors if line.startswith("ERROR:")]
    anchor = chain[-1]
    suite.path_case(identifier, relative, "invalid" if failures else "valid", chain[0],
                    chain[1:-1], [anchor], boring_time(fields["utc_time"]), settings,
                    note="; ".join(filter(None, [trust, fields["key_purpose"]] + failures[:3])))


def boring_crl_cases(suite):
    """pki/crl_unittest.cc: the file name prefix gives the CheckCRL result."""
    listed = re.findall(r'"((?:good|revoked|bad|invalid)[A-Za-z0-9_]*\.pem)"',
                        suite.text("pki/crl_unittest.cc"))
    for path in sorted((suite.root / "pki/testdata/crl_unittest").glob("*.pem")):
        relative = path.relative_to(suite.root).as_posix()
        if path.name not in listed:
            suite.omit(relative, "no expectation")
            continue
        groups = {}
        for label, data in suite.blocks(relative):
            groups.setdefault(label, data)
        issuers = [groups[label] for label in ("CA CERTIFICATE", "CA CERTIFICATE 2")
                   if label in groups]
        upstream = ("valid/unrevoked" if path.name.startswith("good") else
                    "valid/revoked" if path.name.startswith("revoked") else "unknown")
        suite.path_case(f"boringssl/crl/{path.stem}", relative, upstream, groups["CERTIFICATE"],
                        issuers[:-1], issuers[-1:], BORING_CRL_TIME, BORING_CRL_SETTINGS,
                        crls=[groups["CRL"]], revocation=True)


# Hand transcription of the pki/path_builder_unittest.cc tests whose result is
# a validity verdict: (test, target, anchors, intermediates, verdict, limit).
MULTI_ROOT = (
    ("TargetHasNameAndSpkiOfTrustAnchor", "A-by-B", ["A-by-B", "B-by-F"], [], "valid"),
    ("TargetWithSameNameAsTrustAnchorFails", "A-by-B", ["A-by-B"], [], "invalid"),
    ("SelfSignedTrustAnchorSupplementalCert", "B-by-C", ["D-by-D"], ["D-by-D", "C-by-D"],
     "invalid"),
    ("TargetIsSelfSignedTrustAnchor", "E-by-E", ["E-by-E", "F-by-E"], [], "valid"),
    ("TargetDirectlySignedByTrustAnchor", "A-by-B", ["B-by-F"], [], "valid"),
    ("TestLongChain", "A-by-B", ["D-by-D", "C-by-D"], ["B-by-C", "C-by-D"], "valid"),
    ("TestBacktracking", "A-by-B", ["D-by-D"], ["B-by-F", "F-by-E", "B-by-C", "C-by-D"], "valid"),
)
KEY_ROLLOVER = (
    ("TestRolloverOnlyOldRootTrusted", "target", ["oldroot"], ["newint", "rollover"], "valid"),
    ("TestRolloverBothRootsTrusted", "target", ["oldroot", "newroot"],
     ["oldint", "newint", "rollover"], "valid"),
    ("TestAnchorsNoMatchAndNoIssuerSources", "target", ["newroot"], [], "invalid"),
    ("TestMultipleRootMatchesOnlyOneWorks", "target", ["newroot", "oldroot"], ["oldint"],
     "valid"),
    ("TestRolloverLongChain", "target", ["oldroot"], ["newint", "newroot", "rollover"], "valid"),
    ("TestEndEntityIsTrustRoot", "newint", ["newint"], [], "invalid"),
    ("TestEndEntityHasSameNameAndSpkiAsIntermediate", "newroot", ["oldroot"], ["rollover"],
     "invalid"),
    ("TestEndEntityHasSameNameAndSpkiAsTrustAnchor", "newroot", ["rollover"], [], "valid"),
    ("TestDuplicateIntermediates", "target", ["newroot"], ["oldint", "oldint", "newint"],
     "valid"),
    ("TestDuplicateIntermediateAndRoot", "target", ["newroot"], ["oldint", "newroot"],
     "invalid"),
)


def boring_path_builder_cases(suite):
    source = "pki/path_builder_unittest.cc"
    program = suite.text(source)
    directory = "pki/testdata/path_builder_unittest"
    multi = {}
    for path in sorted((suite.root / directory).glob("multi-root-*.pem")):
        multi[path.stem[len("multi-root-"):]] = suite.certificates(
            path.relative_to(suite.root).as_posix())[0]
    old = suite.certificates(f"{CHAIN_DIR}/key-rollover/oldchain.pem")
    long = suite.certificates(f"{CHAIN_DIR}/key-rollover/longrolloverchain.pem")
    rollover = {"target": old[0], "oldint": old[1], "oldroot": old[2], "newint": long[1],
                "newroot": long[2], "rollover": long[3]}
    used = set()

    def add(name, certificates, target, anchors, intermediates, verdict, at, settings=None,
            suffix=""):
        if not re.search(rf"\b{name}\)", program):
            raise AssertionError(f"Missing upstream test: {name}")
        used.add(name)
        suite.path_case(f"boringssl/path_builder/{name}{suffix}", source, verdict,
                        certificates[target], [certificates[x] for x in intermediates],
                        [certificates[x] for x in anchors], at, settings)

    for name, target, anchors, intermediates, verdict in MULTI_ROOT:
        at = BORING_MULTI_ROOT_TIME
        if name == "SelfSignedTrustAnchorSupplementalCert":
            at = "2016-01-01T00:00:00+00:00"
        add(name, multi, target, anchors, intermediates, verdict, at)
    # SetDepthLimit counts the anchor. max_certificates does not.
    for depth, verdict in ((2, "invalid"), (5, "valid")):
        add("TestDepthLimit", multi, "A-by-B", ["D-by-D"], ["B-by-C", "C-by-D"], verdict,
            BORING_MULTI_ROOT_TIME, {"TC_X509_MAX_CERTIFICATES": str(depth - 1)},
            suffix=f"-{depth}")
    for name, target, anchors, intermediates, verdict in KEY_ROLLOVER:
        add(name, rollover, target, anchors, intermediates, verdict, BORING_ROLLOVER_TIME)
    for group, name in re.findall(r"^TEST(?:_F)?\(\s*(\w+),\s*(\w+)\)", program, re.M):
        if name not in used:
            suite.omit(f"{source}#{group}.{name}", "path builder internals")


def boring_verify_cases(suite):
    """pki/verify_unittest.cc chains against the matching Mozilla roots."""
    source = "pki/verify_unittest.cc"
    program = suite.text(source)
    directory = "pki/testdata/verify_unittest"

    def content(name):
        return suite.read(f"{directory}/{name}")

    roots = {}
    for _, data, _ in elements_of(content("mozilla_roots.der")):
        try:
            subject = x509.load_der_x509_certificate(data).subject.public_bytes()
        except ValueError:
            continue
        roots.setdefault(subject, []).append(data)

    def anchors_for(certificates):
        found = []
        for data in certificates:
            issuer = x509.load_der_x509_certificate(data).issuer.public_bytes()
            found += [value for value in roots.get(issuer, []) if value not in found]
        return found

    leaf = content("google-leaf.der")
    google = [content("google-intermediate1.der"), content("google-intermediate2.der")]
    at = "2017-07-10T22:57:24+00:00"  # 1499727444
    for name, intermediates, verdict, settings in (
            ("GoogleChain", google, "valid", None),
            ("GoogleChain-no-intermediates", [], "invalid", None),
            ("ExtraIntermediates", google, "valid", None),
            ("DepthLimit-5", google, "valid", {"TC_X509_MAX_CERTIFICATES": "4"}),
            ("DepthLimit-2", google, "invalid", {"TC_X509_MAX_CERTIFICATES": "1"})):
        suite.path_case(f"boringssl/verify/{name}", source, verdict, leaf, intermediates,
                        anchors_for(google + [leaf]), at, settings)
    lencr = [content("lencr-intermediate-r3.der"), content("lencr-root-x1-cross-signed.der")]
    suite.path_case("boringssl/verify/AllPaths", source, "valid", content("lencr-leaf.der"), lencr,
                    [content("lencr-root-x1.der"), content("lencr-root-dst-x3.der")],
                    "2023-11-08T00:50:11+00:00")  # 1699404611
    converted = {"GoogleChain", "ExtraIntermediates", "AllPaths", "DepthLimit"}
    for group, name in re.findall(r"^TEST(?:_F)?\(\s*(\w+),\s*(\w+)\)", program, re.M):
        if name not in converted:
            suite.omit(f"{source}#{group}.{name}", "other verifier feature")


def boring_parse_cases(suite):
    """pki/parse_certificate_unittest.cc RunCertificateTest inputs."""
    program = suite.text("pki/parse_certificate_unittest.cc")
    whole = set(re.findall(r'RunCertificateTest\("([^"]+)"\)', program))
    directory = suite.root / "pki/testdata/parse_certificate_unittest"
    for path in sorted(directory.rglob("*.pem")):
        relative = path.relative_to(suite.root).as_posix()
        if path.name not in whole or path.parent != directory:
            suite.omit(relative, "partial structure")
            continue
        groups = dict(suite.blocks(relative))
        suite.parse_case(f"boringssl/parse/{path.stem}", relative,
                         "accept" if "TBS CERTIFICATE" in groups else "reject",
                         groups["CERTIFICATE"])


HASHES = {"SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384",
          "SHA512": "SHA-512"}
CURVES = ("secp192r1", "secp256r1", "secp384r1", "secp521r1", "brainpoolP256r1",
          "brainpoolP384r1", "brainpoolP512r1")
RSA_BITS = (1024, 2048, 3072, 4096)


def hash_name(value):
    name = HASHES.get(value.upper().replace("-", "").replace("SHA2", "SHA", 1)
                      if value.upper().startswith("SHA2-") else value.upper().replace("-", ""))
    if not name:
        raise Omit("digest")
    return name


def digest_of(name, message):
    return bytes.fromhex(signature_digest(name, message))


def signature_case(suite, identifier, source, verdict, key, scheme, digest_name, digest,
                   signature, salt=0, mgf=None):
    """Store one digest-level verification in the native readers' line format."""
    if isinstance(key, ec.EllipticCurvePublicKey):
        if scheme != "ecdsa":
            raise Omit("key and algorithm differ")
        if key.curve.name not in CURVES:
            raise Omit("curve")
        point = key.public_bytes(serialization.Encoding.X962,
                                 serialization.PublicFormat.UncompressedPoint)
        fields = ecdsa_fields(key.curve.name, point.hex(), digest.hex(), signature.hex())
        kind = "ecdsa"
    elif isinstance(key, rsa.RSAPublicKey):
        if scheme not in ("v15", "pss"):
            raise Omit("key and algorithm differ")
        numbers = key.public_numbers()
        if key.key_size not in RSA_BITS:
            raise Omit("RSA size")
        n = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
        e = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
        fields = rsa_signature_fields(scheme, n.hex(), e.hex(), digest_name, mgf or digest_name,
                                      salt, digest.hex(), signature.hex())
        kind = "rsa"
    else:
        raise Omit("key type")
    if not digest:
        raise Omit("empty input")
    suite.add(identifier, {"kind": kind, "source": source, "upstream": verdict, "fields": fields})


def boring_signed_data_cases(suite):
    """pki/verify_signed_data_unittest.cc RunTestCase files."""
    program = suite.text("pki/verify_signed_data_unittest.cc")
    expected = dict((name, result) for result, name in
                    re.findall(r'RunTestCase\((SUCCESS|FAILURE),\s*"([^"]+)"\)', program))
    algorithms = {
        "300d06092a864886f70d0101050500": ("v15", "SHA-1"),
        "300d06092a864886f70d01010b0500": ("v15", "SHA-256"),
        "300d06092a864886f70d01010d0500": ("v15", "SHA-512"),
        "300a06082a8648ce3d040302": ("ecdsa", "SHA-256"),
        "300a06082a8648ce3d040304": ("ecdsa", "SHA-512"),
    }
    directory = suite.root / "pki/testdata/verify_signed_data_unittest"
    for path in sorted(directory.glob("*.pem")):
        relative = path.relative_to(suite.root).as_posix()
        try:
            if path.name not in expected:
                raise Omit("no expectation")
            groups = dict(suite.blocks(relative))
            algorithm = groups["ALGORITHM"]
            if algorithm.hex() in algorithms:
                scheme, name = algorithms[algorithm.hex()]
                salt = 0
            elif (path.name.startswith("rsa-pss-sha256") and
                  bytes.fromhex("06092a864886f70d01010a") in algorithm):
                scheme, name, salt = "pss", "SHA-256", algorithm[-1]
            else:
                raise Omit("algorithm identifier")
            key = serialization.load_der_public_key(groups["PUBLIC KEY"])
            canonical = key.public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
            if canonical != groups["PUBLIC KEY"]:
                raise Omit("public key encoding")
            tag, _, signature = elements_of(groups["SIGNATURE"])[0]
            # X.690 section 8.6.2: the first content octet counts unused bits.
            if tag != 3 or signature[0] != 0:
                raise Omit("signature BIT STRING")
            signature_case(suite, f"boringssl/signed_data/{path.stem}", relative,
                           "valid" if expected[path.name] == "SUCCESS" else "invalid", key,
                           scheme, name, digest_of(name, groups["DATA"]), signature[1:],
                           salt)
        except Omit as error:
            suite.omit(relative, error)
        except (ValueError, KeyError, UnsupportedAlgorithm):
            suite.omit(relative, "key encoding")


# EVP stanza files ---------------------------------------------------------

def stanzas(text):
    """Yield (line number, [(key, value)]) blocks, with PEM keys as values."""
    lines = iter(enumerate(text.splitlines(), 1))
    block, start = [], 0
    for number, line in lines:
        line = line.strip()
        if not line:
            if block:
                yield start, block
            block = []
            continue
        if line.startswith("#"):
            continue
        if line.startswith("-----BEGIN"):
            body = [line]
            for _, inner in lines:
                body.append(inner.strip())
                if inner.startswith("-----END"):
                    break
            block.append(("PEM", "\n".join(body) + "\n"))
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)\s*(?:=|:)?\s*(.*)$", line)
        if not match:
            continue
        if not block:
            start = number
        block.append((match[1], match[2]))
    if block:
        yield start, block


def octets(value):
    if value.startswith('"'):
        return value[1:-1].encode("utf-8").decode("unicode_escape").encode("latin-1")
    return bytes.fromhex(value)


def public_key(pem=None, der=None):
    if der is not None:
        return serialization.load_der_public_key(der)
    if "PRIVATE KEY" in pem:
        return serialization.load_pem_private_key(pem.encode(), None).public_key()
    return serialization.load_pem_public_key(pem.encode())


def evp_cases(suite, relative, prefix):
    """Convert the signature verification stanzas of one EVP test file."""
    openssl = suite.name == "openssl"
    keys = {}
    operations = ("Verify", "DigestVerify", "OneShotDigestVerify", "VerifyMessage")
    for line, block in stanzas(suite.text(relative)):
        fields = dict(block)
        head, name = block[0]
        try:
            if head in ("Key", "PrivateKey", "PublicKey"):
                if "PEM" in fields:
                    keys[name] = public_key(pem=fields["PEM"])
                elif "SPKI" in fields and "Error" not in fields:
                    keys[name] = public_key(der=bytes.fromhex(fields["SPKI"]))
                continue
            if head == "PrivPubKeyPair":
                first, _, second = name.partition(":")
                keys.setdefault(second, keys.get(first))
                continue
        except Exception:  # an unreadable key leaves its cases omitted
            continue
        if head not in operations:
            continue
        item = f"{relative}:{line}"
        try:
            key = keys.get(fields.get("Key", name)) or keys.get(name)
            if key is None:
                raise Omit("key")
            controls = {}
            for field, value in block:
                if field == "Ctrl":
                    option, _, setting = value.partition(":")
                    controls[option] = setting
            if "Ncopy" in fields or "Count" in fields:
                raise Omit("repeated input")
            result = fields.get("Result", fields.get("Error"))
            if openssl:
                if result not in (None, "VERIFY_ERROR"):
                    raise Omit("API error result")
                digest_text = controls.get("digest") or controls.get("rsa_digest")
                padding = controls.get("rsa_padding_mode", "pkcs1").lower()
                salt_text = controls.get("rsa_pss_saltlen")
                mgf_text = controls.get("rsa_mgf1_md")
                if head in ("DigestVerify", "OneShotDigestVerify"):
                    digest_text = name
                elif head == "VerifyMessage":
                    match = re.fullmatch(r"(?:RSA-|ECDSA-)(SHA[0-9-]+)", name)
                    if not match:
                        raise Omit("signature algorithm name")
                    digest_text = match[1]
                if not set(controls) <= {"digest", "rsa_digest", "rsa_padding_mode",
                                         "rsa_pss_saltlen", "rsa_mgf1_md"}:
                    raise Omit("control")
            else:
                digest_text = fields.get("Digest")
                padding = fields.get("RSAPadding", "PKCS1").lower()
                salt_text = fields.get("PSSSaltLength")
                mgf_text = fields.get("MGF1Digest")
                if "OAEPDigest" in fields:
                    raise Omit("control")
            if not digest_text:
                raise Omit("no digest")
            digest_name = hash_name(digest_text)
            # evp_test.c concatenates repeated Input lines.
            message = b"".join(octets(value) for field, value in block if field == "Input")
            digest = message if head == "Verify" else digest_of(digest_name, message)
            # The library reports a digest of another length as an argument
            # error, and the signature readers accept only verify results.
            if len(digest) != len(digest_of(digest_name, b"")):
                raise Omit("digest length")
            signature = octets(fields.get("Output", ""))
            mgf = hash_name(mgf_text) if mgf_text else digest_name
            salt = 0
            if isinstance(key, ec.EllipticCurvePublicKey):
                scheme = "ecdsa"
            elif padding == "pkcs1":
                scheme = "v15"
            elif padding == "pss":
                scheme = "pss"
                width = len(digest_of(digest_name, b""))
                if salt_text is None and openssl:
                    raise Omit("automatic salt length")
                if salt_text in (None, "digest", "-1"):
                    salt = width
                elif salt_text.isdigit():
                    salt = int(salt_text)
                else:
                    raise Omit("automatic salt length")
            else:
                raise Omit("padding")
            signature_case(suite, f"{prefix}:{line}", relative,
                           "invalid" if result else "valid", key, scheme, digest_name, digest,
                           signature, salt, mgf)
        except Omit as error:
            suite.omit(item, error)
        except (ValueError, UnsupportedAlgorithm):
            suite.omit(item, "unreadable stanza")


# pki/name_constraints_unittest.cc and pki/verify_name_match_unittest.cc ----

SAN_OID = "551d11"
# GeneralName CHOICE tags (RFC 5280 section 4.2.1.6).
DNS_NAME, DIRECTORY_NAME, IP_ADDRESS = 0x82, 0xa4, 0x87


def names_certificate(subject, san=None):
    """An unsigned certificate that carries one subject and subjectAltName value.
    TC_X509_certificate_names_check reads names and checks no signature. The
    subjectAltName of an empty subject is critical (RFC 5280 section 4.2.1.6)."""
    critical = 0xff if subject == seq() else None
    extensions = None if san is None else [extension(SAN_OID, san, critical)]
    return certificate(subject=subject, extensions=extensions, key_kind="ec", bits=256)


def upstream_pem(suite, relative, label):
    """One PEM block whose text may follow a description, possibly empty."""
    body = re.search(rf"-----BEGIN {label}-----(.*?)-----END {label}-----",
                     suite.text(relative), re.S)
    if not body:
        raise AssertionError(f"Missing {label}: {relative}")
    return base64.b64decode(body[1])


def cxx_tests(program):
    """Yield (test name, body) for each gtest case, with comments removed."""
    program = re.sub(r"(?m)^\s*//.*$|\s//[^\"\n]*$|/\*.*?\*/", "", program)
    heads = list(re.finditer(r"(?m)^TEST(?:_P|_F)?\(\s*\w+,\s*(\w+)\)\s*\{", program))
    for head in heads:
        yield head[1], program[head.end():program.index("\n}\n", head.end())]


QUERY = re.compile(
    r"LoadTest(?P<load>NameConstraint|Name|SubjectAltName)\(\s*\"(?P<file>[^\"]+)\",\s*&(?P<var>\w+)"
    r"|EXPECT_(?P<expect>TRUE|FALSE|EQ)\((?P<call>.*)\)$"
    r"|constraints_der = (?P<empty>\"\")", re.S)
NC_DIR = "pki/testdata/name_constraints_unittest"


def name_constraint_query(call, names, san):
    """Return the certificate that asks the question of one upstream call."""
    if match := re.fullmatch(r'name_constraints->IsPermittedDNSName\(\s*"([^"]*)"\s*\)', call):
        return match[1] or "empty", names_certificate(seq(), seq(tlv(DNS_NAME, match[1].encode())))
    if match := re.fullmatch(r"name_constraints->IsPermittedDirectoryName\(\s*"
                             r"SequenceValueFromString\((\w+)\)\)", call):
        file, data = names[match[1]]
        return file, names_certificate(seq(), seq(tlv(DIRECTORY_NAME, data)))
    if match := re.fullmatch(r"name_constraints->IsPermittedIP\(\s*der::Input\(\s*"
                             r"IPAddress\(([0-9A-Fa-fx,\s]+)\)\)\)", call):
        address = bytes(int(value, 0) for value in match[1].split(","))
        return address.hex(), names_certificate(seq(), seq(tlv(IP_ADDRESS, address)))
    if match := re.fullmatch(r"IsPermittedCert\(name_constraints\.get\(\),\s*"
                             r"(?:der::Input\(\)|SequenceValueFromString\((\w+)\)),\s*"
                             r"(san\.get\(\)|nullptr)[^)]*\)", call, re.S):
        file, subject = names[match[1]] if match[1] else (None, seq())
        label = "+".join(filter(None, (file, san[0] if match[2] == "san.get()" else None)))
        return label, names_certificate(subject, san[1] if match[2] == "san.get()" else None)
    return None


# dnsname.pem holds one base with a trailing period, which makes the whole
# extension invalid here. A copy without it reaches the other DNS rules.
TRAILING_DOT_BASE = b"permitted.example3.com."


def without_bases(constraints, drop):
    """The NameConstraints value without the subtrees whose base drop(tag, value) selects."""
    return seq(*(tlv(tag, b"".join(subtree for _, subtree, value in elements_of(subtrees)
                                   if not drop(*elements_of(value)[0][::2])))
                 for tag, _, subtrees in elements_of(elements_of(constraints)[0][2])))


def boring_name_constraint_cases(suite):
    source = "pki/name_constraints_unittest.cc"
    used = set()

    def data(file, label):
        used.add(file)
        return upstream_pem(suite, f"{NC_DIR}/{file}", label)

    for test, body in cxx_tests(suite.text(source)):
        # These tests build or edit their input in C++.
        if "CBB" in body or ".replace(" in body:
            suite.omit(f"{source}#{test}", "input built in the test")
            continue
        constraints, names, san, seen = None, {}, None, {}

        def add(label, verdict, leaf):
            label = f"{test}/{label.replace('.pem', '')}"
            seen[label] = seen.get(label, 0) + 1
            suffix = f"-{seen[label]}" if seen[label] > 1 else ""
            identifier = f"boringssl/name_constraints/{label}{suffix}"
            suite.name_case(identifier, source, verdict, "names", constraints[1], leaf)
            if constraints[0] == "dnsname.pem" and "example3" not in label:
                trimmed = without_bases(constraints[1],
                                        lambda _, value: value == TRAILING_DOT_BASE)
                suite.name_case(f"{identifier}/without-trailing-period-base", source, verdict,
                                "names", trimmed, leaf, note="Derived constraint list")

        for statement in body.split(";"):
            match = QUERY.search(statement.strip())
            if not match:
                if re.search(r"EXPECT|IsPermitted", statement):
                    raise AssertionError(f"Unread statement in {test}: {statement.strip()}")
                continue
            if match["load"] == "NameConstraint":
                constraints = match["file"], data(match["file"], "NAME CONSTRAINTS")
            elif match["load"] == "Name":
                names[match["var"]] = match["file"], data(match["file"], "NAME")
            elif match["load"]:
                san = match["file"], data(match["file"], "SUBJECT ALTERNATIVE NAME")
            elif match["empty"]:
                constraints = "empty", b""
            elif match["expect"] == "EQ" and "constrained_name_types" in match["call"]:
                continue
            else:
                expect, call = match["expect"], " ".join(match["call"].split())
                # EXPECT_EQ(!is_critical(), ...) is false for a critical extension, and
                # the name check applies each list whatever its criticality.
                if expect == "EQ":
                    if not call.startswith("!is_critical(), "):
                        raise AssertionError(f"Unread statement in {test}: {statement.strip()}")
                    expect, call = "FALSE", call[len("!is_critical(), "):]
                if call.startswith("NameConstraints::Create("):
                    if expect != "FALSE":
                        raise AssertionError(f"Unread creation in {test}")
                    add(constraints[0], "invalid", names_certificate(seq()))
                    continue
                query = name_constraint_query(call, names, san)
                if not query:
                    raise AssertionError(f"Unread query in {test}: {call}")
                add(query[0], "permitted" if expect == "TRUE" else "denied", query[1])
    for path in sorted((suite.root / NC_DIR).iterdir()):
        if path.name not in used:
            suite.omit(f"{NC_DIR}/{path.name}",
                       "generator script" if path.suffix == ".py" else "unreferenced file")


MATCH_DIR = "pki/testdata/verify_name_match_unittest"
VALUE_TYPES = ("PRINTABLESTRING", "T61STRING", "UTF8", "BMPSTRING", "UNIVERSALSTRING")
UNICODE_TYPES = ("PRINTABLESTRING", "UTF8", "BMPSTRING", "UNIVERSALSTRING")
MANGLES = ("unmangled", "case_swap", "extra_whitespace")


def boring_name_match_cases(suite):
    """Transcription of pki/verify_name_match_unittest.cc."""
    source = "pki/verify_name_match_unittest.cc"
    program = suite.text(source)
    used = set()

    def load(prefix, value_type, suffix):
        file = f"{prefix}-{value_type}-{suffix}"
        used.add(f"{file}.pem")
        return file, upstream_pem(suite, f"{MATCH_DIR}/names/{file}.pem", "NAME")

    def add(test, kind, left, right, verdict):
        identifier = f"boringssl/name_match/{test}/{left[0]}~{right[0]}"
        if identifier not in suite.cases:
            suite.name_case(identifier, source, verdict, kind, left[1], right[1])

    def both(test, left, right, verdict):
        add(test, "equal", left, right, verdict)
        add(test, "equal", right, left, verdict)

    def verdict_of(matched):
        return "match" if matched else "mismatch"

    for value_type in VALUE_TYPES:
        for mangle in MANGLES:
            plain = load("ascii", value_type, mangle)
            attr = load("ascii", value_type, f"{mangle}-extra_attr")
            rdn = load("ascii", value_type, f"{mangle}-extra_rdn")
            dupe = load("ascii", value_type, f"{mangle}-dupe_attr")
            for name in (plain, attr, rdn, dupe):
                add("ExactEquality", "equal", name, name, "match")
            both("ExtraAttr", plain, attr, "mismatch")
            both("DupeAttr", dupe, attr, "mismatch")
            both("ExtraRdn", plain, rdn, "mismatch")
        normal = load("ascii", value_type, "unmangled")
        for mangle, test in (("case_swap", "CaseInsensitivity"),
                             ("extra_whitespace", "CollapseWhitespace")):
            both(test, normal, load("ascii", value_type, mangle),
                 verdict_of(value_type != "T61STRING"))
    for first in VALUE_TYPES:
        for second in VALUE_TYPES:
            comparable = first == second or {first, second} <= set(UNICODE_TYPES)
            names = {(kind, suffix): load("ascii", kind, f"unmangled{suffix}")
                     for kind in (first, second) for suffix in ("", "-extra_rdn", "-extra_attr")}
            add("DifferingTypes", "equal", names[first, ""], names[second, ""],
                verdict_of(comparable))
            for one, two in ((first, second), (second, first)):
                add("Subtree", "within", names[one, ""], names[two, ""], verdict_of(comparable))
                add("Subtree", "within", names[one, "-extra_rdn"], names[two, ""],
                    verdict_of(comparable))
                add("Subtree", "within", names[one, ""], names[two, "-extra_rdn"], "mismatch")
                add("Subtree", "within", names[one, "-extra_attr"], names[two, ""], "mismatch")
                add("Subtree", "within", names[one, ""], names[two, "-extra_attr"], "mismatch")
    for prefix, types in (("unicode_bmp", ("UTF8", "BMPSTRING", "UNIVERSALSTRING")),
                          ("unicode_supplementary", ("UTF8", "UNIVERSALSTRING"))):
        for first in types:
            for second in types:
                add("UnicodeConversion", "equal", load(prefix, first, "unmangled"),
                    load(prefix, second, "unmangled"), "match")
    # FailOnInvalid*StringChars sweeps every byte value. These are the samples.
    for test, value_type, suffix, marker, samples in (
            ("PrintableStringChars", "PRINTABLESTRING", "unmangled", b"0123456789",
             (0x00, 0x21, 0x22, 0x23, 0x40, 0x5f, 0x7f, 0x80, 0xff)),
            ("IA5StringChars", "mixed", "rdn_dupetype_sorting_1", b"eXaMple",
             (0x00, 0x7f, 0x80, 0xff))):
        file, data = load("ascii", value_type, suffix)
        at = data.index(marker)
        for value in samples:
            changed = f"{file}-{value:02x}", data[:at] + bytes([value]) + data[at + 1:]
            valid = value_type == "mixed" and value < 0x80
            add(test, "equal", changed, changed, "match" if valid else "invalid")
    suite.omit(f"{source}#FailOnInvalidStringCharsSweep", "remaining byte sweep")
    file, data = load("unicode_bmp", "BMPSTRING", "unmangled")
    surrogates = f"{file}-surrogates", data.replace(b"\x67\x71\x4e\xac", b"\xd8\x35\xdc\x00", 1)
    add("BmpStringSurrogates", "equal", surrogates, surrogates, "invalid")
    for kind, suffix in (("AttributeTypeAndValue", "extradata"),
                         ("AttributeTypeAndValue", "onlyOneElement"),
                         ("AttributeTypeAndValue", "empty"),
                         ("AttributeTypeAndValue", "badAttributeType"),
                         ("AttributeTypeAndValue", "setNotSequence"),
                         ("RDN", "sequenceInsteadOfSet"), ("RDN", "empty")):
        bad = load("invalid", kind, suffix)
        add("InvalidData", "equal", bad, bad, "invalid")
    plain = load("ascii", "PRINTABLESTRING", "unmangled")
    empty = load("valid", "Name", "empty")
    add("EmptyName", "equal", empty, empty, "match")
    both("EmptyName", empty, plain, "mismatch")
    add("EmptyName", "within", empty, empty, "match")
    add("EmptyName", "within", plain, empty, "match")
    add("EmptyName", "within", empty, plain, "mismatch")
    bad = load("invalid", "RDN", "empty")
    for left, right in ((plain, bad), (bad, plain), (bad, bad)):
        add("SubtreeInvalid", "within", left, right, "invalid")
    both("RDNSorting", load("ascii", "PRINTABLESTRING", "rdn_sorting_1"),
         load("ascii", "PRINTABLESTRING", "rdn_sorting_2"), "match")
    both("RDNSortingDuplicateTypes", load("ascii", "mixed", "rdn_dupetype_sorting_1"),
         load("ascii", "mixed", "rdn_dupetype_sorting_2"), "match")
    for test in ("TestEverything", "NormalizeCustom"):
        if test not in program:
            raise AssertionError(f"Missing upstream test: {test}")
        suite.omit(f"{source}#{test}", "normalized output")
    for path in sorted((suite.root / MATCH_DIR).rglob("*")):
        relative = path.relative_to(suite.root / MATCH_DIR).as_posix()
        if path.is_file() and path.name not in used:
            suite.omit(f"{MATCH_DIR}/{relative}",
                       "generator script" if "scripts/" in relative else "unreferenced file")


# pki/ocsp_unittest.cc ----------------------------------------------------

OCSP_DIR = "pki/testdata/ocsp_unittest"
BORING_OCSP_AT = "20170305000000"  # kVerifyTime
BORING_OCSP_MAX_AGE = "604800"  # kOCSPAgeOneWeek
# Both suites sign most responses with SHA-1, and their delegated responder
# certificates break profile rules such as authorityKeyIdentifier (RFC 5280
# section 4.2.1.1). Every OCSP case allows both, so a rejection upstream expects
# is not reached for either reason.
OCSP_FLAGS = str(ALLOW_SHA1 | ALLOW_PROFILE_VIOLATIONS)


def boring_ocsp_cases(suite):
    source = "pki/ocsp_unittest.cc"
    table = re.findall(r'\{"([\w.]+\.pem)",\s*OCSPRevocationStatus::(\w+),', suite.text(source))
    used = set()
    for file, status in table:
        used.add(file)
        relative = f"{OCSP_DIR}/{file}"
        inputs = [upstream_pem(suite, relative, label)
                  for label in ("OCSP RESPONSE", "CERTIFICATE", "CA CERTIFICATE")]
        suite.message_case(f"boringssl/ocsp/{file[:-4]}", relative,
                           {"GOOD": "good", "REVOKED": "revoked", "UNKNOWN": "rejected"}[status],
                           "ocsp", inputs,
                           (BORING_OCSP_AT, BORING_OCSP_MAX_AGE, OCSP_FLAGS))
    for path in sorted((suite.root / OCSP_DIR).iterdir()):
        if path.name not in used:
            reason = ("generator script" if path.suffix in (".go", ".py") else
                      "private key" if path.suffix == ".key" else "unreferenced file")
            suite.omit(f"{OCSP_DIR}/{path.name}", reason)


BORING_OMITTED_DIRECTORIES = {
    "certificate_policies_unittest": "extension value reader",
    "cert_issuer_source_static_unittest": "path builder internals",
    "nist-pkits": "vendored PKITS",
}


def convert_boringssl(suite):
    for path in sorted((suite.root / CHAIN_DIR).rglob("*.test")):
        try:
            boring_chain_case(suite, path)
        except Omit as error:
            suite.omit(path.relative_to(suite.root).as_posix(), error)
    for path in sorted((suite.root / CHAIN_DIR / "pkits_errors").glob("*")):
        suite.omit(path.relative_to(suite.root).as_posix(), "PKITS expectations")
    boring_crl_cases(suite)
    boring_path_builder_cases(suite)
    boring_verify_cases(suite)
    boring_parse_cases(suite)
    boring_signed_data_cases(suite)
    boring_name_constraint_cases(suite)
    boring_name_match_cases(suite)
    boring_ocsp_cases(suite)
    for path in sorted((suite.root / "crypto/evp/test").glob("*.txt")):
        relative = path.relative_to(suite.root).as_posix()
        if path.name in ("rsa_tests.txt", "ec_tests.txt", "evp_tests.txt"):
            evp_cases(suite, relative, f"boringssl/evp/{path.stem}")
        else:
            suite.omit(relative, "other algorithm")
    for directory, reason in BORING_OMITTED_DIRECTORIES.items():
        suite.omit(f"pki/testdata/{directory}", reason)
    suite.omit("crypto/cipher/test", "symmetric vectors")
    suite.omit("crypto/rsa/test", "key size fixtures")
    suite.omit("crypto/fipsmodule", "repeats NIST vectors")


# OpenSSL ------------------------------------------------------------------

RECIPE = "test/recipes/25-test_verify.t"
OPENSSL_PURPOSES = {
    "": None, "any": None, "sslserver": SERVER_AUTH, "sslclient": CLIENT_AUTH,
    "smimesign": EMAIL_PROTECTION, "smimeencrypt": EMAIL_PROTECTION,
    "timestampsign": TIME_STAMPING, "codesign": CODE_SIGNING, "ocsphelper": OCSP_SIGNING,
}
PERL_TOKEN = re.compile(
    r'\s*(?:"((?:[^"\\]|\\.)*)"|\'([^\']*)\'|qw\(([^)]*)\)|qw/([^/]*)/|([\[\](),])|([^\s\[\](),]+))')


def perl_arguments(text):
    """Parse a literal Perl argument list into strings and lists."""
    stack, position = [[]], 0
    text = text.strip()
    while position < len(text):
        match = PERL_TOKEN.match(text, position)
        if not match:
            raise Omit("expression")
        position = match.end()
        double, single, words, slashed, punctuation, other = match.groups()
        if double is not None:
            if re.search(r"(?<!\\)[$@]", double):
                raise Omit("variable argument")
            stack[-1].append(double)
        elif single is not None:
            stack[-1].append(single)
        elif words is not None or slashed is not None:
            values = (words if words is not None else slashed).split()
            # qw() splices its words into the enclosing list.
            stack[-1].extend(values)
        elif punctuation == "[":
            stack.append([])
        elif punctuation == "]":
            value = stack.pop()
            stack[-1].append(value)
        elif punctuation in (",", "(", ")"):
            if punctuation != ",":
                raise Omit("expression")
        else:
            if other == "=>":
                raise Omit("expression")
            if not re.fullmatch(r"-?\d+", other):
                raise Omit("variable argument")
            stack[-1].append(other)
    return stack[0]


def perl_calls(program):
    """Yield (negated, argument text, description, line) for each verify() call."""
    program = re.sub(r"(?m)^\s*#.*$", "", program)
    program = re.sub(r"(?m)([,;\])]) *#[^\n\"']*$", r"\1", program)
    for match in re.finditer(r"(?<![\w.])(!\s*)?\bverify\(", program):
        if program[:match.start()].rstrip().endswith("sub"):
            continue
        depth, position, quote = 1, match.end(), None
        while depth:
            char = program[position]
            if quote:
                if char == "\\":
                    position += 1
                elif char == quote:
                    quote = None
            elif char in "\"'":
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            position += 1
        description = re.match(r'\s*,\s*"((?:[^"\\]|\\.)*)"', program[position:])
        yield (bool(match[1]), program[match.end():position - 1],
               description[1] if description else "", program.count("\n", 0, match.start()) + 1)


def openssl_case(suite, identifier, negated, text, description, used):
    arguments = perl_arguments(text)
    if len(arguments) < 3 or not isinstance(arguments[2], list):
        raise Omit("expression")
    target, purpose, trusted = arguments[:3]
    untrusted = arguments[3] if len(arguments) > 3 else []
    options = list(arguments[4:])
    files = {"target": [target], "trusted": trusted, "untrusted": untrusted}
    at, settings, policies, flags, crl_files, check = OPENSSL_TIME, {}, [], 0, [], False
    while options:
        option = options.pop(0)
        if option == "-attime":
            at = datetime.fromtimestamp(int(options.pop(0)), timezone.utc).isoformat()
        elif option == "-auth_level":
            if options.pop(0) not in ("0", "1"):
                raise Omit("security level")
        elif option == "-purpose":
            purpose = options.pop(0)
        elif option == "-verify_depth":
            settings["TC_X509_MAX_CERTIFICATES"] = str(
                min(int(options.pop(0)) + 1, MAX_PATH_CERTIFICATES))
        elif option in ("-x509_strict", "-check_ss_sig", "-trusted_first", "-no_alt_chains",
                        "-partial_chain", "-policy_check", "-no-CAfile", "-no-CApath",
                        "-no-CAstore"):
            pass
        elif option == "-explicit_policy":
            flags |= constants.X509_PATH_REQUIRE_EXPLICIT_POLICY
        elif option == "-inhibit_map":
            flags |= constants.X509_PATH_INHIBIT_MAPPING
        elif option == "-inhibit_any":
            flags |= constants.X509_PATH_INHIBIT_ANY_POLICY
        elif option == "-policy":
            value = options.pop(0)
            if not re.fullmatch(r"[0-9.]+", value):
                raise Omit("named policy")
            policies.append(oid(value)[2:].hex())
        elif option == "-crl_check":
            check = True
        elif option == "-CRLfile":
            crl_files.append(options.pop(0))
        else:
            raise Omit(f"option {option}")
    if purpose not in OPENSSL_PURPOSES:
        raise Omit("purpose")
    if OPENSSL_PURPOSES[purpose]:
        settings["TC_X509_PURPOSE"] = OPENSSL_PURPOSES[purpose]
    for index, value in enumerate(policies):
        settings[f"TC_X509_POLICY_{index}"] = value
    if flags:
        settings["TC_X509_FLAGS"] = str(flags)
    loaded = {}
    for key, names in files.items():
        loaded[key] = []
        for name in names:
            relative = f"test/certs/{name}.pem"
            if not (suite.root / relative).is_file():
                # Generated by the recipe, or named by it and absent upstream.
                raise Omit("certificate file absent")
            used.add(relative)
            certificates = suite.certificates(relative)
            loaded[key] += certificates if key != "target" else certificates[:1]
    crls = []
    for name in crl_files:
        relative = f"test/certs/{name}"
        if not (suite.root / relative).is_file():
            raise Omit("generated CRL")
        used.add(relative)
        crls += [data for label, data in suite.blocks(relative) if label == "X509 CRL"]
    if not loaded["trusted"]:
        raise Omit("no trust anchor")
    if check:
        settings.update(CRL_ORDER)
        upstream = "invalid" if negated else "valid/unrevoked"
    else:
        upstream = "invalid" if negated else "valid"
    suite.path_case(identifier, RECIPE, upstream, loaded["target"][0], loaded["untrusted"],
                    loaded["trusted"], at, settings, crls=crls, revocation=check,
                    note=description)


# Every 25-test_verify.t case with an ncca1 or ncca2 constraint meets a mailbox
# constraint and ends there. These check one leaf against one CA's lists
# without the rfc822Name subtrees, for the hostname and IP address rules.
# badalt1, badalt3 and badalt4 break only a mail rule and have no entry.
OPENSSL_HOST_AND_IP = (
    ("alt1", "ncca1", "permitted"), ("alt2", "ncca2", "permitted"),
    ("alt3", "ncca1", "permitted"), ("alt3", "ncca3", "permitted"),
    ("badalt2", "ncca2", "denied"), ("badalt5", "ncca1", "denied"),
    ("badalt6", "ncca1", "permitted"), ("badalt7", "ncca1", "permitted"),
    ("badalt8", "ncca1", "denied"), ("badalt9", "ncca1", "permitted"),
    ("badalt9", "ncca3", "denied"), ("badalt10", "ncca3", "denied"),
)


def openssl_host_and_ip_cases(suite):
    for leaf, issuer, verdict in OPENSSL_HOST_AND_IP:
        source = f"test/certs/{leaf}-cert.pem"
        authority = x509.load_der_x509_certificate(
            suite.certificates(f"test/certs/{issuer}-cert.pem")[0])
        constraints = authority.extensions.get_extension_for_class(x509.NameConstraints).value
        suite.name_case(f"openssl/name_constraints/{leaf}-{issuer}", source, verdict, "names",
                        without_bases(constraints.public_bytes(), lambda tag, _: tag == 0x81),
                        suite.certificates(source)[0], note="Derived constraint list")


# test/recipes/80-test_ocsp.t ---------------------------------------------

OCSP_RECIPE = "test/recipes/80-test_ocsp.t"
OCSP_DIRECTORY = "test/ocsp-tests"
OPENSSL_OCSP_TIME = "20121219000000"  # -attime 1355875200
# One hour after the later of producedAt and the first thisUpdate, every
# response is current.
OPENSSL_OCSP_AGE = str(400 * 86400)


def openssl_ocsp_cases(suite):
    """Convert each test_ocsp call that names one issuer certificate. The recipe
    checks no target certificate in most calls, so the case adds the one the
    response family was made for."""
    program = re.sub(r"(?m)^\s*#.*$", "", suite.text(OCSP_RECIPE))
    used, seen = set(), {}
    for match in re.finditer(r'(?<!sub )\btest_ocsp\(((?:"[^"]*"|[^";])*)\);', program):
        arguments = perl_arguments(match[1].replace("undef", '""'))
        title, response, issuer, untrusted = arguments[:4]
        expected, no_checks = arguments[4], arguments[5]
        key = f"{response[:-4]}-{issuer[:-4]}"
        seen[key] = seen.get(key, 0) + 1
        item = f"{OCSP_RECIPE}#{key}-{seen[key]}"
        if no_checks != "0":
            suite.omit(item, "option -no_cert_checks")
            continue
        if untrusted not in ("", issuer):
            suite.omit(item, "OCSP path building")
            continue
        family = response[:-4].split("_")[-1]
        certificate_file = next((suite.root / OCSP_DIRECTORY).glob(f"{family}_Cert_*.pem")).name
        paths = [f"{OCSP_DIRECTORY}/{name}" for name in (response, certificate_file, issuer)]
        used.update(paths)
        encoded = base64.b64decode(b"".join(suite.read(paths[0]).split()))
        certificates = [suite.certificates(path)[0] for path in paths[1:]]
        if len(arguments) > 7:
            at = OPENSSL_OCSP_TIME
        else:
            original = base64.b64decode(b"".join(
                suite.read(f"{OCSP_DIRECTORY}/{family}.ors").split()))
            answer = ocsp.load_der_ocsp_response(original)
            latest = max(answer.produced_at_utc, next(iter(answer.responses)).this_update_utc)
            at = f"{latest + timedelta(hours=1):%Y%m%d%H%M%S}"
        suite.message_case(f"openssl/ocsp/{key}" + (f"-{seen[key]}" if seen[key] > 1 else ""),
                           OCSP_RECIPE, "rejected" if expected != "0" else "good", "ocsp",
                           [encoded, *certificates], (at, OPENSSL_OCSP_AGE, OCSP_FLAGS), title)
    for path in sorted((suite.root / OCSP_DIRECTORY).iterdir()):
        relative = f"{OCSP_DIRECTORY}/{path.name}"
        if relative not in used:
            suite.omit(relative, "private key" if path.stem.endswith("-key") else
                       "unreferenced file")
    # The remaining subtests answer requests that they generate.
    suite.omit(f"{OCSP_RECIPE}#generated-responses", "generated at run time")
    for path in sorted((suite.root / "test/recipes/80-test_ocsp_data").iterdir()):
        suite.omit(path.relative_to(suite.root).as_posix(), "OCSP API test input")


# test/recipes/80-test_cms.t ----------------------------------------------

CMS_DIRECTORY = "test/recipes/80-test_cms_data"
CMS_SIGNER = "test/smime-certs/smrsa1.pem"


def openssl_cms_cases(suite):
    """@incorrect_attribute_cms_test lists signed messages that must not verify."""
    listed = re.search(r"@incorrect_attribute_cms_test = \((.*?)\);",
                       suite.text("test/recipes/80-test_cms.t"), re.S)
    names = re.findall(r'"([\w.]+)"', listed[1])
    signer = suite.certificates(CMS_SIGNER)[0]
    suite.omit("test/recipes/80-test_cms.t#generated-messages", "generated at run time")
    for name in names:
        suite.message_case(f"openssl/cms/{name[:-4]}", f"{CMS_DIRECTORY}/{name}", "rejected",
                           "cms", [suite.read(f"{CMS_DIRECTORY}/{name}"), signer])
    for path in sorted((suite.root / CMS_DIRECTORY).iterdir()):
        if path.name not in names:
            suite.omit(f"{CMS_DIRECTORY}/{path.name}", "CMS decryption or attribute printing")


def convert_openssl(suite):
    openssl_host_and_ip_cases(suite)
    used, seen = set(), {}
    for negated, text, description, line in perl_calls(suite.text(RECIPE)):
        slug = re.sub(r"[^A-Za-z0-9]+", "-", description).strip("-").lower() or f"line-{line}"
        seen[slug] = seen.get(slug, 0) + 1
        if seen[slug] > 1:
            slug += f"-{seen[slug]}"
        try:
            openssl_case(suite, f"openssl/verify/{slug}", negated, text, description, used)
        except Omit as error:
            suite.omit(f"{RECIPE}:{line} {description}", error)
        except (ValueError, IndexError):
            suite.omit(f"{RECIPE}:{line} {description}", "expression")
    for path in sorted((suite.root / "test/certs").iterdir()):
        relative = path.relative_to(suite.root).as_posix()
        if path.is_file() and relative not in used:
            suite.omit(relative, "unreferenced file")
    # smime-certs are the signing certificates of the CMS tests.
    for path in sorted((suite.root / "test/smime-certs").glob("*.pem")):
        relative = path.relative_to(suite.root).as_posix()
        try:
            for index, data in enumerate(suite.certificates(relative)):
                suite.parse_case(f"openssl/smime/{path.stem}-{index}", relative, "accept", data)
        except Omit as error:
            suite.omit(relative, error)
    for path in sorted((suite.root / "test/d2i-tests").iterdir()):
        relative = path.relative_to(suite.root).as_posix()
        if path.name == "bad_cert.der":
            suite.parse_case("openssl/d2i/bad_cert", relative, "reject", suite.read(relative))
        else:
            suite.omit(relative, "ASN.1 type fixture")
    openssl_ocsp_cases(suite)
    openssl_cms_cases(suite)
    for path in sorted((suite.root / "test/recipes/30-test_evp_data").glob("*.txt")):
        relative = path.relative_to(suite.root).as_posix()
        if (re.match(r"evppkey_(rsa|rsa_common|rsa_sigalg|ecdsa|ecdsa_sigalg|ecc)\.txt$",
                     path.name)):
            evp_cases(suite, relative, f"openssl/evp/{path.stem}")
        else:
            suite.omit(relative, "other algorithm")


def checkout(name, directory):
    info = SUITES[name]
    target = directory / name
    subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--no-checkout",
                    info["repository"], str(target)], check=True)
    subprocess.run(["git", "-C", str(target), "sparse-checkout", "set", "--no-cone",
                    *info["paths"]], check=True)
    subprocess.run(["git", "-C", str(target), "checkout", "-q", info["commit"]], check=True)


def verify_checkout(name, path):
    head = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()
    changed = subprocess.run(["git", "-C", str(path), "status", "--porcelain"], check=True,
                             capture_output=True, text=True).stdout
    if head != SUITES[name]["commit"] or changed:
        raise SystemExit(f"{path} is not a clean checkout of {SUITES[name]['commit']}")


def write(suite, output):
    directory = output / suite.name
    directory.mkdir(parents=True, exist_ok=True)
    license_name = SUITES[suite.name]["license"]
    shutil.copyfile(suite.root / license_name, directory / license_name)
    text = json.dumps(suite.document(), indent=1, sort_keys=False) + "\n"
    if "PRIVATE KEY" in text:
        raise AssertionError("A private key reached the vendored data")
    (directory / "cases.json").write_text(text)
    print(f"{suite.name}: {len(suite.cases)} cases, {len(suite.objects)} objects, "
          f"{len(suite.omitted)} omitted items, {len(text)} bytes")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, help="directory of pinned checkouts")
    parser.add_argument("--output", type=Path, default=ROOT / "tests/vectors/x509")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-x509-suites-") as temporary:
        source = args.source or Path(temporary)
        for name, convert in (("boringssl", convert_boringssl), ("openssl", convert_openssl)):
            if not args.source:
                checkout(name, source)
            verify_checkout(name, source / name)
            suite = Suite(name, source / name)
            convert(suite)
            write(suite, args.output)


if __name__ == "__main__":
    main()
