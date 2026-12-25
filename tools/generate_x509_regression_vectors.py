#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate tests/vectors/x509/regression/cases.json.

Each case records the certificates, CRLs and expected result for one reported
defect or default. Keys derive from their labels and ECDSA uses RFC 6979
nonces, so a rerun writes identical bytes. The output holds no private keys.

Requires cryptography 43 or later with OpenSSL 3.2 for deterministic ECDSA.
"""
import argparse
import base64
import datetime
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pki_fixtures import extension, integer, name, oid, seq, tlv

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "tests/vectors/x509/regression/cases.json"
AT = "2026-06-01T00:00:00+00:00"
START = datetime.datetime(2026, 1, 1)
END = datetime.datetime(2027, 1, 1)
UPDATE = datetime.datetime(2026, 5, 1)
# TC_X509_PATH_* exception bits from src/tiny_crypto/x509_path.h.
ALLOW_PROFILE_VIOLATIONS, ALLOW_EXPIRED_ANCHOR, ALLOW_NON_CA_ANCHOR = 512, 1024, 2048


def bits(value, unused=0):
    return tlv(3, bytes((unused,)) + value)


def utc(value):
    return tlv(0x17, value.strftime("%y%m%d%H%M%SZ").encode())


def constraint(arc, value, critical=False):
    """One id-ce extension (RFC 5280 section 4.2.1), 2.5.29.arc."""
    return extension(f"551d{arc:02x}", value, 255 if critical else None)


ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"))
# keyUsage bits as (value, unused bits).
DIGITAL_SIGNATURE = (0x80, 7)
CERT_AND_CRL_SIGN = (0x06, 1)


def key(label):
    """A P-256 key fixed by its label. These keys protect nothing."""
    seed = hashlib.sha512(b"tiny-crypto-c regression " + label.encode()).digest()
    order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    return ec.derive_private_key(int.from_bytes(seed, "big") % (order - 1) + 1, ec.SECP256R1())


def spki(private):
    return private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def key_identifier(private):
    point = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return hashlib.sha1(point).digest()


def sign(tbs, private):
    signature = private.sign(tbs, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return seq(tbs, ECDSA_SHA256, bits(signature))


def basic_constraints(ca, path_length=None, critical=True):
    contents = [tlv(1, b"\xff")] if ca else []
    if path_length is not None:
        contents.append(integer(path_length))
    return constraint(19, seq(*contents), critical)


def key_usage(usage, critical=True):
    return constraint(15, bits(bytes(usage[:1]), usage[1]), critical)


def authority_key(issuer_key):
    return constraint(35, seq(tlv(0x80, key_identifier(issuer_key))))


def subject_key(private):
    return constraint(14, tlv(4, key_identifier(private)))


def certificate(subject, private, issuer, issuer_key, *, serial, ca=False, extensions=None,
                extra=(), start=START, end=END, version=3):
    """Build a certificate. Version 1 has no extensions. extensions replaces the usual CA or leaf set."""
    if extensions is None:
        extensions = [basic_constraints(ca),
                      key_usage(CERT_AND_CRL_SIGN if ca else DIGITAL_SIGNATURE),
                      subject_key(private), authority_key(issuer_key)]
    extensions = [*extensions, *extra]
    fields = [tlv(0xa0, integer(version - 1)), integer(serial), ECDSA_SHA256, name(issuer.encode()),
              seq(utc(start), utc(end)), name(subject.encode()), spki(private)]
    if version == 1:
        del fields[0]
    elif extensions:
        fields.append(tlv(0xa3, seq(*extensions)))
    return sign(seq(*fields), issuer_key)


def revoked_entry(serial, reason=None):
    fields = [integer(serial), utc(UPDATE)]
    if reason is not None:
        fields.append(seq(constraint(21, tlv(10, bytes((reason,))))))
    return seq(*fields)


def crl(issuer, issuer_key, number, revoked=(), extra=(), update=UPDATE):
    extensions = [authority_key(issuer_key), constraint(20, integer(number)), *extra]
    fields = [integer(1), ECDSA_SHA256, name(issuer.encode()), utc(update), utc(END)]
    if revoked:
        fields.append(seq(*(entry if isinstance(entry, bytes) else revoked_entry(entry)
                            for entry in revoked)))
    fields.append(tlv(0xa0, seq(*extensions)))
    return sign(seq(*fields), issuer_key)


CASES = []


def case(issue, label, target, *, anchors, candidates=(), crls=(), path="valid", revocation=None,
         settings=None, skew=None, at=AT):
    """Record one case. path and revocation use the native reader's result names."""
    encode = lambda values: [base64.b64encode(value).decode() for value in values]
    if skew is not None:
        settings = {**(settings or {}), "TC_X509_SKEW": str(skew)}
    entry = {"issue": issue, "name": label, "at": at, "path": path}
    if revocation:
        entry["revocation"] = revocation
    if settings:
        entry["settings"] = settings
    entry.update(target=encode([target])[0], candidates=encode(candidates),
                 anchors=encode(anchors), crls=encode(crls))
    CASES.append(entry)


ROOT_KEY, CA_KEY, LEAF_KEY = key("root"), key("ca"), key("leaf")
ANCHOR = certificate("Root", ROOT_KEY, "Root", ROOT_KEY, serial=1, ca=True)
CA = certificate("CA", CA_KEY, "Root", ROOT_KEY, serial=100, ca=True)
LEAF = certificate("leaf", LEAF_KEY, "CA", CA_KEY, serial=200)
ROOT_CRL = crl("Root", ROOT_KEY, 1)


def separate_crl_keys():
    """RFC 5280 section 6.3.3 selects CRLs by issuer name. Two keys can share a name."""
    second_key = key("ca second")
    second = certificate("CA", second_key, "Root", ROOT_KEY, serial=101, ca=True)
    revoking, empty = crl("CA", CA_KEY, 5, [200]), crl("CA", second_key, 9)
    held = {"anchors": [ANCHOR], "candidates": [CA, second]}
    case(113, "one key revokes", LEAF, **held, crls=[ROOT_CRL, revoking], revocation="revoked")
    case(113, "newer empty CRL from a second key", LEAF, **held,
         crls=[ROOT_CRL, revoking, empty], revocation="revoked")
    case(113, "newer empty CRL from a second key listed first", LEAF, **held,
         crls=[empty, ROOT_CRL, revoking], revocation="revoked")
    case(113, "equal numbers from two keys", LEAF, **held,
         crls=[ROOT_CRL, crl("CA", second_key, 5), revoking], revocation="revoked")
    case(113, "two empty CRLs from two keys with equal numbers", LEAF, **held,
         crls=[ROOT_CRL, crl("CA", CA_KEY, 5), crl("CA", second_key, 5)], revocation="unrevoked")
    case(113, "two empty CRLs from two keys with equal numbers and different dates", LEAF, **held,
         crls=[ROOT_CRL, crl("CA", CA_KEY, 5),
               crl("CA", second_key, 5, update=datetime.datetime(2026, 4, 1))],
         revocation="unrevoked")
    case(113, "newer CRL from the same key clears the entry", LEAF, **held,
         crls=[ROOT_CRL, revoking, crl("CA", CA_KEY, 6), empty], revocation="unrevoked")

    # A CRL-only signing key issued under the CA name.
    crl_key = key("ca crl only")
    crl_only = certificate("CA", crl_key, "Root", ROOT_KEY, serial=102, extensions=[
        basic_constraints(False), key_usage((0x02, 1)), subject_key(crl_key),
        authority_key(ROOT_KEY)])
    case(113, "separate CRL signing key", LEAF, anchors=[ANCHOR], candidates=[CA, crl_only],
         crls=[ROOT_CRL, crl("CA", crl_key, 3, [200])], revocation="revoked")

    # A self-issued certificate links the new key to the old one.
    rolled = certificate("CA", second_key, "CA", CA_KEY, serial=103, ca=True)
    case(113, "self-issued key change", LEAF, anchors=[ANCHOR], candidates=[CA, rolled],
         crls=[ROOT_CRL, revoking, empty], revocation="revoked")

    # A sibling CA certifies another key under the same name.
    sibling_key, impostor_key = key("sibling"), key("impostor")
    sibling = certificate("Sibling", sibling_key, "Root", ROOT_KEY, serial=110, ca=True)
    impostor = certificate("CA", impostor_key, "Sibling", sibling_key, serial=111, ca=True)
    case(113, "sibling CA certifies a second key with the same name", LEAF, anchors=[ANCHOR],
         candidates=[CA, sibling, impostor],
         crls=[ROOT_CRL, crl("Sibling", sibling_key, 1), revoking,
               crl("CA", impostor_key, 9)], revocation="revoked")

    # removeFromCRL in a delta applies to the base from the same key.
    base = crl("CA", CA_KEY, 5, [revoked_entry(200, 6)])
    indicator = constraint(27, integer(5), True)
    delta = crl("CA", CA_KEY, 6, [revoked_entry(200, 8)], [indicator])
    delta_settings = {"TC_X509_DELTA": "1"}
    case(113, "removeFromCRL in the same series", LEAF, **held, crls=[ROOT_CRL, base, delta],
         revocation="unrevoked", settings=delta_settings)
    foreign = crl("CA", second_key, 6, [revoked_entry(200, 8)], [indicator])
    case(113, "removeFromCRL from another key", LEAF, **held,
         crls=[ROOT_CRL, base, crl("CA", second_key, 5), foreign], revocation="revoked",
         settings=delta_settings)


def flags(value):
    return {"TC_X509_FLAGS": str(value)}


def anchor_certificates():
    """RFC 5280 section 4.2.1.9 applied to the anchor, plus its validity period."""
    def self_signed(**fields):
        return certificate("Root", ROOT_KEY, "Root", ROOT_KEY, serial=1, **fields)

    def check(issue, label, anchor, path, flag=0, **settings):
        case(issue, label, CA, anchors=[anchor], path=path,
             settings=flags(flag) if flag else None, **settings)

    identifiers = [subject_key(ROOT_KEY), authority_key(ROOT_KEY)]
    not_ca = self_signed(extensions=[basic_constraints(False), *identifiers])
    check(101, "anchor with cA FALSE", not_ca, "invalid")
    check(101, "anchor with cA FALSE and the profile exception", not_ca, "invalid",
          ALLOW_PROFILE_VIOLATIONS)
    check(101, "anchor with cA FALSE and its exception", not_ca, "valid", ALLOW_NON_CA_ANCHOR)
    missing = self_signed(extensions=identifiers)
    check(101, "version 3 anchor without basicConstraints", missing, "invalid")
    check(101, "version 3 anchor without basicConstraints and the cA exception", missing,
          "invalid", ALLOW_NON_CA_ANCHOR)
    check(101, "version 3 anchor without basicConstraints and the profile exception", missing,
          "valid", ALLOW_PROFILE_VIOLATIONS)
    check(101, "version 3 anchor without extensions", self_signed(extensions=()), "invalid")
    loose = self_signed(extensions=[basic_constraints(True, critical=False), *identifiers])
    check(101, "anchor with non-critical basicConstraints", loose, "invalid")
    check(101, "anchor with non-critical basicConstraints and the profile exception", loose,
          "valid", ALLOW_PROFILE_VIOLATIONS)
    check(101, "version 1 anchor", self_signed(version=1), "valid")

    day = datetime.timedelta(days=1)
    noon = datetime.datetime.fromisoformat(AT).replace(tzinfo=None)
    second = datetime.timedelta(seconds=1)
    for label, period, path in (
            ("ends now", (START, noon), "valid"),
            ("ended a second ago", (START, noon - second), "invalid"),
            ("starts now", (noon, END), "valid"),
            ("starts in a second", (noon + second, END), "invalid")):
        check(100, f"anchor validity {label}", self_signed(ca=True, start=period[0],
                                                          end=period[1]), path)
    expired = self_signed(ca=True, end=noon - day)
    check(100, "expired anchor and its exception", expired, "valid", ALLOW_EXPIRED_ANCHOR)
    check(100, "expired anchor within the clock skew", expired, "valid", skew=86400)
    check(100, "expired anchor outside the clock skew", expired, "invalid", skew=86399)
    case(100, "current anchor after an expired one", CA, anchors=[expired, ANCHOR])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    output = parser.parse_args().output
    for build in (separate_crl_keys, anchor_certificates):
        build()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"cases": CASES}, indent=1) + "\n")
    print(f"wrote {len(CASES)} cases to {output}")


if __name__ == "__main__":
    main()
