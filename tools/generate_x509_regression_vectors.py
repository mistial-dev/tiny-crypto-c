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
import math
from pathlib import Path

from cryptography.x509 import load_pem_x509_certificate
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (ec, ed448, ed25519, mldsa, padding, rsa,
                                                       x448, x25519)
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
ALLOW_SHA1, ALLOW_WEAK_KEYS, ALLOW_NONCRITICAL_CONSTRAINTS = 4096, 8192, 32768
BASELINE_REQUIREMENTS = 16384


def bits(value, unused=0):
    return tlv(3, bytes((unused,)) + value)


def utc(value):
    return tlv(0x17, value.strftime("%y%m%d%H%M%SZ").encode())


def constraint(arc, value, critical=False):
    """One id-ce extension (RFC 5280 section 4.2.1), 2.5.29.arc."""
    return extension(f"551d{arc:02x}", value, 255 if critical else None)


ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"))
# Signature algorithms by (key class, hash).
SIGNATURE_ALGORITHMS = {
    (ec.EllipticCurvePrivateKey, "sha256"): ECDSA_SHA256,
    (ec.EllipticCurvePrivateKey, "sha1"): seq(oid("1.2.840.10045.4.1")),
    (ec.EllipticCurvePrivateKey, "sha384"): seq(oid("1.2.840.10045.4.3.3")),
    (rsa.RSAPrivateKey, "sha256"): seq(oid("1.2.840.113549.1.1.11"), b"\x05\x00"),
    (rsa.RSAPrivateKey, "sha1"): seq(oid("1.2.840.113549.1.1.5"), b"\x05\x00"),
}
HASHES = {"sha1": hashes.SHA1(), "sha256": hashes.SHA256(), "sha384": hashes.SHA384()}
# keyUsage bits as (value, unused bits).
DIGITAL_SIGNATURE = (0x80, 7)
CERT_AND_CRL_SIGN = (0x06, 1)


def stream(label, size):
    """Bytes fixed by a label. Keys made from them protect nothing."""
    return hashlib.shake_256(b"tiny-crypto-c regression " + label.encode()).digest(size)


def key(label, curve=ec.SECP256R1()):
    """An EC key fixed by its label."""
    seed = hashlib.sha512(b"tiny-crypto-c regression " + label.encode()).digest()
    # A scalar below 2^(size - 1) is below the order of every curve used here.
    limit = {"secp256r1": 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551 - 1}
    scalar = int.from_bytes(seed, "big") % limit.get(curve.name, 1 << (curve.key_size - 1)) + 1
    return ec.derive_private_key(scalar, curve)


SMALL_PRIMES = [value for value in range(3, 2000, 2)
                if all(value % factor for factor in range(3, math.isqrt(value) + 1, 2))]


def rsa_key(label, size):
    """An RSA key of exactly size bits fixed by its label."""
    primes = []
    for half, part in ((size + 1) // 2, "p"), (size // 2, "q"):
        # Two leading one bits in each factor give the product its full length.
        value = int.from_bytes(stream(f"{label} {part}", half // 8 + 1), "big") % (1 << half)
        value |= 3 << (half - 2) | 1
        while any(value % prime == 0 for prime in SMALL_PRIMES) or \
                pow(2, value - 1, value) != 1 or math.gcd(value - 1, 65537) != 1:
            value += 2
        primes.append(value)
    p, q = primes
    d = pow(65537, -1, (p - 1) * (q - 1))
    return rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p),
                                 rsa.RSAPublicNumbers(65537, p * q)).private_key()


def raw_key(kind, label, size):
    """An RFC 8410 key fixed by its label."""
    return kind.from_private_bytes(stream(label, size))


def spki(private):
    return private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def key_identifier(private):
    if isinstance(private, rsa.RSAPrivateKey):
        value = private.public_key().public_bytes(Encoding.DER, PublicFormat.PKCS1)
    elif isinstance(private, ec.EllipticCurvePrivateKey):
        value = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    else:
        value = private.public_key().public_bytes_raw()
    return hashlib.sha1(value).digest()


def signature_algorithm(private, digest):
    return next(value for (kind, name), value in SIGNATURE_ALGORITHMS.items()
                if isinstance(private, kind) and name == digest)


def sign(tbs, private, digest="sha256"):
    if isinstance(private, rsa.RSAPrivateKey):
        signature = private.sign(tbs, padding.PKCS1v15(), HASHES[digest])
    else:
        signature = private.sign(tbs, ec.ECDSA(HASHES[digest], deterministic_signing=True))
    return seq(tbs, signature_algorithm(private, digest), bits(signature))


def basic_constraints(ca, path_length=None, critical=True):
    contents = [tlv(1, b"\xff")] if ca else []
    if path_length is not None:
        contents.append(integer(path_length))
    return constraint(19, seq(*contents), critical)


def key_usage(usage, critical=True):
    return constraint(15, bits(bytes(usage[:1]), usage[1]), critical)


def authority_key(issuer_key, critical=False):
    return constraint(35, seq(tlv(0x80, key_identifier(issuer_key))), critical)


def subject_key(private, critical=False):
    return constraint(14, tlv(4, key_identifier(private)), critical)


def certificate(subject, private, issuer, issuer_key, *, serial, ca=False, extensions=None,
                extra=(), start=START, end=END, version=3, digest="sha256", subject_spki=None):
    """Build a certificate. Version 1 has no extensions. extensions replaces the usual CA or leaf set.
    subject_spki replaces the encoding of the subject's public key."""
    if extensions is None:
        extensions = [basic_constraints(ca),
                      key_usage(CERT_AND_CRL_SIGN if ca else DIGITAL_SIGNATURE),
                      subject_key(private), authority_key(issuer_key)]
    extensions = [*extensions, *extra]
    fields = [tlv(0xa0, integer(version - 1)), integer(serial),
              signature_algorithm(issuer_key, digest), name(issuer.encode()),
              seq(utc(start), utc(end)), name(subject.encode()),
              subject_spki or spki(private)]
    if version == 1:
        del fields[0]
    elif extensions:
        fields.append(tlv(0xa3, seq(*extensions)))
    return sign(seq(*fields), issuer_key, digest)


def revoked_entry(serial, reason=None, date=UPDATE, extra=()):
    fields = [integer(serial), utc(date)]
    extensions = list(extra)
    if reason is not None:
        extensions.insert(0, constraint(21, tlv(10, bytes((reason,)))))
    if extensions:
        fields.append(seq(*extensions))
    return seq(*fields)


def crl(issuer, issuer_key, number, revoked=(), extra=(), update=UPDATE, digest="sha256",
        critical_number=False, expires=END):
    """number None omits cRLNumber. expires is nextUpdate."""
    numbered = [] if number is None else [constraint(20, integer(number), critical_number)]
    extensions = [authority_key(issuer_key), *numbered, *extra]
    fields = [integer(1), signature_algorithm(issuer_key, digest), name(issuer.encode()),
              utc(update), utc(expires)]
    if revoked:
        fields.append(seq(*(entry if isinstance(entry, bytes) else revoked_entry(entry)
                            for entry in revoked)))
    fields.append(tlv(0xa0, seq(*extensions)))
    return sign(seq(*fields), issuer_key, digest)


CASES = []


def case(issue, label, target, *, anchors, candidates=(), crls=(), path="valid", revocation=None,
         settings=None, skew=None, at=AT, validate=None, feature=None):
    """Record one case. path and revocation use the native reader's result names. validate is
    the TC_X509_validate result under the required and when-available revocation policies. feature
    names an algorithm the reader must be built with to reach that result."""
    encode = lambda values: [base64.b64encode(value).decode() for value in values]
    if skew is not None:
        settings = {**(settings or {}), "TC_X509_SKEW": str(skew)}
    entry = {"issue": issue, "name": label, "at": at, "path": path}
    if revocation:
        entry["revocation"] = revocation
    if feature:
        entry["feature"] = feature
    if validate:
        settings = {**(settings or {}), "TC_X509_EXPECT_VALIDATE": ",".join(validate)}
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


def general_name(tag, value):
    """One GeneralName choice (RFC 5280 section 4.2.1.6)."""
    return tlv(tag, value)


def dns(value):
    return general_name(0x82, value.encode())


def constrained(issue, label, path, names, permitted=(), excluded=(), **case_fields):
    """One leaf with these SANs under a CA with these subtrees (section 4.2.1.10)."""
    lists = [tlv(tag, b"".join(seq(base) for base in bases))
             for tag, bases in ((0xa0, permitted), (0xa1, excluded)) if bases]
    ca = certificate("CA", CA_KEY, "Root", ROOT_KEY, serial=120, ca=True,
                     extra=[constraint(30, seq(*lists), True)])
    leaf = certificate("leaf", LEAF_KEY, "CA", CA_KEY, serial=220,
                       extra=[constraint(17, seq(*names))])
    case(issue, label, leaf, anchors=[ANCHOR], candidates=[ca], path=path, **case_fields)


def dns_leading_period():
    """RFC 5280 section 4.2.1.10: a dNSName constraint has no leading-period form."""
    relaxed = flags(ALLOW_PROFILE_VIOLATIONS)
    base, apex, host = dns(".example.com"), dns("example.com"), dns("a.example.com")
    constrained(102, "permitted leading period", "invalid", [host], permitted=[base])
    constrained(102, "excluded leading period", "invalid", [host], excluded=[base])
    constrained(102, "permitted leading period and the profile exception", "valid", [host],
                permitted=[base], settings=relaxed)
    constrained(102, "apex outside a relaxed leading period", "invalid", [apex],
                permitted=[base], settings=relaxed)
    constrained(102, "apex not excluded by a relaxed leading period", "valid", [apex],
                excluded=[base], settings=relaxed)
    constrained(102, "host name permits its subdomains", "valid", [apex, host], permitted=[apex])


def dns_wildcards():
    """A wildcard SAN stands for every name one label below its parent (RFC 9525 section 6.3)."""
    wildcard = [dns("*.example.com")]
    for label, path, lists in (
            ("inside a permitted domain", "valid", {"permitted": [dns("example.com")]}),
            ("wider than a permitted host", "invalid", {"permitted": [dns("a.example.com")]}),
            ("excluded one label below", "invalid", {"excluded": [dns("a.example.com")]}),
            ("excluded two labels below", "valid", {"excluded": [dns("a.b.example.com")]}),
            ("under an excluded domain", "invalid", {"excluded": [dns("com")]})):
        constrained(104, f"wildcard {label}", path, wildcard, **lists)
    constrained(104, "partial wildcard", "invalid", [dns("f*.example.com")],
                permitted=[dns("example.com")])
    constrained(104, "partial wildcard and the profile exception", "unsupported",
                [dns("f*.example.com")], permitted=[dns("example.com")],
                settings=flags(ALLOW_PROFILE_VIOLATIONS))
    constrained(104, "wildcard in a constraint", "invalid", [dns("a.example.com")],
                permitted=[dns("*.example.com")])
    constrained(104, "wildcard inside a relaxed leading period", "valid", wildcard,
                permitted=[dns(".example.com")], settings=flags(ALLOW_PROFILE_VIOLATIONS))
    constrained(104, "wildcard under a relaxed excluded leading period", "invalid", wildcard,
                excluded=[dns(".example.com")], settings=flags(ALLOW_PROFILE_VIOLATIONS))


def mailbox_constraints():
    """RFC 9549 section 2.2 removed constraints that name one mailbox."""
    mail = lambda value: general_name(0x81, value.encode())
    for label, path, base, names in (
            ("well-formed", "unsupported", "user@example.com", [mail("user@example.com")]),
            ("malformed", "invalid", "invalid@invalid@example.com", [mail("user@example.com")]),
            ("without an email name", "valid", "user@example.com", [dns("example.com")])):
        constrained(105, f"{label} mailbox constraint", path, names, permitted=[mail(base)])


def empty_constraints():
    """A zero-length dNSName holds every DNS name (CA/Browser Forum TLS BR 2.3.2 section
    7.1.2.5.2). A zero-length rfc822Name is malformed for an email name. Each applies to its
    own name form (RFC 5280 section 4.2.1.10)."""
    mail = general_name(0x81, b"a@example.com")
    address = general_name(0x87, bytes((192, 0, 2, 1)))
    no_dns, no_mail = [dns("")], [general_name(0x81, b"")]
    for label, path, names, lists in (
            ("DNS name under an excluded empty dNSName", "invalid", [dns("a.example.com")],
             {"excluded": no_dns}),
            ("wildcard under an excluded empty dNSName", "invalid", [dns("*.example.com")],
             {"excluded": no_dns}),
            ("DNS name under a permitted empty dNSName", "valid", [dns("a.example.com")],
             {"permitted": no_dns}),
            ("IP address beside an excluded empty dNSName", "valid", [address],
             {"excluded": no_dns}),
            ("email name beside an excluded empty dNSName", "valid", [mail],
             {"excluded": no_dns}),
            ("email name under an excluded empty rfc822Name", "invalid", [mail],
             {"excluded": no_mail}),
            ("DNS name beside an excluded empty rfc822Name", "valid", [dns("a.example.com")],
             {"excluded": no_mail})):
        constrained(111, label, path, names, **lists)


def other_name_constraints():
    """otherName constraints (RFC 5280 section 4.2.1.10) apply to their own type-id."""
    def other(type_id, value, tag=0x16):
        return general_name(0xa0, oid(type_id) + tlv(0xa0, tlv(tag, value.encode())))

    srv = lambda value: other("1.3.6.1.5.5.7.8.7", value)
    upn = lambda value: other("1.3.6.1.4.1.311.20.2.3", value, 0x0c)
    fascn = other("2.16.840.1.101.3.6.6", "0123456789012345678901234", 4)
    for label, path, names, lists in (
            ("permitted SRVName", "valid", [srv("_mail.a.example.com")],
             {"permitted": [srv("example.com")]}),
            ("SRVName outside the permitted service", "invalid", [srv("_ntp.example.com")],
             {"permitted": [srv("_mail")]}),
            ("excluded SRVName", "invalid", [srv("_mail.example.com")],
             {"excluded": [srv("example.com")]}),
            ("user principal name", "unsupported", [upn("user@example.com")],
             {"permitted": [upn("@example.com")]}),
            ("FASC-N beside a user principal name constraint", "valid", [fascn],
             {"permitted": [upn("@example.com")]}),
            ("FASC-N constraint", "unsupported", [fascn], {"excluded": [fascn]})):
        constrained(106, label, path, names, **lists)


def dns_name_syntax():
    """RFC 5280 section 4.2.1.6: a dNSName uses the preferred name syntax."""
    for label, name, conforms in (
            ("host name", "a-1.Example.com", True),
            ("leading digit label", "1.example.com", True),
            ("wildcard label", "*.example.com", True),
            ("63 octet label", "a" * 63 + ".example", True),
            ("64 octet label", "a" * 64 + ".example", False),
            ("underscore", "a_b.example.com", False),
            ("leading hyphen", "-a.example.com", False),
            ("trailing hyphen", "a-.example.com", False),
            ("trailing period", "example.com.", False),
            ("empty label", "a..example.com", False),
            ("space", "a b.example.com", False),
            ("lone wildcard", "*", False),
            ("partial wildcard", "f*.example.com", False),
            ("inner wildcard", "a.*.com", False),
            ("second wildcard", "*.*.com", False)):
        target = certificate("leaf", LEAF_KEY, "CA", CA_KEY, serial=230,
                             extra=[constraint(17, seq(dns("ok.example"), dns(name)))])
        chain = {"anchors": [ANCHOR], "candidates": [CA]}
        case(99, f"dNSName with a {label}", target, path="valid" if conforms else "invalid",
             **chain)
        # A space is outside the GeneralName reader's syntax, so no exception applies.
        if not conforms and " " not in name:
            case(99, f"dNSName with a {label} and the profile exception", target,
                 settings=flags(ALLOW_PROFILE_VIOLATIONS), **chain)
    # The rule covers intermediates as well as the target.
    issuer = certificate("CA", CA_KEY, "Root", ROOT_KEY, serial=231, ca=True,
                         extra=[constraint(17, seq(dns("a_b.example.com")))])
    case(99, "intermediate dNSName with an underscore", LEAF, anchors=[ANCHOR],
         candidates=[issuer], path="invalid")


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


def several_keys():
    """Revocations from one key stand whatever other keys and other scopes publish, in any
    CRL or candidate order (issue #113)."""
    second_key, sibling_key, impostor_key = key("ca second"), key("sibling"), key("impostor")
    second = certificate("CA", second_key, "Root", ROOT_KEY, serial=101, ca=True)
    sibling = certificate("Sibling", sibling_key, "Root", ROOT_KEY, serial=110, ca=True)
    impostor = certificate("CA", impostor_key, "Sibling", sibling_key, serial=111, ca=True)
    sibling_crl = crl("Sibling", sibling_key, 1)
    # onlyContainsUserCerts (RFC 5280 section 5.2.5) makes a second scope for the leaf.
    users = constraint(28, seq(tlv(0x81, b"\xff")), True)
    revoking = crl("CA", CA_KEY, 5, [200])

    def check(label, candidates, crls, revocation="revoked", prepared=True, **settings):
        """Run the CRLs and candidates forwards and backwards, under both CRL orders and,
        when prepared, through prepared records."""
        variants = [("", {}), (" by thisUpdate", {"TC_X509_ORDER_THIS_UPDATE": "1"})]
        if prepared:
            variants.append((" prepared", {"TC_X509_CRL_PREPARED": "1"}))
        for order, certificates, lists in (
                ("", candidates, crls), (", CRLs reversed", candidates, crls[::-1]),
                (", candidates reversed", candidates[::-1], crls),
                (", both reversed", candidates[::-1], crls[::-1])):
            for variant, extra in variants:
                case(113, label + order + variant, LEAF, anchors=[ANCHOR],
                     candidates=certificates, crls=lists, revocation=revocation,
                     settings={**settings, **extra} or None)

    two, three = [CA, second], [CA, sibling, impostor]
    for name, scoped_key, candidates, more in (
            ("a second key's scoped CRL", second_key, two, []),
            ("the same key's scoped CRL", CA_KEY, [CA], []),
            ("a sibling CA's key's scoped CRL", impostor_key, three, [sibling_crl])):
        scoped = crl("CA", scoped_key, 9, extra=[users])
        check(f"revocation beside {name}", candidates,
              [ROOT_CRL, *more, scoped, revoking])

    # RFC 5280 section 5.2.3 numbers the CRLs of one issuer key. A higher number from
    # another key leaves a conflicting or unprocessable CRL in place.
    newer = crl("CA", second_key, 9, update=datetime.datetime(2026, 5, 2))
    check("conflicting CRLs from one key", two,
          [ROOT_CRL, revoking, crl("CA", CA_KEY, 5)], "invalid")
    check("conflicting CRLs from one key beside a newer CRL", two,
          [ROOT_CRL, revoking, crl("CA", CA_KEY, 5), newer], "invalid")
    critical = extension("2a0304", tlv(5, b""), 255)
    unprocessed = crl("CA", CA_KEY, 5, [revoked_entry(200, extra=[critical])])
    # TC_X509_crl_prepare_step rejects such an entry, so no prepared record exists.
    check("unknown critical entry extension", two, [ROOT_CRL, unprocessed], "unsupported", False)
    check("unknown critical entry extension beside a newer CRL", two,
          [ROOT_CRL, unprocessed, newer], "unsupported", False)
    check("another key's revocation beside a CRL that cannot be processed", two,
          [ROOT_CRL, unprocessed, crl("CA", second_key, 9, [200])], prepared=False)

    # The second key's certificate comes from a CA with no CRL, so that signer's own
    # status stays open. Its CRL blocks a good result only when it lists the certificate.
    open_second = certificate("CA", second_key, "Sibling", sibling_key, serial=112, ca=True)
    held = [CA, sibling, open_second]
    clean, listing = crl("CA", CA_KEY, 5), crl("CA", second_key, 9, [200])
    check("clean CRL from a signer with open status", held,
          [ROOT_CRL, clean, crl("CA", second_key, 9)], "unrevoked")
    check("revocation from a signer with open status", held,
          [ROOT_CRL, clean, listing], "unsupported")
    check("revocation beside a signer with open status", held,
          [ROOT_CRL, revoking, listing])

    # Two keys both revoke. The earliest revocation is reported.
    early, late = datetime.datetime(2026, 3, 1), datetime.datetime(2026, 4, 1)

    def both(label, first, other, reported, scoped=False):
        check(label, two,
              [ROOT_CRL, crl("CA", CA_KEY, 5, [revoked_entry(200, *first)]),
               crl("CA", second_key, 9, [revoked_entry(200, *other)],
                   [users] if scoped else [])],
              TC_X509_EXPECT_EVIDENCE=reported)

    for scoped in (False, True):
        scope = " in two scopes" if scoped else ""
        both(f"two revocations report the earlier date{scope}", (1, late), (4, early),
             "4,260301", scoped)
        both(f"equal dates report the permanent reason{scope}", (6, early), (5, early),
             "5,260301", scoped)
        both(f"equal dates report the lower reason code{scope}", (4, early), (1, early),
             "1,260301", scoped)


def unusable_listings():
    """A CRL that lists the certificate and cannot be ranked or used is not lost behind a clean
    CRL of another key or scope (issue #113, RFC 5280 section 5.2)."""
    second_key = key("ca second")
    second = certificate("CA", second_key, "Root", ROOT_KEY, serial=101, ca=True)
    users = constraint(28, seq(tlv(0x81, b"\xff")), True)
    critical = extension("2a0304", tlv(5, b""), 255)
    scoped = crl("CA", CA_KEY, 9, extra=[users])
    full = crl("CA", CA_KEY, 5)
    for kind, unusable in (
            ("numberless CRL", lambda signer: crl("CA", signer, None, [200])),
            ("CRL with an unknown critical extension",
             lambda signer: crl("CA", signer, 6, [200], extra=[critical]))):
        for label, lists in (
                ("alone", [unusable(CA_KEY)]),
                ("beside a clean scoped CRL", [unusable(CA_KEY), scoped]),
                ("from a second key beside a clean CRL", [unusable(second_key), full]),
                ("from a second key beside a clean scoped CRL", [unusable(second_key), scoped])):
            for order, crls in (("", lists), (", reversed", lists[::-1])):
                for variant, settings in (("", None),
                                          (" prepared", {"TC_X509_CRL_PREPARED": "1"})):
                    case(113, f"listing in a {kind} {label}{order}{variant}", LEAF,
                         anchors=[ANCHOR], candidates=[CA, second], crls=[ROOT_CRL, *crls],
                         revocation="unsupported", settings=settings)
    # RFC 5280 section 5.2.3 requires the number in a delta CRL too.
    indicator = constraint(27, integer(5), True)
    for label, number, status in (("numberless delta CRL", None, "unsupported"),
                                  ("numbered delta CRL", 6, "revoked")):
        delta = crl("CA", CA_KEY, number, [200], extra=[indicator])
        forged = crl("CA", second_key, number, [200], extra=[indicator])
        for beside, base in (("its base", [full]), ("its base and a clean scoped CRL",
                                                    [full, scoped])):
            for order, crls in (("", [*base, delta]), (", reversed", [delta, *base[::-1]])):
                for variant, extra in (("", {}), (" prepared", {"TC_X509_CRL_PREPARED": "1"}),
                                       (" by thisUpdate", {"TC_X509_ORDER_THIS_UPDATE": "1"})):
                    case(113, f"listing in a {label} beside {beside}{order}{variant}", LEAF,
                         anchors=[ANCHOR], candidates=[CA], crls=[ROOT_CRL, *crls],
                         revocation=status, settings={"TC_X509_DELTA": "1", **extra})
        case(113, f"listing in a {label} signed by another key", LEAF, anchors=[ANCHOR],
             candidates=[CA], crls=[ROOT_CRL, full, forged], revocation="unrevoked",
             settings={"TC_X509_DELTA": "1"})
    # An unnumbered delta cannot be ordered against its base, so that key and scope give no
    # verdict (RFC 5280 section 5.2.4). A revocation from another key stands.
    unnumbered = crl("CA", CA_KEY, None, extra=[indicator])
    lists = crl("CA", CA_KEY, 5, [200])
    for label, crls, candidates, status in (
            ("the base that lists the certificate", [lists, unnumbered], [CA], "unsupported"),
            ("a numbered delta that lists the certificate",
             [full, crl("CA", CA_KEY, 6, [200], extra=[indicator]), unnumbered], [CA],
             "unsupported"),
            ("its base and a second key that lists the certificate",
             [full, crl("CA", second_key, 5, [200]), unnumbered], [CA, second], "revoked")):
        for order, supplied in (("", crls), (", reversed", crls[::-1])):
            case(113, f"empty numberless delta CRL beside {label}{order}", LEAF, anchors=[ANCHOR],
                 candidates=candidates, crls=[ROOT_CRL, *supplied], revocation=status,
                 settings={"TC_X509_DELTA": "1"})
    # A delta that is unauthenticated or out of date has no effect.
    altered = unnumbered[:-1] + bytes((unnumbered[-1] ^ 1,))
    stale = crl("CA", CA_KEY, None, extra=[indicator], update=datetime.datetime(2026, 4, 1),
                expires=datetime.datetime(2026, 5, 1))
    for label, ignored in (("an altered signature", altered), ("a past nextUpdate", stale)):
        for order, crls in (("", [full, ignored]), (", reversed", [ignored, full])):
            case(113, f"numberless delta CRL with {label}{order}", LEAF, anchors=[ANCHOR],
                 candidates=[CA], crls=[ROOT_CRL, *crls], revocation="unrevoked",
                 settings={"TC_X509_DELTA": "1"})
    # A CRL counts only while its signer is unrevoked, whether or not it can be ranked.
    signer_revoked = crl("Root", ROOT_KEY, 2, [101])
    for kind, number in (("numbered", 9), ("numberless", None)):
        withdrawn = crl("CA", second_key, number, [200])
        for beside, clean in (("clean", full), ("clean scoped", scoped)):
            for order, crls in (("", [withdrawn, clean]), (", reversed", [clean, withdrawn])):
                case(113, f"{kind} CRL from a revoked signer beside a {beside} CRL{order}", LEAF,
                     anchors=[ANCHOR], candidates=[CA, second], crls=[signer_revoked, *crls],
                     revocation="unrevoked")
    # A signer without revocation evidence cannot clear its own unranked CRL either.
    sibling_key, open_key = key("sibling"), key("impostor")
    sibling = certificate("Sibling", sibling_key, "Root", ROOT_KEY, serial=110, ca=True)
    undecided = certificate("CA", open_key, "Sibling", sibling_key, serial=111, ca=True)
    for order, crls in (("", [crl("CA", open_key, None, [200]), scoped]),
                        (", reversed", [scoped, crl("CA", open_key, None, [200])])):
        case(113, f"numberless CRL from a signer of open status beside a clean scoped CRL{order}",
             LEAF, anchors=[ANCHOR], candidates=[CA, sibling, undecided], crls=[ROOT_CRL, *crls],
             revocation="unsupported")
    # With several unusable scopes, UNSUPPORTED outranks INVALID in either order.
    conflict = [crl("CA", CA_KEY, 5, [200]), full]
    unprocessed = crl("CA", CA_KEY, 6, [200], extra=[users, critical])
    for order, crls in (("first", [unprocessed, *conflict]), ("last", [*conflict, unprocessed])):
        case(113, f"conflicting CRLs and an unprocessed scope listed {order}", LEAF,
             anchors=[ANCHOR], candidates=[CA], crls=[ROOT_CRL, *crls], revocation="unsupported")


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


def key_and_hash_strength():
    """NIST SP 800-131A Rev. 2 Tables 2 and 8: legacy key sizes and SHA-1 need an exception."""
    def check(label, target, path, flag=0, anchor=ANCHOR, **settings):
        case(118, label, target, anchors=[anchor], path=path,
             settings=flags(flag) if flag else None, **settings)

    def root(private):
        return certificate("Root", private, "Root", private, serial=1, ca=True)

    rsa_keys = {size: rsa_key(f"rsa {size}", size) for size in (1024, 2047, 2048)}
    for label, private, path in (
            ("RSA-2048", rsa_keys[2048], "valid"), ("RSA-2047", rsa_keys[2047], "invalid"),
            ("P-224", key("p224", ec.SECP224R1()), "valid"),
            ("P-192", key("p192", ec.SECP192R1()), "invalid")):
        leaf = certificate("leaf", private, "Root", ROOT_KEY, serial=300)
        check(f"{label} target key", leaf, path)
        if path == "invalid":
            check(f"{label} target key and the SHA-1 exception", leaf, "invalid", ALLOW_SHA1)
            check(f"{label} target key and its exception", leaf, "valid", ALLOW_WEAK_KEYS)

    # Curves the key reader cannot name, sized from a made-up point. A path never uses the target key.
    for label, curve, coordinate, path in (
            ("secp160r1", "1.3.132.0.8", 20, "invalid"),
            ("prime192v2", "1.2.840.10045.3.1.2", 24, "invalid"),
            ("brainpoolP224r1", "1.3.36.3.3.2.8.1.1.5", 28, "valid")):
        for form, encoded in (("uncompressed", b"\4" + b"\1" * 2 * coordinate),
                              ("compressed", b"\2" + b"\1" * coordinate)):
            spki = seq(seq(oid("1.2.840.10045.2.1"), oid(curve)), bits(encoded))
            leaf = certificate("leaf", LEAF_KEY, "Root", ROOT_KEY, serial=306, subject_spki=spki)
            check(f"{form} {label} target key", leaf, path)
            if path == "invalid":
                check(f"{form} {label} target key and its exception", leaf, "valid",
                      ALLOW_WEAK_KEYS)
    for size, path in ((1024, "invalid"), (2048, "valid")):
        prime = integer((1 << size) - 1)
        spki = seq(seq(oid("1.2.840.10040.4.1"), seq(prime, integer(3), integer(2))),
                   bits(integer(5)))
        leaf = certificate("leaf", LEAF_KEY, "Root", ROOT_KEY, serial=307, subject_spki=spki)
        check(f"DSA-{size} target key", leaf, path)
        if path == "invalid":
            check(f"DSA-{size} target key and its exception", leaf, "valid", ALLOW_WEAK_KEYS)

    weak = rsa_keys[1024]
    weak_ca = certificate("CA", weak, "Root", ROOT_KEY, serial=301, ca=True)
    below = certificate("leaf", LEAF_KEY, "CA", weak, serial=302)
    check("RSA-1024 intermediate", below, "invalid", candidates=[weak_ca])
    check("RSA-1024 intermediate and its exception", below, "valid", ALLOW_WEAK_KEYS,
          candidates=[weak_ca])
    issued = certificate("leaf", LEAF_KEY, "Root", weak, serial=303)
    check("RSA-1024 anchor", issued, "invalid", anchor=root(weak))
    check("RSA-1024 anchor and its exception", issued, "valid", ALLOW_WEAK_KEYS, root(weak))
    strong = rsa_keys[2048]
    check("RSA-2048 anchor", certificate("leaf", LEAF_KEY, "Root", strong, serial=304), "valid",
          anchor=root(strong))

    for label, private in (("ECDSA", ROOT_KEY), ("RSA", strong)):
        old = certificate("leaf", LEAF_KEY, "Root", private, serial=305, digest="sha1")
        check(f"{label} signature over SHA-1", old, "invalid", anchor=root(private))
        check(f"{label} signature over SHA-1 and the key exception", old, "invalid",
              ALLOW_WEAK_KEYS, root(private))
        check(f"{label} signature over SHA-1 and its exception", old, "valid", ALLOW_SHA1,
              root(private))
    # The anchor's own signature is never checked, so its hash has no effect.
    check("anchor signed over SHA-1", CA, "valid",
          anchor=certificate("Root", ROOT_KEY, "Root", ROOT_KEY, serial=1, ca=True, digest="sha1"))

    held = {"anchors": [ANCHOR], "crls": [crl("Root", ROOT_KEY, 1, digest="sha1")]}
    case(118, "CRL signed over SHA-1", CA, revocation="invalid", **held)
    case(118, "CRL signed over SHA-1 and its exception", CA, revocation="unrevoked",
         settings=flags(ALLOW_SHA1), **held)


def key_usage_by_key():
    """keyUsage bits that the subject key cannot perform.

    RFC 8813 section 3 (EC), RFC 9295 section 3 (X25519, X448, Ed25519, Ed448) and RFC 4055
    section 1.2 (RSASSA-PSS), and RFC 9881 section 5 (ML-DSA). An rsaEncryption key may set any bit.
    """
    bit_names = ("digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment",
                 "keyAgreement")
    modulus = rsa_key("rsa 2048", 2048)
    pss = seq(seq(oid("1.2.840.113549.1.1.10")), bits(modulus.public_key().public_bytes(
        Encoding.DER, PublicFormat.PKCS1)))
    signs, agrees = {"digitalSignature", "contentCommitment"}, {"keyAgreement"}
    for label, private, encoded, accepted in (
            ("EC", LEAF_KEY, None, signs | agrees),
            ("RSA", modulus, None, set(bit_names)),
            ("RSASSA-PSS", modulus, pss, signs),
            ("X25519", raw_key(x25519.X25519PrivateKey, "x25519", 32), None, agrees),
            ("X448", raw_key(x448.X448PrivateKey, "x448", 56), None, agrees),
            ("Ed25519", raw_key(ed25519.Ed25519PrivateKey, "ed25519", 32), None, signs),
            ("Ed448", raw_key(ed448.Ed448PrivateKey, "ed448", 57), None, signs),
            *((f"ML-DSA-{level}", getattr(mldsa, f"MLDSA{level}PrivateKey").from_seed_bytes(
                stream(f"ml-dsa-{level}", 32)), None, signs) for level in (44, 65, 87))):
        # A build without ML-DSA reads an unknown key, which has no usage rule.
        feature = "ml-dsa" if label.startswith("ML-DSA") else None

        def leaf(value):
            return certificate("leaf", private, "Root", ROOT_KEY, serial=400, subject_spki=encoded,
                               extensions=[basic_constraints(False), key_usage(value),
                                           subject_key(private), authority_key(ROOT_KEY)])

        def check(text, value):
            path = "valid" if set(text.split(" and ")) <= accepted else "invalid"
            # Signature bits satisfy RSASSA-PSS whatever else is set.
            if label == "RSASSA-PSS" and set(text.split(" and ")) & signs:
                path = "valid"
            case(117, f"{label} key with {text}", leaf(value), anchors=[ANCHOR], path=path,
                 feature=feature)
            if path == "invalid":
                case(117, f"{label} key with {text} and the profile exception", leaf(value),
                     anchors=[ANCHOR], settings=flags(ALLOW_PROFILE_VIOLATIONS), feature=feature)

        for index, text in enumerate(bit_names):
            check(text, (0x80 >> index, 7 - index))
        check("digitalSignature and keyEncipherment", (0xa0, 5))
        check("digitalSignature and keyAgreement", (0x88, 3))

    # RFC 9295 section 3: an Ed25519 or Ed448 CA must be able to sign certificates.
    for label, private in (("Ed25519", raw_key(ed25519.Ed25519PrivateKey, "ed25519", 32)),
                           ("Ed448", raw_key(ed448.Ed448PrivateKey, "ed448", 57))):
        for text, value, path in (("digitalSignature", (0x80, 7), "invalid"),
                                  ("keyCertSign", (0x04, 2), "valid")):
            target = certificate("CA", private, "Root", ROOT_KEY, serial=402,
                                 extensions=[basic_constraints(True), key_usage(value),
                                             subject_key(private), authority_key(ROOT_KEY)])
            case(117, f"{label} CA key with only {text}", target, anchors=[ANCHOR], path=path)

    # The rule also covers CA certificates in the path.
    mixed = certificate("CA", CA_KEY, "Root", ROOT_KEY, serial=401,
                        extensions=[basic_constraints(True), key_usage((0x24, 2)),
                                    subject_key(CA_KEY), authority_key(ROOT_KEY)])
    case(117, "EC intermediate with keyEncipherment", LEAF, anchors=[ANCHOR], candidates=[mixed],
         path="invalid")
    case(117, "EC intermediate with keyEncipherment and the profile exception", LEAF,
         anchors=[ANCHOR], candidates=[mixed], settings=flags(ALLOW_PROFILE_VIOLATIONS))


def certificate_profile():
    """RFC 5280 section 4 rules for the certificates in a path."""
    ca_usage, leaf_usage = key_usage(CERT_AND_CRL_SIGN), key_usage(DIGITAL_SIGNATURE)
    ca_ids = [subject_key(CA_KEY), authority_key(ROOT_KEY)]
    leaf_ids = [subject_key(LEAF_KEY), authority_key(CA_KEY)]

    def ca(*extensions, serial=500):
        return certificate("CA", CA_KEY, "Root", ROOT_KEY, serial=serial, extensions=extensions)

    def leaf(*extensions, serial=501):
        return certificate("leaf", LEAF_KEY, "CA", CA_KEY, serial=serial, extensions=extensions)

    def check(issue, label, path="invalid", *, target=LEAF, issuer=CA, relaxed="valid"):
        chain = {"anchors": [ANCHOR], "candidates": [issuer]}
        case(issue, label, target, path=path, **chain)
        if path != "valid":
            case(issue, f"{label} and the profile exception", target, path=relaxed,
                 settings=flags(ALLOW_PROFILE_VIOLATIONS), **chain)

    end_entity = [basic_constraints(False), leaf_usage, *leaf_ids]
    authority = [basic_constraints(True), ca_usage, *ca_ids]
    for label, serial, path in (("zero serial", 0, "invalid"), ("negative serial", -1, "invalid"),
                                ("20 octet serial", (1 << 159) - 1, "valid"),
                                ("20 octet serial with a sign octet", (1 << 160) - 1, "valid"),
                                ("21 octet serial", 1 << 160, "invalid")):
        check(99, f"target with a {label}", path, target=leaf(*end_entity, serial=serial))
    check(99, "intermediate with a zero serial", issuer=ca(*authority, serial=0))

    check(99, "target without authorityKeyIdentifier",
          target=leaf(basic_constraints(False), leaf_usage, subject_key(LEAF_KEY)))
    check(99, "target with an empty authorityKeyIdentifier",
          target=leaf(basic_constraints(False), leaf_usage, constraint(35, seq())))
    check(99, "target without subjectKeyIdentifier", "valid",
          target=leaf(basic_constraints(False), leaf_usage, authority_key(CA_KEY)))
    check(99, "target without keyUsage", "valid",
          target=leaf(basic_constraints(False), *leaf_ids))
    check(99, "target with non-critical basicConstraints", "valid",
          target=leaf(basic_constraints(False, critical=False), leaf_usage, *leaf_ids))
    check(99, "intermediate without authorityKeyIdentifier",
          issuer=ca(basic_constraints(True), ca_usage, subject_key(CA_KEY)))
    check(99, "intermediate without subjectKeyIdentifier",
          issuer=ca(basic_constraints(True), ca_usage, authority_key(ROOT_KEY)))
    check(99, "intermediate without keyUsage", issuer=ca(basic_constraints(True), *ca_ids))
    check(99, "intermediate with non-critical basicConstraints",
          issuer=ca(basic_constraints(True, critical=False), ca_usage, *ca_ids))
    # The self-signed root as its own target. Section 4.2.1.1 lets it omit the identifier.
    root = certificate("Root", ROOT_KEY, "Root", ROOT_KEY, serial=1,
                       extensions=[basic_constraints(True), ca_usage, subject_key(ROOT_KEY)])
    case(99, "self-signed target without authorityKeyIdentifier", root, anchors=[ANCHOR])

    permitted = tlv(0xa0, seq(tlv(0x82, b"example.com")))
    for label, arc, value in (("nameConstraints", 30, seq(permitted)),
                              ("policyConstraints", 36, seq(tlv(0x81, b"\0"))),
                              ("inhibitAnyPolicy", 54, integer(0))):
        check(99, f"intermediate with critical {label}", "valid",
              issuer=ca(*authority, constraint(arc, value, True)))
        loose = ca(*authority, constraint(arc, value))
        check(99, f"intermediate with non-critical {label}", issuer=loose)
        case(99, f"intermediate with non-critical {label} and its exception", LEAF,
             anchors=[ANCHOR], candidates=[loose], settings=flags(ALLOW_NONCRITICAL_CONSTRAINTS))
    case(99, "intermediate without keyUsage and the constraint exception", LEAF, anchors=[ANCHOR],
         candidates=[ca(basic_constraints(True), *ca_ids)], path="invalid",
         settings=flags(ALLOW_NONCRITICAL_CONSTRAINTS))

    for label, extensions in (
            ("subjectKeyIdentifier", [ca_usage, authority_key(ROOT_KEY)]),
            ("keyUsage", [subject_key(ROOT_KEY), authority_key(ROOT_KEY)])):
        anchor = certificate("Root", ROOT_KEY, "Root", ROOT_KEY, serial=1,
                             extensions=[basic_constraints(True), *extensions])
        case(99, f"anchor without {label}", CA, anchors=[anchor], path="invalid")
        case(99, f"anchor without {label} and the profile exception", CA, anchors=[anchor],
             settings=flags(ALLOW_PROFILE_VIOLATIONS))

    # Section 6.1.1(d) takes the anchor as a name and key, so its serial number and
    # authorityKeyIdentifier are left unchecked.
    cross = {"extensions": [basic_constraints(True), ca_usage, subject_key(ROOT_KEY)]}
    for label, issuer, serial in (("cross-signed anchor without authorityKeyIdentifier",
                                   "Other", 1),
                                  ("self-signed anchor without authorityKeyIdentifier", "Root", 1),
                                  ("anchor with a zero serial", "Root", 0)):
        anchor = certificate("Root", ROOT_KEY, issuer, CA_KEY if issuer == "Other" else ROOT_KEY,
                             serial=serial, **cross)
        case(99, label, CA, anchors=[anchor])
    loose = certificate("Root", ROOT_KEY, "Root", ROOT_KEY, serial=1, ca=True,
                        extra=[constraint(54, integer(0))])
    case(99, "anchor with non-critical inhibitAnyPolicy", CA, anchors=[loose], path="invalid")

    # Extensions that must be non-critical. The exception still leaves the ones that path
    # validation does not process as unsupported.
    access = seq(seq(oid("1.3.6.1.5.5.7.48.1"), tlv(0x86, b"http://ocsp.example")))
    point = seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, b"http://crl.example/d.crl")))))
    attributes = seq(seq(oid("1.3.6.1.5.5.7.9.4"), tlv(0x31, tlv(0x13, b"US"))))
    for label, build, processed in (
            ("subjectKeyIdentifier", lambda c: subject_key(LEAF_KEY, c), True),
            ("authorityKeyIdentifier", lambda c: authority_key(CA_KEY, c), True),
            ("authorityInfoAccess", lambda c: extension("2b06010505070101", access,
                                                        255 if c else None), False),
            ("subjectInfoAccess", lambda c: extension("2b0601050507010b", access,
                                                      255 if c else None), False),
            ("subjectDirectoryAttributes", lambda c: constraint(9, attributes, c), False),
            ("freshestCRL", lambda c: constraint(46, point, c), False),
            ("noRevAvail", lambda c: constraint(56, b"\x05\x00", c), False)):
        rest = [value for name_, value in (("subjectKeyIdentifier", leaf_ids[0]),
                                           ("authorityKeyIdentifier", leaf_ids[1]))
                if name_ != label]
        for critical in (False, True):
            target = leaf(basic_constraints(False), leaf_usage, *rest, build(critical))
            check(109, f"target with {'critical' if critical else 'non-critical'} {label}",
                  "invalid" if critical else "valid", target=target,
                  relaxed="valid" if processed else "unsupported")
        anchor = certificate("Root", ROOT_KEY, "Root", ROOT_KEY, serial=1, extensions=[
            basic_constraints(True), ca_usage, build(True),
            *([] if label == "subjectKeyIdentifier" else [subject_key(ROOT_KEY)])])
        case(109, f"anchor with critical {label}", CA, anchors=[anchor], path="invalid")
    unknown = leaf(*end_entity, extension("2a0363", b"\x05\x00", 255))
    check(109, "target with an unknown critical extension", "unsupported", target=unknown,
          relaxed="unsupported")


def extension_values():
    """RFC 5280 section 4.2 lets a reader ignore an unrecognized non-critical extension."""
    private = "1.3.6.1.4.1.41482.3.3"
    samples = {"raw bytes": b"\5\7\1", "no bytes": b"", "a truncated length": b"\4\x82",
               "DER": b"\2\1\5", "trailing bytes": b"\5\0\0"}

    def leaf(identifier, value, critical=False):
        fields = [oid(identifier), *([tlv(1, b"\xff")] if critical else []), tlv(4, value)]
        return certificate("leaf", LEAF_KEY, "Root", ROOT_KEY, serial=600, extra=[seq(*fields)])

    for label, value in samples.items():
        case(119, f"private extension holding {label}", leaf(private, value), anchors=[ANCHOR])
        case(119, f"critical private extension holding {label}", leaf(private, value, True),
             anchors=[ANCHOR], path="unsupported")
        # The id-ce and id-pe arcs keep strict DER.
        for name_, identifier in (("subjectInfoAccess", "1.3.6.1.5.5.7.1.11"),
                                  ("an unassigned id-ce", "2.5.29.99")):
            case(119, f"{name_} extension holding {label}", leaf(identifier, value),
                 anchors=[ANCHOR], path="valid" if label == "DER" else "invalid")
    # The revocation check reads the same extensions.
    attested = certificate("leaf", LEAF_KEY, "CA", CA_KEY, serial=200,
                           extra=[seq(oid(private), tlv(4, samples["raw bytes"]))])
    for label, revoked, status in (("unlisted", [], "unrevoked"), ("listed", [200], "revoked")):
        case(119, f"private extension holding raw bytes, {label}", attested, anchors=[ANCHOR],
             candidates=[CA], crls=[ROOT_CRL, crl("CA", CA_KEY, 5, revoked)], revocation=status)

    # The extnValue OCTET STRING itself stays strict.
    broken = seq(oid(private), tlv(5, b"\5\7\1"))
    case(119, "private extension without an OCTET STRING",
         certificate("leaf", LEAF_KEY, "Root", ROOT_KEY, serial=601, extra=[broken]),
         anchors=[ANCHOR], path="invalid")

    # YubiKey PIV attestation chains from the go-piv tests. Firmware versions are raw bytes, and the
    # certificates have no key identifiers. The 4.3.7 device certificate has no basicConstraints.
    def attestation(name_):
        path = OUTPUT.parents[1] / "piv" / "yubikey_attestation" / f"{name_}.pem"
        return load_pem_x509_certificate(path.read_bytes()).public_bytes(Encoding.DER)

    profile, legacy = flags(ALLOW_PROFILE_VIOLATIONS), flags(
        ALLOW_PROFILE_VIOLATIONS | ALLOW_NON_CA_ANCHOR)
    for firmware, other, settings in (("5.4.3", "4.3.7", profile), ("4.3.7", "5.4.3", legacy)):
        anchors = [attestation(f"{firmware}_device")]
        key_certificate = attestation(f"{firmware}_key")
        case(119, f"YubiKey {firmware} attestation", key_certificate, anchors=anchors,
             settings=settings)
        case(119, f"YubiKey {firmware} attestation without its exceptions", key_certificate,
             anchors=anchors, path="invalid")
        case(119, f"YubiKey {firmware} device with a {other} key certificate",
             attestation(f"{other}_key"), anchors=anchors, settings=legacy, path="invalid")


def path_depth():
    """max_depth skips self-issued intermediates (RFC 5280 section 6.1.4(l))."""
    rolled_key, second_key = key("rolled ca"), key("second ca")
    rolled = certificate("CA", rolled_key, "CA", CA_KEY, serial=700, ca=True)
    second = certificate("Second", second_key, "CA", CA_KEY, serial=701, ca=True)
    paths = (("no intermediates", certificate("leaf", LEAF_KEY, "Root", ROOT_KEY, serial=702), [], 0),
             ("one intermediate", LEAF, [CA], 1),
             ("one intermediate and its key rollover",
              certificate("leaf", LEAF_KEY, "CA", rolled_key, serial=703), [CA, rolled], 1),
             ("two intermediates",
              certificate("leaf", LEAF_KEY, "Second", second_key, serial=704), [CA, second], 2))
    for label, target, candidates, needed in paths:
        for depth in range(3):
            case(103, f"{label} at depth {depth}", target, anchors=[ANCHOR], candidates=candidates,
                 settings={"TC_X509_MAX_DEPTH": str(depth)},
                 path="valid" if depth >= needed else "invalid")
    # The smaller of the caller's depth and the anchor's pathLenConstraint applies.
    limited = certificate("Root", ROOT_KEY, "Root", ROOT_KEY, serial=2, extensions=[
        constraint(19, seq(tlv(1, b"\xff"), integer(0)), critical=True), key_usage(CERT_AND_CRL_SIGN),
        subject_key(ROOT_KEY)])
    case(103, "anchor pathLenConstraint of zero above the target",
         certificate("leaf", LEAF_KEY, "Root", ROOT_KEY, serial=702), anchors=[limited],
         settings={"TC_X509_MAX_DEPTH": "2"})
    case(103, "anchor pathLenConstraint below the depth", LEAF, anchors=[limited], candidates=[CA],
         settings={"TC_X509_MAX_DEPTH": "2"}, path="invalid")
    # max_certificates still counts every certificate.
    case(103, "key rollover over max_certificates",
         certificate("leaf", LEAF_KEY, "CA", rolled_key, serial=703), anchors=[ANCHOR],
         candidates=[CA, rolled], path="limit",
         settings={"TC_X509_MAX_DEPTH": "1", "TC_X509_MAX_CERTIFICATES": "2"})


def decoy_issuers():
    """Certificates that share an issuer's name must not hide the path (RFC 4158 sections 2.4.2, 5.2)."""
    for copied in (False, True):
        def decoy(index, copied=copied):
            private = key(f"decoy {index}")
            named = subject_key(CA_KEY) if copied else subject_key(private)
            return certificate("CA", private, "CA", private, serial=800 + index, extensions=[
                basic_constraints(True), key_usage(CERT_AND_CRL_SIGN), named,
                authority_key(CA_KEY if copied else private)])

        kind = "decoys with the real key identifier" if copied else "decoys"
        for count in (2, 8, 40):
            decoys = [decoy(index) for index in range(count)]
            half = count // 2
            for place, candidates in (("before", [*decoys, CA]), ("after", [CA, *decoys]),
                                      ("around", [*decoys[:half], CA, *decoys[half:]])):
                case(120, f"{count} {kind} {place} the issuer", LEAF, anchors=[ANCHOR],
                     candidates=candidates)
        case(120, f"8 {kind} without the issuer", LEAF, anchors=[ANCHOR],
             candidates=[decoy(index) for index in range(8)], path="invalid")

    # A signature checked under one issuer certificate says nothing about another one with the same
    # name and key. The expired copy is signed by Inter and the current one is forged.
    inter_key = key("inter")
    inter = certificate("Inter", inter_key, "Root", ROOT_KEY, serial=870, ca=True)
    expired = certificate("CA", CA_KEY, "Inter", inter_key, serial=871, ca=True,
                          end=UPDATE)
    renewed = certificate("CA", CA_KEY, "Inter", inter_key, serial=872, ca=True)
    forged = certificate("CA", CA_KEY, "Inter", key("impostor"), serial=872, ca=True)
    for label, current, path in (("genuine", renewed, "valid"), ("forged", forged, "invalid")):
        for order, candidates in (("inter first", [inter, expired, current]),
                                  ("inter last", [expired, current, inter]),
                                  ("inter between", [expired, inter, current]),
                                  ("expired last", [inter, current, expired])):
            case(120, f"expired issuer certificate and a {label} current one, {order}", LEAF,
                 anchors=[ANCHOR], candidates=candidates, path=path)

    # Two CAs certify each other, and every certificate was renewed. The paths between them multiply
    # unless a name and key appear once.
    other_key = key("other ca")
    mesh = [certificate("CA", CA_KEY, "Other", other_key, serial=850 + index, ca=True)
            for index in range(6)]
    mesh += [certificate("Other", other_key, "CA", CA_KEY, serial=860 + index, ca=True)
             for index in range(6)]
    case(120, "renewed cross-certificates before the issuer", LEAF, anchors=[ANCHOR],
         candidates=[*mesh, CA])
    case(120, "renewed cross-certificates without the issuer", LEAF, anchors=[ANCHOR],
         candidates=mesh, path="invalid")
    # A cross-certificate as the target shares its name and key with an issuer in its own path.
    case(120, "cross-certificate target below its own CA",
         certificate("CA", CA_KEY, "Other", other_key, serial=870, ca=True), anchors=[ANCHOR],
         candidates=[mesh[6], CA])
    # One key under two names is two CAs, so the loop rule must compare both.
    case(120, "issuers that share a key under different names", LEAF, anchors=[ANCHOR],
         candidates=[certificate("CA", CA_KEY, "Second", CA_KEY, serial=871, ca=True),
                     certificate("Second", CA_KEY, "Root", ROOT_KEY, serial=872, ca=True)])
    # Anyone can certify the CA's public name and key, so these certificates verify the target. Their
    # own issuers multiply the longer paths, and the shorter path must be found first.
    for levels, width in ((1, 2), (3, 3), (5, 3), (6, 4), (10, 2)):
        keys = [key(f"mesh {level}") for level in range(levels + 1)]
        copies = [certificate("CA", CA_KEY, "M0", keys[0], serial=2000 + index, ca=True)
                  for index in range(width)]
        copies += [certificate(f"M{level}", keys[level], f"M{level + 1}", keys[level + 1],
                               serial=3000 + 20 * level + index, ca=True)
                   for level in range(levels) for index in range(width)]
        for place, candidates in (("before", [*copies, CA]), ("after", [CA, *copies])):
            case(120, f"{width} copies of the issuer's key below {levels} levels, {place} the issuer",
                 LEAF, anchors=[ANCHOR], candidates=candidates)


def unusable_crls():
    """RFC 5280 section 5.2 forbids using a CRL with an unprocessed critical extension, and
    section 5.2.3 requires a noncritical cRLNumber. Such a CRL affects only certificates
    in its scope (issue #121)."""
    def unknown(*, extra=(), issuer="CA"):
        return crl(issuer, CA_KEY, 7, extra=[extension("2a0304", tlv(5, b""), 255), *extra])

    def check(label, crls, revocation):
        case(121, label, LEAF, anchors=[ANCHOR], candidates=[CA], crls=[ROOT_CRL, *crls],
             revocation=revocation)

    good, revoking = crl("CA", CA_KEY, 5), crl("CA", CA_KEY, 5, [200])
    foreign = crl("Other", CA_KEY, 5, critical_number=True)
    covering = crl("CA", CA_KEY, 7, critical_number=True)
    # onlyContainsCACerts (RFC 5280 section 5.2.5) puts an end entity outside the scope.
    ca_only = constraint(28, seq(tlv(0x82, b"\xff")), True)

    check("no CRL from the issuer", [], "unsupported")
    for label, other in (("critical cRLNumber", foreign),
                         ("unknown critical extension", unknown(issuer="Other")),
                         ("CA-only scope", unknown(extra=[ca_only]))):
        check(f"unrelated CRL with {label} and no evidence", [other], "unsupported")
        check(f"unrelated CRL with {label} before a good CRL", [other, good], "unrevoked")
        check(f"unrelated CRL with {label} after a good CRL", [good, other], "unrevoked")
    for label, broken, status in (("critical cRLNumber", covering, "invalid"),
                                  ("unknown critical extension", unknown(), "unsupported")):
        check(f"covering CRL with {label} alone", [broken], status)
        check(f"covering CRL with {label} before a good CRL", [broken, good], status)
        check(f"covering CRL with {label} after a good CRL", [good, broken], status)
        check(f"covering CRL with {label} before a revoking CRL", [broken, revoking], "revoked")
        check(f"covering CRL with {label} after a revoking CRL", [revoking, broken], "revoked")


def distribution_points(value=None, critical=True):
    """cRLDistributionPoints with one URI fullName (RFC 5280 section 4.2.1.13)."""
    if value is None:
        value = seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, b"http://ca.test/ca.crl")))))
    return constraint(31, value, critical)


def critical_distribution_points():
    """A critical cRLDistributionPoints is allowed (RFC 5280 section 4.2.1.13). Path
    validation alone leaves it unprocessed. With revocation_follows, or through
    TC_X509_validate, revocation checking processes it (issue #125)."""
    def leaf(extra):
        return certificate("leaf", LEAF_KEY, "CA", CA_KEY, serial=200, extra=[extra])

    follows = {"TC_X509_REVOCATION_FOLLOWS": "1"}
    good, revoking = crl("CA", CA_KEY, 5), crl("CA", CA_KEY, 5, [200])
    # CRL signer searches read the candidates, so the anchor is one too.
    held = {"anchors": [ANCHOR], "candidates": [CA, ANCHOR]}

    def check(label, target, crls, path="valid", revocation=None, settings=None, **other):
        case(125, label, target, **{**held, **other}, crls=crls, path=path,
             revocation=revocation, settings=settings)

    critical, ordinary = leaf(distribution_points()), leaf(distribution_points(critical=False))
    check("critical on the target, path only", critical, [], path="unsupported")
    check("noncritical on the target, path only", ordinary, [])
    for label, target in (("critical", critical), ("noncritical", ordinary)):
        options = follows if target is critical else None
        check(f"{label} with a good CRL", target, [ROOT_CRL, good], revocation="unrevoked",
              settings=options, validate=("checked", "checked"))
        check(f"{label} with a revoking CRL", target, [ROOT_CRL, revoking], revocation="revoked",
              settings=options, validate=("revoked", "revoked"))
    # Without evidence the extension stays unprocessed, whatever the policy.
    check("critical without evidence", critical, [ROOT_CRL], revocation="unsupported",
          settings=follows, validate=("unsupported", "unsupported"))
    check("noncritical without evidence", ordinary, [ROOT_CRL], revocation="unsupported",
          validate=("unavailable", "unchecked"))
    check("critical and malformed", leaf(distribution_points(seq(seq()))), [ROOT_CRL, good],
          path="invalid", settings=follows, validate=("invalid", "invalid"))

    marked = certificate("CA", CA_KEY, "Root", ROOT_KEY, serial=100, ca=True,
                         extra=[distribution_points()])
    check("critical on the CA, path only", LEAF, [], path="unsupported", candidates=[marked])
    check("critical on the CA with evidence", LEAF, [ROOT_CRL, good], revocation="unrevoked",
          settings=follows, candidates=[marked, ANCHOR], validate=("checked", "checked"))
    check("critical on the CA without evidence", LEAF, [good], revocation="unsupported",
          settings=follows, candidates=[marked, ANCHOR],
          validate=("unsupported", "unsupported"))

    # A CRL signer is checked for revocation by the resolver itself.
    crl_key = key("ca crl only")
    for label, crls, revocation, results in (
            ("with evidence", [ROOT_CRL], "unrevoked", ("checked", "checked")),
            ("without evidence", [], "unsupported", ("unsupported", "unsupported"))):
        signer = certificate("CA", crl_key, "Root", ROOT_KEY, serial=102, extensions=[
            basic_constraints(False), key_usage((0x02, 1)), subject_key(crl_key),
            authority_key(ROOT_KEY), distribution_points()])
        check(f"critical on a CRL signer {label}", LEAF, [*crls, crl("CA", crl_key, 3)],
              revocation=revocation, candidates=[CA, signer, ANCHOR], validate=results)


def baseline_requirements():
    """CA/Browser Forum TLS Baseline Requirements 2.3.2 under TC_X509_PATH_BASELINE_REQUIREMENTS
    (issue #111). Each case runs with the flag and, unless default is None, without it."""
    host = "host.example.com"
    server_auth, client_auth = "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"
    any_purpose = "2.5.29.37.0"
    forbidden = (("codeSigning", "1.3.6.1.5.5.7.3.3"), ("emailProtection", "1.3.6.1.5.5.7.3.4"),
                 ("timeStamping", "1.3.6.1.5.5.7.3.8"), ("OCSPSigning", "1.3.6.1.5.5.7.3.9"),
                 ("precertificate signing", "1.3.6.1.4.1.11129.2.4.4"),
                 ("anyExtendedKeyUsage", any_purpose))
    reserved = "2.23.140.1.2.1"

    def eku(*purposes, critical=False):
        return constraint(37, seq(*(oid(value) for value in purposes)), critical)

    def policies(*identifiers):
        return constraint(32, seq(*(seq(oid(value)) for value in identifiers)))

    def san(*names, critical=False):
        return constraint(17, seq(*names), critical)

    def ip(*octets):
        return general_name(0x87, bytes(octets))

    def common_names(*values, tag=0x0c):
        return seq(*(tlv(0x31, seq(tlv(6, bytes.fromhex("550403")), tlv(tag, value.encode())))
                     for value in values))

    def make(subject, private, issuer, issuer_key, serial, extensions, *, subject_name=None,
             issuer_name=None, unique_ids=(), start=START, end=END, version=3, digest="sha256"):
        fields = [tlv(0xa0, integer(version - 1)), integer(serial),
                  signature_algorithm(issuer_key, digest), issuer_name or name(issuer.encode()),
                  seq(utc(start), utc(end)),
                  name(subject.encode()) if subject_name is None else subject_name, spki(private),
                  *unique_ids]
        if version == 1:
            del fields[0]
        elif extensions:
            fields.append(tlv(0xa3, seq(*extensions)))
        return sign(seq(*fields), issuer_key, digest)

    ca_bc, ca_ku = basic_constraints(True), key_usage(CERT_AND_CRL_SIGN)

    def root(extensions=None, *, private=ROOT_KEY, **fields):
        if extensions is None:
            extensions = [ca_bc, ca_ku, subject_key(private), authority_key(private)]
        return make("Root", private, "Root", private, 1, extensions, **fields)

    def intermediate(extensions=None, *, private=CA_KEY, issuer_key=ROOT_KEY, extra=(),
                     without=(), **fields):
        parts = {"bc": ca_bc, "ku": ca_ku, "ski": subject_key(private),
                 "aki": authority_key(issuer_key), "eku": eku(server_auth, client_auth)}
        if extensions is None:
            extensions = [value for part, value in parts.items() if part not in without]
        return make("CA", private, "Root", issuer_key, 2, [*extensions, *extra], **fields)

    def leaf(private=LEAF_KEY, *, issuer_key=CA_KEY, serial=3, extra=(), **replaced):
        fields = {name: replaced.pop(name) for name in tuple(replaced)
                  if name in ("subject_name", "issuer_name", "unique_ids", "start", "end", "version",
                              "digest")}
        parts = {"bc": basic_constraints(False), "ku": key_usage(DIGITAL_SIGNATURE),
                 "aki": authority_key(issuer_key), "eku": eku(server_auth),
                 "policies": policies(reserved), "san": san(dns(host))}
        parts.update(replaced)
        fields.setdefault("subject_name", common_names(host))
        return make(host, private, "CA", issuer_key, serial,
                    [*(value for value in parts.values() if value is not None), *extra], **fields)

    def check(label, path="invalid", *, anchor=None, issuer=None, target=None, default="valid",
              extra_flags=0, **case_fields):
        chain = {"anchors": [anchor or root()], "candidates": [issuer or intermediate()]}
        case(111, label, target or leaf(), path=path,
             settings=flags(BASELINE_REQUIREMENTS | extra_flags), **chain, **case_fields)
        if default is not None:
            case(111, f"{label} without the profile", target or leaf(), path=default,
                 settings=flags(extra_flags) if extra_flags else None, **chain, **case_fields)

    check("a chain that follows the profile", "valid", default=None)
    # Root certificate (section 7.1.2.1).
    root_ids = [subject_key(ROOT_KEY), authority_key(ROOT_KEY)]
    check("root of version 1", anchor=root([], version=1))
    check("root with an extendedKeyUsage",
          anchor=root([ca_bc, ca_ku, *root_ids, eku(server_auth)]))
    check("root without subjectKeyIdentifier", default="invalid",
          anchor=root([ca_bc, ca_ku, authority_key(ROOT_KEY)]))
    check("root without authorityKeyIdentifier", "valid",
          anchor=root([ca_bc, ca_ku, subject_key(ROOT_KEY)]), default=None)
    check("root authorityKeyIdentifier that differs from its key",
          anchor=root([ca_bc, ca_ku, subject_key(ROOT_KEY), authority_key(CA_KEY)]))
    check("root authorityKeyIdentifier with an issuer and serial",
          anchor=root([ca_bc, ca_ku, subject_key(ROOT_KEY), constraint(35, seq(
              tlv(0x80, key_identifier(ROOT_KEY)), tlv(0xa1, tlv(0xa4, name(b"Root"))),
              tlv(0x82, b"\x01")))]))
    check("root without keyUsage", default="invalid", anchor=root([ca_bc, *root_ids]))
    check("root without cRLSign", anchor=root([ca_bc, key_usage((0x04, 2)), *root_ids]))
    check("root with a non-critical keyUsage",
          anchor=root([ca_bc, key_usage(CERT_AND_CRL_SIGN, critical=False), *root_ids]))
    # Technically constrained and TLS subordinate CAs (sections 7.1.2.6 and 7.1.2.10).
    check("cross-certificate shape without extendedKeyUsage", "valid",
          issuer=intermediate(without=("eku",)), default=None)
    check("CA with anyExtendedKeyUsage alone", "valid",
          issuer=intermediate(without=("eku",), extra=[eku(any_purpose)]), default=None)
    check("CA extendedKeyUsage without serverAuth",
          issuer=intermediate(without=("eku",), extra=[eku(client_auth)]))
    check("CA extendedKeyUsage with emailProtection",
          issuer=intermediate(without=("eku",), extra=[eku(server_auth, forbidden[1][1])]))
    check("CA with a critical extendedKeyUsage",
          issuer=intermediate(without=("eku",), extra=[eku(server_auth, critical=True)]))
    check("CA without cRLSign",
          issuer=intermediate(without=("ku",), extra=[key_usage((0x04, 2))]))
    check("CA keyUsage with keyEncipherment", default="invalid",
          issuer=intermediate(without=("ku",), extra=[key_usage((0x26, 1))]))
    check("CA without authorityKeyIdentifier", default="invalid",
          issuer=intermediate(without=("aki",)))
    check("CA authorityKeyIdentifier that differs from its issuer",
          issuer=intermediate(without=("aki",), extra=[authority_key(CA_KEY)]))
    # Sections 7.1.2.5.2 and 7.1.2.10.8 let nameConstraints be non-critical.
    permitted = seq(tlv(0xa0, seq(dns("example.com"))))
    check("CA with non-critical nameConstraints", "valid", default="invalid",
          issuer=intermediate(extra=[constraint(30, permitted)]))
    check("CA with non-critical policyConstraints", default="invalid",
          issuer=intermediate(extra=[constraint(36, seq(tlv(0x80, b"\x05")))]))
    # Subscriber basicConstraints, nameConstraints and keys (section 7.1.2.7).
    check("subscriber without basicConstraints", "valid", target=leaf(bc=None), default=None)
    check("subscriber with non-critical basicConstraints",
          target=leaf(bc=basic_constraints(False, critical=False)))
    check("CA certificate as the subscriber",
          target=leaf(bc=ca_bc, extra=[subject_key(LEAF_KEY)]))
    check("subscriber of version 1", target=leaf(version=1), default="invalid")
    check("subscriber with a zero serial under the profile exception",
          target=leaf(serial=0), default="valid", extra_flags=ALLOW_PROFILE_VIOLATIONS)
    check("subscriber without authorityKeyIdentifier under the profile exception",
          target=leaf(aki=None), extra_flags=ALLOW_PROFILE_VIOLATIONS)
    check("subscriber authorityKeyIdentifier that differs from its issuer",
          target=leaf(aki=authority_key(ROOT_KEY)))
    # extendedKeyUsage (section 7.1.2.7.10).
    check("subscriber without extendedKeyUsage", target=leaf(eku=None))
    check("subscriber with a critical extendedKeyUsage",
          target=leaf(eku=eku(server_auth, critical=True)))
    check("subscriber extendedKeyUsage without serverAuth", target=leaf(eku=eku(client_auth)))
    check("subscriber with serverAuth and clientAuth", "valid",
          target=leaf(eku=eku(server_auth, client_auth)), default=None)
    for label, purpose in forbidden:
        check(f"subscriber with serverAuth and {label}",
              target=leaf(eku=eku(server_auth, purpose)))
    # keyUsage (section 7.1.2.7.11).
    check("subscriber without keyUsage", "valid", target=leaf(ku=None), default=None)
    check("subscriber with a non-critical keyUsage",
          target=leaf(ku=key_usage(DIGITAL_SIGNATURE, critical=False)))
    check("EC subscriber with digitalSignature and keyAgreement", "valid",
          target=leaf(ku=key_usage((0x88, 3))), default=None)
    check("EC subscriber without digitalSignature", target=leaf(ku=key_usage((0x08, 3))))
    check("subscriber with nonRepudiation", target=leaf(ku=key_usage((0xc0, 6))))
    # Certificate policies (section 7.1.2.7.9).
    check("subscriber without certificatePolicies", target=leaf(policies=None))
    check("subscriber without a reserved policy", target=leaf(policies=policies("1.3.6.1.4.1.1")))
    check("subscriber with two reserved policies",
          target=leaf(policies=policies(reserved, "2.23.140.1.2.2")))
    check("subscriber with anyPolicy", target=leaf(policies=policies(reserved, "2.5.29.32.0")))
    check("subscriber with a reserved and a private policy", "valid",
          target=leaf(policies=policies("1.3.6.1.4.1.1", "2.23.140.1.1")), default=None)
    # subjectAltName (sections 7.1.2.7.12 and 3.2.2.6).
    none = common_names()
    check("subscriber without subjectAltName", target=leaf(san=None, subject_name=none),
          default="invalid")
    check("subscriber without subjectAltName and with a common name",
          target=leaf(san=None))
    check("critical subjectAltName beside a subject",
          target=leaf(san=san(dns(host), critical=True)))
    check("critical subjectAltName with an empty subject", "valid",
          target=leaf(san=san(dns(host), critical=True), subject_name=none), default=None)
    check("subjectAltName with an email address",
          target=leaf(san=san(dns(host), general_name(0x81, b"a@example.com"))))
    accepted_names = (("a wildcard name", "*.example.com"), ("a P-label", "xn--bcher-kva.example"),
                      ("digits in a label", "123.example.com"))
    rejected_names = (("a single label", "localhost"), ("a wildcard of a single label", "*.com"),
                      ("a numeric top label", "192.0.2.1"),
                      ("a reserved LDH label", "ab--cd.example.com"),
                      ("a reverse zone name", "1.2.0.192.in-addr.arpa"),
                      ("an IPv6 reverse zone name", "1.0.ip6.arpa"),
                      ("the reverse zone itself", "IN-ADDR.arpa"),
                      ("the IPv6 reverse zone itself", "ip6.arpa"))
    for label, value in accepted_names:
        check(f"dNSName with {label}", "valid", default=None,
              target=leaf(san=san(dns(value)), subject_name=common_names(value)))
    for label, value in rejected_names:
        # A reverse zone name is refused for certificates issued from 2026-03-15.
        check(f"dNSName with {label}", default="valid",
              target=leaf(san=san(dns(value)), subject_name=common_names(value),
                          start=datetime.datetime(2026, 4, 1), end=datetime.datetime(2026, 8, 1)))
    for label, value in (("an underscore", "a_b.example.com"),
                         ("a partial wildcard", "a*.example.com")):
        check(f"dNSName with {label} under the profile exception",
              target=leaf(san=san(dns(value)), subject_name=common_names(value)),
              extra_flags=ALLOW_PROFILE_VIOLATIONS)
    # Common name (section 7.1.4.3).
    check("subscriber without a common name", "valid",
          target=leaf(subject_name=none,
                      san=san(dns(host), critical=True)), default=None)
    check("common name outside subjectAltName",
          target=leaf(subject_name=common_names("other.example.com")))
    check("common name that differs in case",
          target=leaf(subject_name=common_names("Host.example.com")))
    check("two common names", target=leaf(subject_name=common_names(host, host)))
    check("common name of another string type", default="invalid",
          target=leaf(subject_name=common_names(host, tag=0x16)))
    check("printable common name", "valid",
          target=leaf(subject_name=common_names(host, tag=0x13)), default=None)
    # Section 7.1.4.2 allows 64 characters.
    for length, path in ((64, "valid"), (65, "invalid")):
        value = "a" * (length - len(".b.example.com")) + ".b.example.com"
        check(f"common name of {length} characters", path, default="valid" if length > 64 else None,
              target=leaf(san=san(dns(value)), subject_name=common_names(value)))
    # Section 7.1.4.1: the issuer repeats the issuing CA's subject byte for byte.
    check("issuer name of another string type",
          target=leaf(issuer_name=common_names("CA", tag=0x13)))
    check("CA issuer name of another string type",
          issuer=intermediate(issuer_name=common_names("Root", tag=0x13)))
    # Unique identifiers (sections 7.1.2.7 and 7.1.2.10).
    issuer_id, subject_id = tlv(0x81, b"\x00\xaa"), tlv(0x82, b"\x00\xbb")
    check("subscriber with an issuerUniqueID", target=leaf(unique_ids=[issuer_id]))
    check("subscriber with a subjectUniqueID", target=leaf(unique_ids=[subject_id]))
    check("CA with a subjectUniqueID", issuer=intermediate(unique_ids=[subject_id]))
    addresses = (
        ("IPv4", "192.0.2.1", (192, 0, 2, 1), "valid"),
        ("IPv4 with a leading zero", "192.0.2.01", (192, 0, 2, 1), "invalid"),
        ("IPv6", "2001:db8::1", (0x20, 1, 0x0d, 0xb8, *[0] * 11, 1), "valid"),
        ("uppercase IPv6", "2001:DB8::1", (0x20, 1, 0x0d, 0xb8, *[0] * 11, 1), "invalid"),
        ("uncompressed IPv6", "2001:db8:0:0:0:0:0:1", (0x20, 1, 0x0d, 0xb8, *[0] * 11, 1), "invalid"),
        ("IPv6 with one zero group", "2001:db8:0:1:1:1:1:1",
         (0x20, 1, 0x0d, 0xb8, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1), "valid"),
        ("IPv6 with two equal zero runs", "2001:db8::1:0:0:1",
         (0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1), "valid"),
        ("IPv6 ending in zeros", "2001:db8::", (0x20, 1, 0x0d, 0xb8, *[0] * 12), "valid"),
        ("IPv4-mapped IPv6", "::ffff:192.0.2.1", (*[0] * 10, 0xff, 0xff, 192, 0, 2, 1), "valid"),
        ("IPv4-mapped IPv6 in hexadecimal", "::ffff:c000:201",
         (*[0] * 10, 0xff, 0xff, 192, 0, 2, 1), "valid"),
    )
    for label, text, octets, path in addresses:
        check(f"{label} common name", path, default=None if path == "valid" else "valid",
              target=leaf(san=san(ip(*octets)), subject_name=common_names(text)))
    # Validity periods (section 6.3.2), inclusive of both ends (section 1.6.1).
    second = datetime.timedelta(seconds=1)
    for start, days, at in ((datetime.datetime(2026, 1, 1), 398, AT),
                            (datetime.datetime(2026, 3, 15), 200, AT),
                            (datetime.datetime(2027, 3, 15), 100, "2027-04-01T00:00:00+00:00"),
                            (datetime.datetime(2029, 3, 15), 47, "2029-04-01T00:00:00+00:00")):
        end = start + datetime.timedelta(days=days) - second
        ca_dates = {"end": datetime.datetime(2031, 1, 1)}
        for label, last, path in ((f"{days} days", end, "valid"),
                                  (f"{days} days and one second", end + second, "invalid")):
            check(f"subscriber issued {start.date()} for {label}", path, at=at,
                  anchor=root(**ca_dates), issuer=intermediate(**ca_dates),
                  target=leaf(start=start, end=last), default=None)
    # Keys and signatures (sections 6.1.5, 6.1.6, 7.1.3.1 and 7.1.3.2).
    rsa_leaf = rsa_key("baseline leaf", 2048)
    encipher = key_usage((0x20, 5))
    check("RSA subscriber with keyEncipherment", "valid",
          target=leaf(rsa_leaf, ku=encipher), default=None)
    check("RSA subscriber with keyAgreement", target=leaf(rsa_leaf, ku=key_usage((0x88, 3))))
    for label, private in (("a 2052 bit RSA key", rsa_key("baseline odd", 2052)),
                           ("a secp256k1 key", key("baseline k1", ec.SECP256K1()))):
        check(f"subscriber with {label}", target=leaf(private))
    for label, private in (("a 1024 bit RSA key", rsa_key("baseline small", 1024)),
                           ("a P-192 key", key("baseline p192", ec.SECP192R1()))):
        check(f"subscriber with {label} under the weak key exception",
              target=leaf(private), extra_flags=ALLOW_WEAK_KEYS)
    for label, private in (("P-384", key("baseline p384", ec.SECP384R1())),
                           ("P-521", key("baseline p521", ec.SECP521R1()))):
        check(f"subscriber with a {label} key", "valid", target=leaf(private), default=None)
    weak_root = rsa_key("baseline weak root", 1024)
    check("root with a 1024 bit RSA key under the weak key exception",
          anchor=root(private=weak_root),
          issuer=intermediate(issuer_key=weak_root), extra_flags=ALLOW_WEAK_KEYS)
    rsa_ca = rsa_key("baseline ca", 2048)
    check("RSA issuing CA", "valid", issuer=intermediate(private=rsa_ca),
          target=leaf(issuer_key=rsa_ca), default=None)
    check("SHA-1 signature under the SHA-1 exception",
          target=leaf(digest="sha1"), extra_flags=ALLOW_SHA1)
    check("P-256 issuer signing with SHA-384", target=leaf(digest="sha384"))
    p384 = key("baseline p384 ca", ec.SECP384R1())
    check("P-384 issuer signing with SHA-384", "valid", default=None,
          issuer=intermediate(private=p384), target=leaf(issuer_key=p384, digest="sha384"))
    # A CRL signer is no TLS server, so the profile leaves its path alone. This
    # CRL-only certificate breaks several subscriber rules and still revokes.
    crl_key = key("baseline crl only")
    crl_only = certificate("CA", crl_key, "Root", ROOT_KEY, serial=4, extensions=[
        basic_constraints(False), key_usage((0x02, 1)), subject_key(crl_key),
        authority_key(ROOT_KEY)])
    for label, listed, revocation in (("lists the server certificate", [3], "revoked"),
                                      ("is empty", [], "unrevoked")):
        case(111, f"separate CRL signer whose CRL {label}", leaf(), anchors=[root()],
             candidates=[intermediate(), crl_only], revocation=revocation,
             crls=[crl("Root", ROOT_KEY, 1), crl("CA", crl_key, 3, listed)],
             settings=flags(BASELINE_REQUIREMENTS))
    # cRLDistributionPoints is non-critical (section 7.1.2), also when revocation
    # checking follows and would process a critical one.
    for label, critical, path, revocation in (("a critical", True, "invalid", None),
                                              ("a non-critical", False, "valid", "unrevoked")):
        case(111, f"subscriber with {label} cRLDistributionPoints",
             leaf(extra=[distribution_points(critical=critical)]), anchors=[root()],
             candidates=[intermediate(), root()], crls=[crl("Root", ROOT_KEY, 1),
                                                      crl("CA", CA_KEY, 3)],
             path=path, revocation=revocation,
             settings={**flags(BASELINE_REQUIREMENTS), "TC_X509_REVOCATION_FOLLOWS": "1"})
    non_critical = constraint(30, permitted)
    check("root with non-critical nameConstraints", "valid", default="invalid",
          anchor=root([ca_bc, ca_ku, *root_ids, non_critical]))
def no_revocation_available():
    """noRevAvail (RFC 9608) says that no revocation information exists. The
    certificate skips the revocation step unless the policy requires evidence
    for it too, and is invalid with a CA basicConstraints, CRL distribution
    points, freshestCRL or an OCSP access location (issue #116)."""
    marker = constraint(56, tlv(5, b""))

    def leaf(*extra, value=marker):
        return certificate("leaf", LEAF_KEY, "CA", CA_KEY, serial=200, extra=[value, *extra])

    def access(method):
        location = tlv(0x86, b"http://ca.test/access")
        return extension("2b06010505070101", seq(seq(oid(method), location)))

    ocsp, issuers = "1.3.6.1.5.5.7.48.1", "1.3.6.1.5.5.7.48.2"
    require = {"TC_X509_REQUIRE_NO_REV_AVAIL": "1"}
    good, revoking = crl("CA", CA_KEY, 5), crl("CA", CA_KEY, 5, [200])
    held = {"anchors": [ANCHOR], "candidates": [CA, ANCHOR]}

    def check(label, target, crls, path="valid", revocation=None, **other):
        case(116, label, target, **{**held, **other}, crls=crls, path=path,
             revocation=revocation)

    target = leaf()
    for label, crls, default, required, results in (
            ("without evidence", [ROOT_CRL], "not-available", "unsupported",
             ("unchecked", "unchecked", "unavailable")),
            ("with a good CRL", [ROOT_CRL, good], "not-available", "unrevoked",
             ("unchecked", "unchecked", "checked")),
            ("with a revoking CRL", [ROOT_CRL, revoking], "not-available", "revoked",
             ("unchecked", "unchecked", "revoked"))):
        check(f"skipped {label}", target, crls, revocation=default, validate=results)
        check(f"required {label}", target, crls, revocation=required, settings=require)
    # The CA above the target still needs evidence.
    check("skipped with the CA uncovered", target, [], revocation="unsupported",
          validate=("unavailable", "unchecked", "unavailable"))
    check("with a CA issuers location", leaf(access(issuers)), [ROOT_CRL],
          revocation="not-available")

    invalid = ("invalid", "invalid", "invalid")
    for label, forbidden in (
            ("critical", leaf(value=constraint(56, tlv(5, b""), True))),
            ("with a value", leaf(value=constraint(56, tlv(5, b"\x00")))),
            ("that is no NULL", leaf(value=constraint(56, seq()))),
            ("with trailing data", leaf(value=constraint(56, tlv(5, b"") * 2))),
            ("twice", leaf(marker)),
            ("with distribution points", leaf(distribution_points(critical=False))),
            ("with critical distribution points", leaf(distribution_points())),
            ("with freshestCRL", leaf(constraint(
                46, seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, b"http://ca.test/d.crl")))))))),
            ("with an OCSP location", leaf(access(ocsp)))):
        check(f"noRevAvail {label}", forbidden, [ROOT_CRL, good], path="invalid",
              validate=invalid)
    marked = certificate("CA", CA_KEY, "Root", ROOT_KEY, serial=100, ca=True, extra=[marker])
    check("noRevAvail on a CA", LEAF, [ROOT_CRL, good], path="invalid",
          candidates=[marked], validate=invalid)

    # A CRL signer with noRevAvail needs no status of its own.
    crl_key = key("ca crl only")
    signer = certificate("CA", crl_key, "Root", ROOT_KEY, serial=110, extensions=[
        basic_constraints(False), key_usage((0x02, 1)), subject_key(crl_key),
        authority_key(ROOT_KEY), marker])
    signed = [crl("CA", crl_key, 3)]
    signers = {"candidates": [CA, signer, ANCHOR]}
    check("on a CRL signer", LEAF, signed, revocation="unsupported", **signers)
    check("on a CRL signer beside the root CRL", LEAF, [ROOT_CRL, *signed],
          revocation="unrevoked", **signers, validate=("checked", "checked", "checked"))
def rsa_modulus_widths():
    """Signer keys that this library cannot verify with are unsupported (issue #110).

    RFC 8017 section 3.1 allows any modulus length, so a signature by such a key says nothing
    about whether it is forged. Keys below 2048 bits stay invalid by the SP 800-131A rule of
    issue #118 and reach the RSA check only with its exception."""
    def signer(private, spki_value=None):
        return certificate("Root", private, "Root", private, serial=1, ca=True,
                           subject_spki=spki_value)

    def check(label, private, path, flag=0, anchor=None):
        issued = certificate("leaf", LEAF_KEY, "Root", private, serial=400)
        case(110, label, issued, anchors=[anchor or signer(private)], path=path,
             settings=flags(flag) if flag else None)

    keys = {size: rsa_key(f"rsa {size}", size) for size in (2047, 2560, 3070, 3071)}
    for size in (2560, 3070, 3071):
        check(f"RSA-{size} anchor", keys[size], "unsupported")
    check("RSA-2047 anchor", keys[2047], "invalid")
    check("RSA-2047 anchor and the weak key exception", keys[2047], "unsupported", ALLOW_WEAK_KEYS)

    partial = certificate("CA", keys[3071], "Root", ROOT_KEY, serial=401, ca=True)
    below = certificate("leaf", LEAF_KEY, "CA", keys[3071], serial=402)
    case(110, "RSA-3071 intermediate", below, anchors=[ANCHOR], candidates=[partial],
         path="unsupported")
    holder = certificate("Root", keys[3071], "Root", ROOT_KEY, serial=403, extensions=[
        basic_constraints(False), key_usage((0x02, 1)), subject_key(keys[3071]),
        authority_key(ROOT_KEY)])
    case(110, "CRL signed by RSA-3071",
         certificate("leaf", LEAF_KEY, "Root", ROOT_KEY, serial=404), anchors=[ANCHOR],
         candidates=[holder], crls=[crl("Root", keys[3071], 1)], revocation="unsupported")

    # id-ea-rsa (2.5.8.1.1) is not the rsaEncryption identifier of RFC 3279 section 2.3.1.
    private = rsa_key("rsa 2048", 2048)
    numbers = private.public_key().public_bytes(Encoding.DER, PublicFormat.PKCS1)
    other = seq(seq(oid("2.5.8.1.1"), b"\x05\x00"), bits(numbers))
    check("signer key identified as id-ea-rsa", private, "unsupported",
          anchor=signer(private, other))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    output = parser.parse_args().output
    for build in (separate_crl_keys, anchor_certificates, key_and_hash_strength, key_usage_by_key,
                  certificate_profile, extension_values, path_depth, decoy_issuers, several_keys,
                  dns_leading_period, dns_wildcards, mailbox_constraints, other_name_constraints,
                  dns_name_syntax, unusable_crls, critical_distribution_points,
                  baseline_requirements, empty_constraints, no_revocation_available,
                  rsa_modulus_widths, unusable_listings):
        build()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"cases": CASES}, indent=1) + "\n")
    print(f"wrote {len(CASES)} cases to {output}")


if __name__ == "__main__":
    main()
