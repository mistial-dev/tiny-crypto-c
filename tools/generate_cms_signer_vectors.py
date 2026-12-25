#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate tests/vectors/cms/signer, the CMS signer rules replayed by each binding.

Certificates, CRL and signing keys come from generate_x509_regression_vectors,
so a rerun writes identical bytes and the output holds no private keys.
Validity covers 2026 and the evaluation time is 2026-06-01T00:00:00Z.

Requires cryptography 43 or later with OpenSSL 3.2 for deterministic ECDSA.
"""
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

import generate_x509_regression_vectors as pki
from pki_fixtures import integer, name, oid, seq, tlv

OUTPUT = pki.ROOT / "tests/vectors/cms/signer"
CONTENT = b"signer rules"
DATA = "1.2.840.113549.1.7.1"
SHA256 = seq(oid("2.16.840.1.101.3.4.2.1"))
# keyUsage bits as (value, unused bits).
KEY_ENCIPHERMENT = (0x20, 5)

ROOT_KEY, SIGNER_KEY = pki.key("cms root"), pki.key("cms signer")
ROOT = pki.certificate("CMS Root", ROOT_KEY, "CMS Root", ROOT_KEY, serial=1, ca=True)


def signer_certificate(usage, serial):
    return pki.certificate("signer", SIGNER_KEY, "CMS Root", ROOT_KEY, serial=serial, extensions=[
        pki.basic_constraints(False), pki.key_usage(usage), pki.subject_key(SIGNER_KEY),
        pki.authority_key(ROOT_KEY)])


def attribute(identifier, value):
    """One RFC 5652 section 5.3 Attribute with a single value."""
    return seq(oid(identifier), tlv(0x31, value))


def signed_data(certificate, serial, extra=()):
    """An attached SignedData with one issuerAndSerialNumber signer (RFC 5652 section 5)."""
    attributes = [attribute("1.2.840.113549.1.9.3", oid(DATA)),
                  attribute("1.2.840.113549.1.9.4", tlv(4, hashlib.sha256(CONTENT).digest())),
                  *extra]
    contents = b"".join(sorted(attributes))
    signature = SIGNER_KEY.sign(tlv(0x31, contents),
                                ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    signer = seq(integer(1), seq(name(b"CMS Root"), integer(serial)), SHA256,
                 tlv(0xa0, contents), pki.ECDSA_SHA256, tlv(4, signature))
    value = seq(integer(1), tlv(0x31, SHA256), seq(oid(DATA), tlv(0xa0, tlv(4, CONTENT))),
                tlv(0xa0, certificate), tlv(0x31, signer))
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xa0, value))


def vectors():
    # anchors.der is an RFC 5914 TrustAnchorList holding the root certificate.
    files = {"root.cer": ROOT, "anchors.der": seq(ROOT), "root.crl": pki.crl("CMS Root", ROOT_KEY, 1)}
    for label, usage, serial in (("signing", pki.DIGITAL_SIGNATURE, 2),
                                 ("key-encipherment", KEY_ENCIPHERMENT, 3)):
        certificate = signer_certificate(usage, serial)
        files[f"{label}.cer"] = certificate
        files[f"{label}.p7s"] = signed_data(certificate, serial)
    return files


if __name__ == "__main__":
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for filename, value in vectors().items():
        (OUTPUT / filename).write_bytes(value)
