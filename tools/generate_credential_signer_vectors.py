#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate tests/vectors/cms/credential, a CHUID that names the wrong signing certificate.

The CHUID and content signing key are the synthetic NEXGEN ones in
tests/vectors/twic/synthetic/nexgen. The signer gains a signingCertificateV2
attribute holding the hash of the card authentication certificate, and the
signature is redone. RSA PKCS #1 v1.5 is deterministic, so a rerun writes
identical bytes. Requires cryptography.
"""
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from pki_fixtures import oid, seq, tlv

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "tests/vectors/twic/synthetic/nexgen"
OUTPUT = ROOT / "tests/vectors/cms/credential"
NAME = "other-certificate-chuid.bin"


def elements(data):
    """Split definite-length BER-TLV data with one-byte tags into (tag, value) pairs."""
    result, at = [], 0
    while at < len(data):
        tag, first = data[at], data[at + 1]
        at += 2
        if first > 0x80:
            width = first - 0x80
            first = int.from_bytes(data[at:at + width], "big")
            at += width
        result.append((tag, data[at:at + first]))
        at += first
    return result


def encode(parts):
    return b"".join(tlv(tag, value) for tag, value in parts)


def only(data):
    (item,) = elements(data)
    return item


def with_attribute(signature, attribute, key):
    """The SignedData ContentInfo with one more signed attribute (RFC 5652 section 5.4)."""
    content_info = elements(only(signature)[1])
    signed = elements(only(content_info[1][1])[1])
    signer = elements(only(signed[-1][1])[1])
    attributes = [tlv(tag, value) for tag, value in elements(signer[3][1])]
    contents = b"".join(sorted(attributes + [attribute]))
    signer[3] = (0xa0, contents)
    signer[5] = (4, key.sign(tlv(0x31, contents), padding.PKCS1v15(), hashes.SHA256()))
    signed[-1] = (0x31, tlv(0x30, encode(signer)))
    content_info[1] = (0xa0, tlv(0x30, encode(signed)))
    return tlv(0x30, encode(content_info))


def chuid():
    key = serialization.load_pem_private_key((INPUT / "keys/signer.pem").read_bytes(), None)
    other = (INPUT / "card.der").read_bytes()
    # RFC 5035 section 3: SigningCertificateV2 with one SHA-256 ESSCertIDv2.
    identifier = seq(tlv(4, hashlib.sha256(other).digest()))
    attribute = seq(oid("1.2.840.113549.1.9.16.2.47"), tlv(0x31, seq(seq(identifier))))
    ((tag, fields),) = elements((INPUT / "signed-chuid.bin").read_bytes())
    parts = [(field, with_attribute(value, attribute, key) if field == 0x3e else value)
             for field, value in elements(fields)]
    return tlv(tag, encode(parts))


if __name__ == "__main__":
    OUTPUT.mkdir(parents=True, exist_ok=True)
    value = chuid()
    (OUTPUT / NAME).write_bytes(value)
    (OUTPUT / "SHA256SUMS").write_text(f"{hashlib.sha256(value).hexdigest()}  {NAME}\n")
