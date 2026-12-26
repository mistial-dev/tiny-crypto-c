#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate tests/vectors/cms/credential, the credential signer rule cases.

The first case is a CHUID that names the wrong signing certificate. The others are
a root and two CIV content signers, one under CertiPath id-civContentSigning and
one under another issuer's policy, signed with the synthetic NEXGEN issuer and
signer keys.

The CHUID and content signing key are the synthetic NEXGEN ones in
tests/vectors/twic/synthetic/nexgen. The signer gains a signingCertificateV2
attribute holding the hash of the card authentication certificate, and the
signature is redone. RSA PKCS #1 v1.5 is deterministic, so a rerun writes
identical bytes. Requires cryptography.
"""
import datetime
import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from pki_fixtures import elements, oid, seq, tlv

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "tests/vectors/twic/synthetic/nexgen"
OUTPUT = ROOT / "tests/vectors/cms/credential"
NAME = "other-certificate-chuid.bin"
# id-PIV-content-signing (FIPS 201-3 section 4.2.2).
CONTENT_SIGNING = "2.16.840.1.101.3.6.7"
# CertiPath id-civContentSigning, and a policy no profile defines.
CIV_SIGNERS = {"civ-signer.der": "1.3.6.1.4.1.24019.1.1.2.4", "civ-other-signer.der": "1.2.3.4"}


def members(data):
    """The (tag, value) pairs of DER contents."""
    return [(tag, value) for tag, _, value in elements(data)]


def encode(parts):
    return b"".join(tlv(tag, value) for tag, value in parts)


def only(data):
    (item,) = members(data)
    return item


def with_attribute(signature, attribute, key):
    """The SignedData ContentInfo with one more signed attribute (RFC 5652 section 5.4)."""
    content_info = members(only(signature)[1])
    signed = members(only(content_info[1][1])[1])
    signer = members(only(signed[-1][1])[1])
    attributes = [encoded for _, encoded, _ in elements(signer[3][1])]
    contents = b"".join(sorted(attributes + [attribute]))
    signer[3] = (0xa0, contents)
    signer[5] = (4, key.sign(tlv(0x31, contents), padding.PKCS1v15(), hashes.SHA256()))
    signed[-1] = (0x31, tlv(0x30, encode(signer)))
    content_info[1] = (0xa0, tlv(0x30, encode(signed)))
    return tlv(0x30, encode(content_info))


def private_key(name):
    return serialization.load_pem_private_key((INPUT / "keys" / name).read_bytes(), None)


def usage(**bits):
    """A KeyUsage extension with only the named bits set."""
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
             "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{item: bits.get(item, False) for item in names})


def common_name(value):
    return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, value)])


def civ_certificates():
    """The CIV root and signers as DER, by file name. Serial numbers and dates are fixed."""
    root_key, signer_key = private_key("issuer.pem"), private_key("signer.pem")
    root_name = common_name("Synthetic CIV Root")

    def builder(subject, key, serial):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(root_name)
                .public_key(key.public_key()).serial_number(serial)
                .not_valid_before(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
                .not_valid_after(datetime.datetime(2036, 1, 1, tzinfo=datetime.timezone.utc))
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False))

    certificates = {"civ-root.der": builder(root_name, root_key, 1)
                    .add_extension(x509.BasicConstraints(True, None), True)
                    .add_extension(usage(key_cert_sign=True, crl_sign=True), True)}
    for serial, (name, policy) in enumerate(CIV_SIGNERS.items(), 2):
        certificates[name] = (
            builder(common_name("Synthetic CIV Content Signer"), signer_key, serial)
            .add_extension(usage(digital_signature=True), True)
            .add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier(CONTENT_SIGNING)]), True)
            .add_extension(x509.CertificatePolicies(
                [x509.PolicyInformation(x509.ObjectIdentifier(policy), None)]), False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), False))
    return {name: item.sign(root_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
            for name, item in certificates.items()}


def chuid():
    key = private_key("signer.pem")
    other = (INPUT / "card.der").read_bytes()
    # RFC 5035 section 3: SigningCertificateV2 with one SHA-256 ESSCertIDv2.
    identifier = seq(tlv(4, hashlib.sha256(other).digest()))
    attribute = seq(oid("1.2.840.113549.1.9.16.2.47"), tlv(0x31, seq(seq(identifier))))
    tag, fields = only((INPUT / "signed-chuid.bin").read_bytes())
    parts = [(field, with_attribute(value, attribute, key) if field == 0x3e else value)
             for field, value in members(fields)]
    return tlv(tag, encode(parts))


if __name__ == "__main__":
    OUTPUT.mkdir(parents=True, exist_ok=True)
    values = {NAME: chuid(), **civ_certificates()}
    for name, value in values.items():
        (OUTPUT / name).write_bytes(value)
    (OUTPUT / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(value).hexdigest()}  {name}\n" for name, value in sorted(values.items())))
