#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Certificate, CRL, OCSP and CMS fixtures for message-signature algorithms.

Needs OpenSSL 3.4 or later. The keys are throwaway, live in a temporary
directory and are not written out, so each run makes new signatures. Every
time is fixed around the evaluation time 2026-06-15T12:00:00Z.

    python3 tools/generate_signature_x509_fixtures.py --openssl PATH eddsa
    python3 tools/generate_signature_x509_fixtures.py --openssl PATH mldsa
    python3 tools/generate_signature_x509_fixtures.py --openssl PATH mldsa_cms

mldsa_cms holds the ML-DSA-44 SignerInfo digest cases of RFC 9882 section 3.3
with their own certificates.
"""

import argparse
import base64
import hashlib
import pathlib
import subprocess
import tempfile

from pki_fixtures import integer, oid, seq, tlv

ROOT = pathlib.Path(__file__).resolve().parent.parent
FAMILIES = {"eddsa": ("Ed25519", "Ed448"), "mldsa": ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")}
ALGORITHM_OIDS = {"Ed25519": "1.3.101.112", "Ed448": "1.3.101.113",
                  "ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
                  "ML-DSA-87": "2.16.840.1.101.3.4.3.19"}

DATA = "1.2.840.113549.1.7.1"
SIGNED_DATA = "1.2.840.113549.1.7.2"
CONTENT_TYPE = "1.2.840.113549.1.9.3"
ALGORITHM_PROTECTION = "1.2.840.113549.1.9.52"
MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
SHA1 = "1.3.14.3.2.26"
SHA224 = "2.16.840.1.101.3.4.2.4"
SHA256 = "2.16.840.1.101.3.4.2.1"
SHA384 = "2.16.840.1.101.3.4.2.2"
SHA512 = "2.16.840.1.101.3.4.2.3"
SHAKE256 = "2.16.840.1.101.3.4.2.12"
SHAKE256_LEN = "2.16.840.1.101.3.4.2.18"
SHA3_256 = "2.16.840.1.101.3.4.2.8"
OCSP_BASIC = "1.3.6.1.5.5.7.48.1.1"
CONTENT = b"abc\n"
# The longer ML-DSA signatures keep one of each structure. ML-DSA-44 covers
# the CMS forms that do not depend on the parameter set.
SHORT = ("ca", "leaf", "other_key", "crl", "ocsp", "cms_attributes", "cms_wrong_digest")
SHORT_ALGORITHMS = ("ML-DSA-65", "ML-DSA-87")


def run(openssl, *arguments):
    return subprocess.run([openssl, *arguments], check=True, capture_output=True).stdout


def elements(data):
    """Split DER contents into (tag, encoded, value) triples. One-byte tags."""
    result = []
    while data:
        tag, length, header = data[0], data[1], 2
        if length & 0x80:
            header += length & 0x7f
            length = int.from_bytes(data[2:header], "big")
        result.append((tag, data[:header + length], data[header:header + length]))
        data = data[header + length:]
    return result


def inside(encoded):
    return elements(elements(encoded)[0][2])


class Signer:
    """One certificate and its throwaway private key."""

    def __init__(self, openssl, folder, algorithm, label):
        self.openssl, self.folder, self.algorithm = openssl, folder, algorithm
        self.key = folder / f"{label}.key"
        run(openssl, "genpkey", "-algorithm", algorithm.upper(), "-out", self.key)

    def sign(self, message):
        path = self.folder / "message"
        path.write_bytes(message)
        return run(self.openssl, "pkeyutl", "-sign", "-rawin", "-inkey", self.key, "-in", path)

    def identify(self, der):
        """Keep the certificate and the fields other structures repeat."""
        self.certificate = der
        fields = inside(inside(der)[0][1])
        self.serial = fields[1][1]
        self.subject = fields[5][1]
        self.public_key = elements(fields[6][2])[1][2][1:]

    def algorithm_identifier(self, *parameters):
        return seq(oid(ALGORITHM_OIDS[self.algorithm]), *parameters)


def certificates(openssl, folder, algorithm):
    authority = Signer(openssl, folder, algorithm, algorithm + "-ca")
    leaf = Signer(openssl, folder, algorithm, algorithm + "-leaf")
    dates = ("-not_before", "20200101000000Z", "-not_after", "20600101000000Z")
    ca_pem = folder / "ca.pem"
    run(openssl, "req", "-x509", "-new", "-key", authority.key, "-subj", f"/CN={algorithm} CA",
        "-out", ca_pem, *dates,
        "-addext", "keyUsage=critical,keyCertSign,cRLSign,digitalSignature")
    request = folder / "leaf.csr"
    run(openssl, "req", "-new", "-key", leaf.key, "-subj", f"/CN={algorithm} signer", "-out",
        request)
    extensions = folder / "leaf.ext"
    extensions.write_text("keyUsage=critical,digitalSignature\n"
                          "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    leaf_pem = folder / "leaf.pem"
    run(openssl, "x509", "-req", "-in", request, "-CA", ca_pem, "-CAkey", authority.key,
        "-set_serial", "0x1234", "-extfile", extensions, "-out", leaf_pem, *dates)
    for signer, pem in ((authority, ca_pem), (leaf, leaf_pem)):
        signer.identify(run(openssl, "x509", "-in", pem, "-outform", "DER"))
    return authority, leaf


def bit_string(value):
    return tlv(3, b"\x00" + value)


def signed(signer, body, parameters=()):
    """SIGNED{body}: the body, the signature algorithm and the signature."""
    return seq(body, signer.algorithm_identifier(*parameters), bit_string(signer.sign(body)))


def key_identifier(signer):
    """RFC 5280 section 4.2.1.2 method 1, as in the certificates."""
    return hashlib.sha1(signer.public_key).digest()


def revocation_list(authority):
    body = seq(integer(1), authority.algorithm_identifier(), authority.subject,
               tlv(0x17, b"260601000000Z"), tlv(0x17, b"260701000000Z"),
               tlv(0xa0, seq(seq(oid("2.5.29.35"), tlv(4, seq(tlv(0x80, key_identifier(authority))))),
                             seq(oid("2.5.29.20"), tlv(4, integer(1))))))
    return signed(authority, body)


def ocsp_response(authority, leaf):
    certificate_id = seq(seq(oid(SHA1)), tlv(4, hashlib.sha1(authority.subject).digest()),
                         tlv(4, hashlib.sha1(authority.public_key).digest()), leaf.serial)
    single = seq(certificate_id, tlv(0x80, b""), tlv(0x18, b"20260615000000Z"),
                 tlv(0xa0, tlv(0x18, b"20260701000000Z")))
    data = seq(tlv(0xa1, authority.subject), tlv(0x18, b"20260615000000Z"), seq(single))
    basic = signed(authority, data)
    return seq(tlv(0x0a, b"\x00"),
               tlv(0xa0, seq(oid(OCSP_BASIC), tlv(4, basic))))


def content_digest(algorithm):
    """The digest identifiers and value of RFC 8419 sections 2.3 and 3, and of
    RFC 9882 section 3.3, which has every ML-DSA signer support SHA-512."""
    if algorithm == "Ed25519" or algorithm.startswith("ML-DSA"):
        identifier = seq(oid(SHA512))
        return identifier, identifier, hashlib.sha512(CONTENT).digest()
    return (seq(oid(SHAKE256_LEN), integer(512)), seq(oid(SHAKE256)),
            hashlib.shake_256(CONTENT).digest(64))


def cms(leaf, attributes, attached=True, constructed=False, parameters=(), digest_identifier=None,
        protected=None, digest_value=None):
    """protected is the digestAlgorithm a CMSAlgorithmProtection attribute names (RFC 6211)."""
    with_attributes, without_attributes, digest = content_digest(leaf.algorithm)
    identifier = digest_identifier or (with_attributes if attributes else without_attributes)
    digest = digest_value or digest
    signed_attributes = b""
    message = CONTENT
    if attributes:
        members = sorted((seq(oid(CONTENT_TYPE), tlv(0x31, oid(DATA))),
                          seq(oid(MESSAGE_DIGEST), tlv(0x31, tlv(4, digest)))))
        if protected:
            signature = tlv(0xa1, leaf.algorithm_identifier()[2:])  # short form: one OID
            members = sorted(members + [seq(oid(ALGORITHM_PROTECTION),
                                            tlv(0x31, seq(protected, signature)))])
        message = tlv(0x31, b"".join(members))
        signed_attributes = tlv(0xa0, b"".join(members))
    signer = seq(integer(1), seq(leaf.issuer, leaf.serial), identifier, signed_attributes,
                 leaf.algorithm_identifier(*parameters), tlv(4, leaf.sign(message)))
    encapsulated = oid(DATA)
    if attached:
        octets = tlv(4, CONTENT)
        if constructed:
            octets = tlv(0x24, tlv(4, CONTENT[:2]) + tlv(4, CONTENT[2:]))
        encapsulated += tlv(0xa0, octets)
    body = seq(integer(1), tlv(0x31, identifier), seq(encapsulated),
               tlv(0xa0, leaf.certificate), tlv(0x31, signer))
    return seq(oid(SIGNED_DATA), tlv(0xa0, body))


def c_array(name, data):
    rows = ["".join(f"0x{byte:02x}," for byte in data[i:i + 20]) for i in range(0, len(data), 20)]
    return f"static const uint8_t {name}[] = {{\n" + "\n".join(rows) + "};\n"


def wrong_digest(leaf):
    """Signed attributes under a digest the algorithm does not allow."""
    if leaf.algorithm.startswith("ML-DSA"):
        # The longest SHA-2 digest RFC 9882 table 1 leaves out for the set.
        name, identifier = {"ML-DSA-44": ("sha224", SHA224), "ML-DSA-65": ("sha256", SHA256),
                            "ML-DSA-87": ("sha384", SHA384)}[leaf.algorithm]
        return cms(leaf, True, digest_identifier=seq(oid(identifier)),
                   digest_value=hashlib.new(name, CONTENT).digest())
    other = SHA512 if leaf.algorithm == "Ed448" else SHAKE256
    return cms(leaf, True, digest_identifier=seq(oid(other)))


def fixtures(openssl, algorithm):
    with tempfile.TemporaryDirectory() as temporary:
        folder = pathlib.Path(temporary)
        authority, leaf = certificates(openssl, folder, algorithm)
        leaf.issuer = authority.subject
        other = Signer(openssl, folder, algorithm, algorithm + "-other")
        other_spki = run(openssl, "pkey", "-in", other.key, "-pubout", "-outform", "DER")
        values = {
            "ca": authority.certificate,
            "leaf": leaf.certificate,
            "other_key": other_spki,
            "crl": revocation_list(authority),
            "ocsp": ocsp_response(authority, leaf),
            "cms_attributes": cms(leaf, True),
            "cms_direct": cms(leaf, False),
            "cms_detached": cms(leaf, False, attached=False),
            "cms_constructed": cms(leaf, False, constructed=True),
            "cms_protected": cms(leaf, True, protected=content_digest(algorithm)[0]),
            "cms_protected_other": cms(leaf, True, protected=content_digest(algorithm)[1]
                                       if algorithm == "Ed448" else seq(oid(SHAKE256))),
            "cms_parameters": cms(leaf, True, parameters=(tlv(5, b""),)),
            "cms_wrong_digest": wrong_digest(leaf),
        }
    prefix = algorithm.lower().replace("-", "")
    return "".join(c_array(f"{prefix}_{name}", value) for name, value in values.items()
                   if algorithm not in SHORT_ALGORITHMS or name in SHORT)


def digest_fixtures(openssl, algorithm="ML-DSA-44"):
    """SignerInfo digest cases. Without signed attributes the digestAlgorithm is
    ignored. With them SHAKE256 is id-shake256 with absent parameters."""
    with tempfile.TemporaryDirectory() as temporary:
        authority, leaf = certificates(openssl, pathlib.Path(temporary), algorithm)
        leaf.issuer = authority.subject
        shake = hashlib.shake_256(CONTENT).digest(64)
        values = {
            "ca": authority.certificate,
            "leaf": leaf.certificate,
            "cms_direct_sha1": cms(leaf, False, digest_identifier=seq(oid(SHA1))),
            "cms_direct_sha256": cms(leaf, False, digest_identifier=seq(oid(SHA256))),
            "cms_direct_sha3": cms(leaf, False, digest_identifier=seq(oid(SHA3_256))),
            "cms_shake": cms(leaf, True, digest_identifier=seq(oid(SHAKE256)),
                             digest_value=shake),
            "cms_shake_parameters": cms(leaf, True,
                                        digest_identifier=seq(oid(SHAKE256), tlv(5, b"")),
                                        digest_value=shake),
            "cms_shake_length": cms(leaf, True,
                                    digest_identifier=seq(oid(SHAKE256_LEN), integer(512)),
                                    digest_value=shake),
        }
    return "".join(c_array(f"mldsa44_digest_{name}", value) for name, value in values.items())


def rfc_certificates():
    """The self-signed ML-DSA certificates of RFC 9881 appendix C.3."""
    text = ""
    for number, set_ in ((13, 44), (14, 65), (15, 87)):
        pem = (ROOT / "tests" / "vectors" / "x509" / "rfc" / f"rfc9881_{number}.crt.pem").read_text()
        body = "".join(line for line in pem.splitlines() if line and not line.startswith("-----"))
        text += c_array(f"rfc9881_mldsa{set_}", base64.b64decode(body))
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("family", choices=sorted((*FAMILIES, "mldsa_cms")))
    parser.add_argument("--openssl", default="openssl")
    arguments = parser.parse_args()
    version = run(arguments.openssl, "version").split()[1].decode()
    text = ("/* SPDX-FileCopyrightText: Mistial Dev\n"
            " * SPDX-License-Identifier: GPL-2.0-or-later */\n"
            f"/* Generated by tools/generate_signature_x509_fixtures.py with OpenSSL {version}.\n"
            " * The private keys are discarded. Do not edit. */\n"
            "#include <stdint.h>\n\n/* clang-format off */\n")
    if arguments.family == "mldsa_cms":
        text += digest_fixtures(arguments.openssl)
    else:
        text += "".join(fixtures(arguments.openssl, item) for item in FAMILIES[arguments.family])
    if arguments.family == "mldsa":
        text += rfc_certificates()
    text += "/* clang-format on */\n"
    (ROOT / "tests" / "support" / f"{arguments.family}_x509_fixtures.h").write_text(text)


if __name__ == "__main__":
    main()
