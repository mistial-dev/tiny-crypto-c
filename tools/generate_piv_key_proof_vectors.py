# SPDX-License-Identifier: GPL-2.0-or-later
"""Build card proof transcripts from published captures and synthetic keys."""
import argparse
from datetime import datetime, timezone
import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, utils

from generate_piv_vci_vectors import Transcript
from sm_fixtures import session, tlv


def protected_transcript(root):
    fixture = session(256)
    transcript = Transcript(fixture["material"])
    capture = (root / "sm_captures/fixtures/sd33_card4.txt").read_text().splitlines()
    yield "handshake", fixture["request"], fixture["response"] + b"\x90\x00"
    for slot in ("9e", "9a"):
        if slot == "9a":
            yield "discovery", *transcript.discover(0x4c)
        prefix = f"authenticate 11 {slot} 81 "
        challenge, answer = map(bytes.fromhex, next(
            row.removeprefix(prefix) for row in capture if row.startswith(prefix)
        ).split()[:2])
        data = tlv(0x7c, tlv(0x82, b"") + tlv(0x81, challenge))
        yield f"proof_{slot}", *transcript.exchange(bytes.fromhex("8711" + slot), data,
                                                  answer, 0x9000, has_le=True)


def synthetic_rsa_key(root):
    # Only the published synthetic TWIC card key is used here.
    return serialization.load_pem_private_key(
        (root.parent / "twic/synthetic/nexgen/keys/card.pem").read_bytes(), None
    )


def pss_encoding(key, digest, salt):
    h = hashlib.sha256(bytes(8) + digest + salt).digest()
    database = bytes(190) + b"\x01" + salt
    mask = b"".join(hashlib.sha256(h + counter.to_bytes(4, "big")).digest()
                    for counter in range(7))
    masked = bytearray(left ^ right for left, right in zip(database, mask))
    masked[0] &= 0x7f
    encoded = bytes(masked) + h + b"\xbc"
    numbers = key.private_numbers()
    signature = pow(int.from_bytes(encoded, "big"), numbers.d, numbers.public_numbers.n)
    signature = signature.to_bytes(256, "big")
    key.public_key().verify(signature, digest, padding.PSS(padding.MGF1(hashes.SHA256()), 32),
                            utils.Prehashed(hashes.SHA256()))
    return encoded, signature


def pss_transcript(root):
    digest = salt = bytes(range(32))
    encoded, signature = pss_encoding(synthetic_rsa_key(root), digest, salt)
    return "\n".join((digest.hex(), encoded.hex(), tlv(0x7c, tlv(0x82, signature)).hex())) + "\n"


def nexgen_transcript(root, use_pss):
    key = synthetic_rsa_key(root)
    assert key.key_size == 2048
    seed = bytes(range(127))
    salt = bytes(range(32)) if use_pss else b""
    digest = hashlib.sha256(seed).digest()
    if use_pss:
        encoded, signature = pss_encoding(key, digest, salt)
    else:
        signature = key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        numbers = key.public_key().public_numbers()
        encoded = pow(int.from_bytes(signature, "big"), numbers.e, numbers.n).to_bytes(256, "big")
    data = tlv(0x7c, tlv(0x82, b"") + tlv(0x81, encoded))
    reply = tlv(0x7c, tlv(0x82, signature))
    short_first = bytes.fromhex("1087079eff") + data[:255]
    short_last = bytes.fromhex("0087079e") + bytes([len(data) - 255]) + data[255:] + b"\x00"
    return "\n".join((seed.hex(), salt.hex(), digest.hex(), short_first.hex(), short_last.hex(),
                      reply[:256].hex() + "6108", reply[256:].hex() + "9000")) + "\n"


def p384_transcript(root):
    key = ec.derive_private_key(1, ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "Synthetic PIV key proof")])
    certificate = (x509.CertificateBuilder()
                   .issuer_name(name)
                   .subject_name(name)
                   .public_key(key.public_key())
                   .serial_number(1)
                   .not_valid_before(datetime(2024, 1, 1, tzinfo=timezone.utc))
                   .not_valid_after(datetime(2035, 1, 1, tzinfo=timezone.utc))
                   .add_extension(x509.KeyUsage(True, False, False, False, False,
                                                False, False, False, False), critical=True)
                   .sign(synthetic_rsa_key(root), hashes.SHA256()))
    digest = bytes(range(48))
    signature = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA384()),
                                        deterministic_signing=True))
    key.public_key().verify(signature, digest, ec.ECDSA(utils.Prehashed(hashes.SHA384())))
    return "\n".join((certificate.public_bytes(serialization.Encoding.DER).hex(),
                      digest.hex(), tlv(0x7c, tlv(0x82, signature)).hex())) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check the existing vectors")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1] / "tests/vectors/piv"
    protected = "".join(f"{name} {command.hex()} {reply.hex()}\n"
                        for name, command, reply in protected_transcript(root))
    for path, data in {
        root / "synthetic/sm/key-proof-p256.txt": protected,
        root / "synthetic/key-proof-rsa2048-pss.txt": pss_transcript(root),
        root / "synthetic/key-proof-p384.txt": p384_transcript(root),
        root.parent / "twic/synthetic/nexgen/key-proof-pkcs1v15.txt": nexgen_transcript(root, False),
        root.parent / "twic/synthetic/nexgen/key-proof-pss.txt": nexgen_transcript(root, True),
    }.items():
        if args.check:
            if path.read_text(encoding="ascii") != data:
                parser.error(f"outdated file: {path}")
        else:
            path.write_text(data, encoding="ascii")


if __name__ == "__main__":
    main()
