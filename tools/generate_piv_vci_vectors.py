# SPDX-License-Identifier: GPL-2.0-or-later
"""Regenerate the PIV VCI replay vectors with Python cryptography."""
from pathlib import Path

from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from sm_fixtures import session, tlv


class Transcript:
    def __init__(self, material):
        width = len(material) // 4
        self.command_key = algorithms.AES(material[width:2 * width])
        self.encryption_key = algorithms.AES(material[2 * width:3 * width])
        self.response_key = algorithms.AES(material[3 * width:])
        self.command_chain = self.response_chain = bytes(16)
        self.counter = 1

    @staticmethod
    def mac(key, message):
        calculator = cmac.CMAC(key)
        calculator.update(message)
        return calculator.finalize()

    def encrypted_data(self, plaintext, response=False):
        counter = self.counter.to_bytes(16, "big")
        if response:
            counter = b"\x80" + counter[1:]
        encrypt_iv = Cipher(self.encryption_key, modes.ECB()).encryptor()
        iv = encrypt_iv.update(counter) + encrypt_iv.finalize()
        padded = plaintext + b"\x80" + bytes(15 - len(plaintext) % 16)
        encrypt_data = Cipher(self.encryption_key, modes.CBC(iv)).encryptor()
        return tlv(0x87, b"\x01" + encrypt_data.update(padded) + encrypt_data.finalize())

    def exchange(self, command, data, answer, status, has_le=False):
        header = b"\x0c" + command
        field = self.encrypted_data(data)
        if has_le:
            field += tlv(0x97, b"\x00")
        authenticated = header + b"\x80" + bytes(11) + field
        self.command_chain = self.mac(self.command_key, self.command_chain + authenticated)
        field += tlv(0x8e, self.command_chain[:8])
        request = header + bytes([len(field)]) + field + b"\x00"

        response = self.encrypted_data(answer, response=True) if answer else b""
        response += tlv(0x99, status.to_bytes(2, "big"))
        self.response_chain = self.mac(self.response_key, self.response_chain + response)
        response += tlv(0x8e, self.response_chain[:8]) + b"\x90\x00"
        self.counter += 1
        return request, response

    def discover(self, policy):
        aid = tlv(0x4f, bytes.fromhex("a000000308000010000100"))
        pin_policy = b"\x5f\x2f\x02" + bytes([policy, 0])
        return self.exchange(bytes.fromhex("cb3fff"), bytes.fromhex("5c017e"),
                             tlv(0x7e, aid + pin_policy), 0x9000, has_le=True)

    def pair(self, status):
        return self.exchange(bytes.fromhex("200098"), b"65135275", b"", status)


def vectors(bits):
    fixture = session(bits)
    material = fixture["material"]
    transcript = Transcript(material)
    yield "handshake", fixture["request"], fixture["response"] + b"\x90\x00"
    yield "pairing_policy", *transcript.discover(0x48)
    yield "pairing_rejected", *transcript.pair(0x6300)
    yield "pairing_retry", *transcript.pair(0x9000)
    transcript = Transcript(material)
    transcript.discover(0x48)
    yield "pairing_accepted", *transcript.pair(0x9000)
    yield "pairing_waived", *Transcript(material).discover(0x4c)
    yield "vci_absent", *Transcript(material).discover(0x40)


if __name__ == "__main__":
    directory = Path(__file__).resolve().parents[1] / "tests/vectors/piv/synthetic/sm"
    for width in (256, 384):
        rows = (f"{name} {request.hex()} {response.hex()}\n"
                for name, request, response in vectors(width))
        (directory / f"vci-p{width}.txt").write_text("".join(rows), encoding="ascii")
