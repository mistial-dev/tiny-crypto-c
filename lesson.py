# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the results printed by the published guide programs."""
import hashlib
import hmac
import re
import subprocess


def check_hashes(page, output):
    # Each example hashes the same message. Compute the reference values
    # independently so a copied expected value cannot hide a wrong answer.
    expected = {name: hashlib.new(name, b"abc").hexdigest()
                for name in ("sha1", "sha224", "sha256", "sha384", "sha512")}
    expected["BLAKE2s-128"] = hashlib.blake2s(b"abc", digest_size=16).hexdigest()
    expected["BLAKE2s-256"] = hashlib.blake2s(b"abc").hexdigest()
    expected["keyed BLAKE2b-256"] = hashlib.blake2b(b"abc", key=b"key", digest_size=32).hexdigest()
    actual = re.findall(r"\b[0-9a-f]{32,}[ \t]*$", output.lower(), re.M)
    actual = [digest.rstrip() for digest in actual]
    if sorted(actual) != sorted(expected.values()):
        missing = [name for name, digest in expected.items() if digest not in actual]
        raise ValueError(f"{page}: expected eight digests, got {len(actual)}, "
                         f"missing or incorrect: {missing}")


def check_hkdf(page, output):
    # Reuse the inputs from RFC 5869 Appendix A.1 across all five hashes.
    # SHA-1 needs three blocks for 42 bytes, SHA-512 needs only one.
    salt, ikm, info = bytes(range(13)), b"\x0b" * 22, bytes(range(0xf0, 0xfa))
    expected = []
    for name in ("sha1", "sha224", "sha256", "sha384", "sha512"):
        prk = hmac.digest(salt, ikm, name)
        block = material = b""
        counter = 1
        while len(material) < 42:
            block = hmac.digest(prk, block + info + bytes([counter]), name)
            material += block
            counter += 1
        expected.append(f"{name} {material[:42].hex()}")
    if sorted(output.lower().splitlines()) != sorted(expected):
        raise ValueError(f"{page}: expected five labeled HKDF results {expected}, got {output!r}")


def execute(page, command, **options):
    if page.stem not in ("hash", "hkdf", "kdf", "pbkdf2"):
        subprocess.run(command, check=True, **options)
        return
    result = subprocess.run(command, stdout=subprocess.PIPE, text=True, check=True, **options)
    if page.stem == "hash":
        check_hashes(page, result.stdout)
    elif page.stem == "hkdf":
        check_hkdf(page, result.stdout)
    else:
        expected, = re.findall(r"^```text\n(.*?)^```", page.read_text(), re.M | re.S)
        if result.stdout.splitlines() != expected.splitlines():
            raise ValueError(f"{page} produced {result.stdout!r}, expected {expected!r}")
    print(result.stdout, end="")
