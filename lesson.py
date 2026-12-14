# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the results printed by the published guide programs."""
import hashlib
import hmac
import re
import subprocess


def check_ccl(page, output):
    if output.splitlines() != ["2 records, revision 2"]:
        raise ValueError(f"{page}: expected two staged records and a published replacement")


def check_piv_sm(page, output):
    if output.splitlines() != ["PIV response"]:
        raise ValueError(f"{page}: expected the authenticated second response")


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


# NIST GCM-AES128 Example #4 uses a 128-bit tag. The short-tag test
# checks the leftmost 64 bits of that result (SP 800-38D section 7.1).
GCM_CIPHERTEXT = ("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                  "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985")
GCM_TAG = "64c0232904af398a5b67c10b53a5024d"
GCM_AAD = re.compile(r"(?:aad_update|update_aad|AppendAssociatedData)\s*\(")


def check_gcm(page, output):
    expected = [f"ciphertext {GCM_CIPHERTEXT}", f"tag {GCM_TAG}", f"short {GCM_TAG[:16]}"]
    if output.lower().splitlines() != expected:
        raise ValueError(f"{page}: streaming GCM differs from NIST example 4: {output!r}")


def check_hash_macs(page, output):
    key = bytes(range(0x40, 0x60))
    expected = []
    for digest in ("sha1", "sha224", "sha256", "sha384", "sha512"):
        tag = hmac.digest(key, b"payload", digest).hex()
        expected.append(f"hmac-{digest} {tag} {tag[:8]}")
    # OpenSSL KMAC256, custom=demo, size=32 and size=4. The output
    # length enters the calculation, so compute each tag separately.
    expected.append("kmac256 d0c2ccac5a4ce6467ceafb45b320ecd08a7d93e0b8c573402054cf0138a4c9b1 a9135fa6")
    if output.lower().splitlines() != expected:
        raise ValueError(f"{page}: unexpected HMAC or KMAC256 results {output!r}")


def check_mac(page, output):
    # AES-CMAC example 2 for each NIST key size. Both legacy records
    # authenticate the seven ASCII bytes of "payload" with the guide keys.
    expected = [
        "aes128 070a16b46b4d4144f79bdd9dd04a287c",
        "aes192 9e99a7bf31e710900662f65e617c5184",
        "aes256 28a7023f452e8f82bd4bf28d8c37c35c",
        "tdea b15e40d9f4764737",
        "retail 0cb43f9ec8d635ae",
    ]
    if output.lower().splitlines() != expected:
        raise ValueError(f"{page}: unexpected streaming MAC results {output!r}")


def check_printed_values(page, output):
    expected, = re.findall(r"^```text\n(.*?)^```", page.read_text(), re.M | re.S)
    if output.splitlines() != expected.splitlines():
        raise ValueError(f"{page} produced {output!r}, expected {expected!r}")


# Some chapters contain multiple independent programs. Identify the streaming
# example by its API calls so the check follows it when sections move.
STREAM_CALLS = {
    "aead": GCM_AAD,
    "mac": re.compile(r"(?:set_iv|SetIv|set_chaining_value)\s*\("),
}
CHECKS = {
    "twic-ccl": check_ccl,
    "piv-sm": check_piv_sm,
    "hash": check_hashes,
    "hkdf": check_hkdf,
    "kdf": check_printed_values,
    "pbkdf2": check_printed_values,
    "aead": check_gcm,
    "mac": check_mac,
}


# Independent PyCryptodome 3.23.0 results for the second packet in each
# guide. CCM authenticates the selected tag length as part of the input.
SHORT_PACKETS = {
    "ccm-short": "ccm-short 3022f709626f3b 066f83ce8e95",
    "eax-short": "eax-short 8222b646f21af9 203c30ef",
}


class ExampleRun:
    """Track results across programs, including guides that combine modes."""

    def __init__(self, language):
        self.language = language
        self.executed = 0
        self.compiled_only = 0
        self.pending = set(CHECKS) | set(SHORT_PACKETS) | {"hash-macs"}

    def execute(self, page, command, *, program, **options):
        self.executed += 1
        check = CHECKS.get(page.stem)
        if not check:
            subprocess.run(command, check=True, **options)
            return
        result = subprocess.run(command, stdout=subprocess.PIPE, text=True, check=True, **options)
        selector = STREAM_CALLS.get(page.stem)
        if not selector or selector.search(program):
            check(page, result.stdout)
            self.pending.discard(page.stem)
        if page.stem == "mac" and re.search(r"^hmac-sha", result.stdout, re.I | re.M):
            check_hash_macs(page, result.stdout)
            self.pending.remove("hash-macs")
        if page.stem == "aead":
            for line in result.stdout.lower().splitlines():
                label = line.partition(" ")[0]
                if label in SHORT_PACKETS:
                    if line != SHORT_PACKETS[label] or label not in self.pending:
                        raise ValueError(f"{page}: incorrect or duplicate result {line!r}")
                    self.pending.remove(label)
        print(result.stdout, end="")

    def finish(self):
        if self.pending:
            raise ValueError(f"{self.language}: missing example results {sorted(self.pending)}")
        print(f"{self.language}: ran {self.executed} programs, "
              f"compiled {self.compiled_only} additional snippets")
