# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the results printed by the published guide programs."""
import hashlib
import hmac
import re
import subprocess


def check_rsa(page, output):
    if output.splitlines() != ["RSA-2048: both encodings match",
                              "Prepared key: 52 public work units"]:
        raise ValueError(f"{page}: expected matching encodings and a reusable public key")


def check_barcode(page, output):
    if output.splitlines() != ["VALUE"]:
        raise ValueError(f"{page}: expected the text of the DAB field")


def check_tlv(page, output):
    if output.splitlines() != ["2 roots, 1 child, AB"]:
        raise ValueError(f"{page}: cursor, walk and stream must recover the complete record")


def check_x509_lists(page, output):
    if output.splitlines() != ["CN A, critical CA, 1 policy, DNS a.test"]:
        raise ValueError(f"{page}: check the name, extensions, policies and DNS fields")


def check_certificate_fields(page, output):
    if output.splitlines() != ["CN match, DNS permitted, valid through 1830297600"]:
        raise ValueError(f"{page}: check the name, constraints and inclusive validity boundary")


def check_extensions(page, output):
    if output.splitlines() != ["CA path 0, usage 96, 2 purposes"]:
        raise ValueError(f"{page}: expected a zero path length, two usage bits and two purposes")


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
        tag = hmac.digest(key, b"payload", digest)
        # The shortest regular HMAC tag is half the digest and at least 16 bytes.
        shortest = max(16, len(tag) // 2)
        expected.append(f"hmac-{digest} {tag.hex()} {tag[:shortest].hex()}")
    # OpenSSL KMAC256, custom=demo, size=32 and size=16. The output
    # length enters the calculation, so compute each tag separately.
    expected.append("kmac256 d0c2ccac5a4ce6467ceafb45b320ecd08a7d93e0b8c573402054cf0138a4c9b1 "
                    "bb2a342ba0472c41f68503480c7f4c03")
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


# Independently computed with OpenSSL 3.6.3 CMAC, AES-256-CBC and
# DES-EDE3-CBC. For these two PRFs, K(0) = CMAC(fixed) is appended
# to counter-mode input and supplies the initial feedback block.
CMAC_DERIVATIONS = """\
aes256-counter 69facb5253488d6e636b46db957e4155e6bc7d355cc6e7e8d32a9e6956f38572b7ef9e153a6b3e7f844731c8b0f0619cd1f917eb28c998b060e337049c1301b279
aes256-feedback 65892c2864e81b79af6aacd33a65b783c0923a0594e2de642cd68b40aeca0143be1ae25fd22af1c65eb0dd0cae03e0b7fcfde1ff5f2d8e81d9da6edbca3d87761a
aes256-pipeline 65892c2864e81b79af6aacd33a65b783de10cf325ef0642c129a771963c088ca6fd7dbbab11edcb21c4f7ef278ad0920457c84165e88687155eb2fec62c8a6d65f
tdea3-counter af58e114091a76e64070d346c4d064f7c4d63b2977b44efd174eb84dd251eecb1589e0ce7852a8437d68f3abfa241c50af16c045f34315a2a3abf6e2f2e40eacca
tdea3-feedback b9b1004cde960f7f69aa79501170c6b09e837a0827cf8e608f0b5442d17fdbcb0d00cf745860612a8640e561291b0cf7a9a4342de30bd23ada2183d2dd45c424fb
tdea3-pipeline b9b1004cde960f7f60ca4ac6f5de92c9530927cee01c3b99ee9f7f154773c22060fd9f6593ea37337a1d83b739fbc24351b3268877a58a512eed6e50fcc0c42cb8
""".splitlines()


def check_multiblock_kdf(page, output):
    # At 65 bytes even SHA-512 has a partial final block.
    key = bytes(range(32))
    fixed = b"record\0v1" + (65 * 8).to_bytes(4, "big")
    single_step, keyed = [], []
    for name in ("sha1", "sha224", "sha256", "sha384", "sha512"):
        width = hashlib.new(name).digest_size
        info = counter = feedback = pipeline = b""
        previous, chain = bytes(width), fixed
        for i in range(1, 65 // width + 2):
            index = i.to_bytes(4, "big")
            info += hashlib.new(name, index + key + b"v1").digest()
            counter += hmac.digest(key, index + fixed, name)
            previous = hmac.digest(key, previous + index + fixed, name)
            feedback += previous
            chain = hmac.digest(key, chain, name)
            pipeline += hmac.digest(key, chain + index + fixed, name)
        single_step.append(f"sskdf-{name} {info[:65].hex()}")
        for mode, material in (("counter", counter), ("feedback", feedback), ("pipeline", pipeline)):
            keyed.append(f"hmac-{name}-{mode} {material[:65].hex()}")
    expected = single_step + keyed + CMAC_DERIVATIONS
    lines = output.lower().splitlines()
    if len(lines) != len(expected):
        raise ValueError(f"{page}: expected {len(expected)} derivations, got {len(lines)}")
    for line, reference in zip(lines, expected):
        if line != reference:
            raise ValueError(f"{page}: expected {reference}, got {line!r}")


def check_pbkdf2_hashes(page, output):
    expected = []
    for name in ("sha1", "sha224", "sha256", "sha384", "sha512"):
        key = hashlib.pbkdf2_hmac(name, b"example", b"Q" * 16, 10, 33)
        expected.append(f"{name} {key.hex()}")
    if output.splitlines() != expected:
        raise ValueError(f"{page}: unexpected PBKDF2 keys {output!r}")


def check_printed_values(page, output):
    expected, = re.findall(r"^```text\n(.*?)^```", page.read_text(), re.M | re.S)
    if output.splitlines() != expected.splitlines():
        raise ValueError(f"{page} produced {output!r}, expected {expected!r}")


# Some chapters contain multiple independent programs. Identify the streaming
# example by its API calls so the check follows it when sections move.
STREAM_CALLS = {
    "aead": GCM_AAD,
    "tlv": re.compile(r"(?:TC_TLV_walk|tlv::walk|Der::walk|\.tlv_walk|Tlv\.Walk)\s*\("),
    "mac": re.compile(r"(?:set_iv|SetIv|set_chaining_value)\s*\("),
}
CHECKS = {
    "rsa": check_rsa,
    "tlv": check_tlv,
    "twic-ccl": check_ccl,
    "twic-barcode": check_barcode,
    "x509-extensions": check_extensions,
    "x509-checks": check_certificate_fields,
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
    "ccm-short": "ccm-short 3022f709626f3b a0903908116c2263",
    "eax-short": "eax-short 8222b646f21af9 203c30ef647e4694",
}


# A chapter can contain a short introduction and a second program that
# covers more algorithms. Require both, regardless of their order.
ADDITIONAL_CHECKS = {
    "pbkdf2": ("sha1 ", check_pbkdf2_hashes),
    "x509-extensions": ("cn ", check_x509_lists),
    "mac": ("hmac-sha", check_hash_macs),
    "kdf": ("sskdf-sha", check_multiblock_kdf),
}


# Some bindings group several tasks in a single program. Require each
# result exactly once per chapter, regardless of program boundaries.
CHAPTER_RESULTS = {
    "x509-trust-anchors": {"Trust anchor: key ID 01, missing path controls"},
    "x509-ocsp": {"OCSP: 96 request bytes, try later"},
    "x509-crl": {"CRL: version 2, list 7, key ID 42"},
    "drbg": {"Generated 32 bytes", "Single request too large", "Filled 65537 bytes"},
    "lds": {"LDS: group 1 matches, reversed parts differ, group 2 absent, group 16 empty"},
    "cms": {"CMS: 1 signer, SHA-256 matches abc, changed content rejected"},
    "eac-cvc": {"EAC: DE00002, 94 signed bytes, 1 extension"},
    "der": {
        "SHA-256, absent and NULL, truncation rejected",
        "128, true, 1.2.3.4, 5 bits, r=128 s=3",
        "Matching public fields, n=3233 e=17",
    },
    "piv-card": {
        "Certificate: slot and TWIC agree, 5 DER bytes",
        "OID: CIV content signing, PIV FASC-N, wrapped input unknown",
        "36 PIV, 5 Legacy, 12 NEXGEN, 2 on card",
        "20360229",
        "Biometric records: 2 views, widths 421 and 274",
        "Discovery: 2 application identifiers",
        "Printed: 2026-09-10, valid through 23:59:59 UTC",
    },
}


class ExampleRun:
    """Track results across programs, including guides that combine modes."""

    def __init__(self, language):
        self.language = language
        self.executed = 0
        self.compiled_only = 0
        self.pending = set(CHECKS) | set(SHORT_PACKETS)
        self.pending.update(prefix for prefix, _ in ADDITIONAL_CHECKS.values())
        self.pending.update(CHAPTER_RESULTS)
        self.remaining = {name: outputs.copy() for name, outputs in CHAPTER_RESULTS.items()}
        if language in ("python", "dotnet"):
            self.remaining["x509-trust-anchors"].add("Selected anchor index 0")
        if language == "python":
            self.remaining["x509-ocsp"].add("Revoked card rejected")
            self.remaining["x509-crl"].add("Both CRLs checked")
            self.remaining["cms"].add("CMS signer and content verified")
        if language == "dotnet":
            self.remaining["x509-crl"].add("Certificate revoked")
            self.remaining["piv-card"].add("Signature length: 1536 bytes")

    def execute(self, page, command, *, program, **options):
        self.executed += 1
        check = CHECKS.get(page.stem)
        if not check and page.stem not in self.remaining:
            subprocess.run(command, check=True, **options)
            return
        result = subprocess.run(command, stdout=subprocess.PIPE, text=True, check=True, **options)
        extra = ADDITIONAL_CHECKS.get(page.stem)
        selector = STREAM_CALLS.get(page.stem)
        if page.stem in self.remaining:
            remaining = self.remaining[page.stem]
            for line in result.stdout.splitlines():
                if line not in remaining:
                    raise ValueError(f"{page}: incorrect or duplicate result {line!r}")
                remaining.remove(line)
            if not remaining:
                self.pending.discard(page.stem)
        elif extra and result.stdout.lower().startswith(extra[0]):
            label, verify = extra
            verify(page, result.stdout)
            self.pending.remove(label)
        elif not selector or selector.search(program):
            check(page, result.stdout)
            self.pending.discard(page.stem)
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
