<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify RSA signatures in Python

Two signatures cover the four bytes of `Test`. Both use the same RSA-2048
key and SHA-256 digest. The first uses PKCS #1 v1.5 and the second uses
PSS. For each signature, check the original message, then change one bit
and check that verification fails.

## Run the two verification checks

Use the [full Python build](/python/api/). Save the script as `rsa.py`
and run `python rsa.py "$LIB"` from the repository root. It reads case 3
from two Wycheproof files. The files supply the public key for this test.
In an application, obtain the key from a trusted source and select the
signature scheme from the protocol before verifying.

The encoding check calls the raw public operation through
`tiny_crypto.footguns`. The native library needs the
[`TC_FOOTGUN_RSA_RAW` switch](/footguns-python/#raw-rsa), which is off by
default because RSA without a padding scheme gives no security. Applications
decide with the verification methods and leave it off. Add `-DTINY_CRYPTO_FOOTGUN_RSA_RAW=ON` to the CMake configure command and rebuild.

```python
import json
import sys
from pathlib import Path

from tiny_crypto import Crypto, Digest, footguns

crypto = Crypto(sys.argv[1])
vectors = Path("tests/vectors/wycheproof/testvectors_v1")


def load_case(filename):
    group = json.loads((vectors / filename).read_bytes())["testGroups"][0]
    case = next(t for t in group["tests"] if t["tcId"] == 3)
    if case["result"] != "valid" or bytes.fromhex(case["msg"]) != b"Test":
        raise ValueError("Unexpected test case")
    public = group["publicKey"]
    modulus = bytes.fromhex(public["modulus"]).lstrip(b"\x00")
    exponent = bytes.fromhex(public["publicExponent"])
    return (modulus, exponent), bytes.fromhex(case["sig"])


key, v15 = load_case("rsa_signature_2048_sha256_test.json")
pss_key, pss = load_case("rsa_pss_2048_sha256_mgf1_32_test.json")
modulus, exponent = key
width = len(modulus)
if key != pss_key or width != 256 or not crypto.rsa_modulus_supported(8 * width):
    raise ValueError("Expected the same supported RSA-2048 key in both files")
if exponent != b"\x01\x00\x01" or not crypto.rsa_exponent_in_fips_range(exponent):
    raise ValueError("Expected exponent 65537")
if crypto.rsa_exponent_in_fips_range(b"\x01\x00\x00"):
    raise ValueError("Exponent 65536 should fail the range check")

sha = Digest.SHA256
original = crypto.digest(sha, b"Test")
changed = crypto.digest(sha, b"test")
for digest, expected in ((original, True), (changed, False)):
    if crypto.verify_rsa_v15(sha, modulus, exponent, digest, v15) != expected:
        raise ValueError("Unexpected PKCS #1 v1.5 result")
    if crypto.verify_rsa_pss(sha, modulus, exponent, digest, pss,
                             mgf_hash=sha, salt_length=32) != expected:
        raise ValueError("Unexpected PSS result")

# Reproduce the encoded blocks for this pair of test signatures.
salt = bytes.fromhex("9b0ed64f308ed97fc9f1456a17aacb2eedba98a6ff721b4e8d504b0d0ad49a52")
encoded_v15 = crypto.encode_rsa_v15(sha, original, width)
encoded_pss = crypto.encode_rsa_pss(sha, original, width, mgf_hash=sha, salt=salt)
if footguns.rsa_raw_public(crypto, modulus, exponent, v15) != encoded_v15:
    raise ValueError("Unexpected PKCS #1 v1.5 encoding")
if footguns.rsa_raw_public(crypto, modulus, exponent, pss) != encoded_pss:
    raise ValueError("Unexpected PSS encoding")
print("RSA-2048: both encodings match")

with crypto.prepare_rsa_public_key(modulus, exponent) as prepared:
    work = prepared.public_work
    if work != 52:
        raise ValueError("Unexpected public operation cost")
    for digest, expected in ((original, True), (changed, False), (original, True)):
        if prepared.verify_v15(sha, digest, v15) != expected:
            raise ValueError("Unexpected prepared PKCS #1 v1.5 result")
        if prepared.verify_pss(sha, digest, pss, mgf_hash=sha, salt_length=32) != expected:
            raise ValueError("Unexpected prepared PSS result")
print(f"Prepared key: {work} public work units")
```

## Interpret the results

The program prints `RSA-2048: both encodings match`. Changing `T` to `t`
flips one bit. Both verifiers return `False` for the changed message.
A digest of the wrong length raises `ValueError`. A build that omits a
requested operation raises `NotImplementedError`.

Pass the modulus and exponent as minimal unsigned big-endian integers.
The fixture includes a leading zero to keep the modulus positive in a
signed representation. Drop that zero from the modulus. Keep the
signature at its full 256-byte width, including any leading zeros.
The exponent check accepts odd values strictly between 2¹⁶ and 2²⁵⁶.
Check the key's provenance separately.

## Inspect an encoded block

Use the encoding checks to inspect the bytes exchanged with a
hardware signer. `footguns.rsa_raw_public` applies the public RSA operation and
returns a block the width of the modulus. The signature verifiers above
also check the padding and [message digest](/python/hash/).

PSS uses a hash for the message and another for its mask generation
function, MGF1. This fixture uses SHA-256 for both. To reproduce its
exact block, `encode_rsa_pss` needs the original 32 salt bytes. Use a
fresh cryptographically random salt for a new PSS signature. For
verification, supply the expected salt length and MGF1 hash. The
verifier reads the salt from the signature.

## Reuse one public key

When many records share a signing key, prepare it once before the loop.
`prepare_rsa_public_key` copies the key components and allocates space for
the cached calculation and scratch. You can reuse your input buffers once
the call returns. The prepared key serializes access to that space.

The final loop checks the original message again after rejecting the
changed one. A rejected signature leaves the key ready for the next
record. Leaving the `with` block wipes the workspace and closes the key.
Later calls on that key raise `RuntimeError`.

The last line reads `Prepared key: 52 public work units`. This count
covers the public arithmetic for exponent 65537. The verifier budgets
the padding and digest checks separately.
