<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read a DER AlgorithmIdentifier in Python

An algorithm identifier carries an object identifier (OID) and optional
parameters. Applications often need to distinguish an omitted parameter
from an explicitly encoded ASN.1 NULL.

Use the [full Python build](/python/api/). From the repository root, run
`python der.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
explicit = crypto.der_algorithm_identifier(bytes.fromhex("300d06096086480165030402010500"))
absent = crypto.der_algorithm_identifier(bytes.fromhex("300b0609608648016503040201"))

if explicit.oid != absent.oid or explicit.oid != bytes.fromhex("608648016503040201"):
    raise RuntimeError("Unexpected object identifier")
if explicit.parameters != b"\x05\x00" or absent.parameters is not None:
    raise RuntimeError("Parameter encoding changed")
print(explicit.oid.hex())
```

## Keep the original encoding

The SHA-256 OID `2.16.840.1.101.3.4.2.1` has value bytes
`608648016503040201`. `oid` excludes the tag and length. `parameters` contains the entire encoded parameter, including its tag
and length, or `None` when omitted.

The result contains read-only `memoryview` objects. Copy a view with `bytes()`
if you need to release its backing buffer. Parsing identifies the algorithm.
Apply the parameter and key rules of your signature scheme before verification.

## Preserve integer sign and magnitude

Append this example to `der.py`. The positive integer 128 requires a
leading zero in DER because its high bit is set. The integer reader keeps
that byte. The positive-integer reader returns the unsigned magnitude
used by cryptographic operations.

```python
encoded = bytes.fromhex("02020080")
contents, negative = crypto.der_integer(encoded)
if negative or contents != b"\x00\x80":
    raise ValueError("Unexpected signed integer")
if crypto.der_positive_integer(encoded) != b"\x80":
    raise ValueError("Unexpected unsigned magnitude")
if crypto.der_uint32(encoded) != 128:
    raise ValueError("Wrong integer value")
```

Use `der_uint32` for a complete DER INTEGER and `der_uint32_contents`
when an outer parser already consumed the tag and length. Keep the
original bytes for signature verification.

## Convert a DER ECDSA signature

The [P-256 verifier](/python/ec/) takes two fixed-width integers in one
64-byte string. Append this block to the same file. The small integers
exercise the conversion only.

```python
def p256_signature(encoded):
    r, s = crypto.der_ecdsa_signature(encoded)
    if len(r) > 32 or len(s) > 32:
        raise ValueError("Signature component exceeds P-256 width")
    return bytes(r).rjust(32, b"\x00") + bytes(s).rjust(32, b"\x00")


raw = p256_signature(bytes.fromhex("3006020101020102"))
if raw != (1).to_bytes(32, "big") + (2).to_bytes(32, "big"):
    raise RuntimeError("Incorrect component order")
```

The decoder checks the DER integers. The verifier checks the group
bounds and the signature against a trusted key and message digest.

## Choose a reader

| Input                | Python method             | Output                                    |
| -------------------- | ------------------------- | ----------------------------------------- |
| BIT STRING           | `der_bit_string`          | Payload view and unused bit count         |
| SEQUENCE or SET      | `der_sequence`, `der_set` | Contents for the caller to parse          |
| SubjectPublicKeyInfo | `der_subject_public_key`  | Algorithm identifier and public key bytes |
| RSA public key       | `der_rsa_public`          | Unsigned modulus and exponent             |
| PKCS #8 private key  | `der_private_key_info`    | Algorithm, key and optional fields        |

A successful container read establishes its outer encoding. Validate each
member and check SET ordering where required. A malformed input raises
`ValueError`. A reader omitted from the native build raises
`NotImplementedError`. Views of key material keep the source bytes alive,
so limit their lifetime and avoid logging decoded private keys.
