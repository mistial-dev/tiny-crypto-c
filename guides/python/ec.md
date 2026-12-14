<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify signatures and compute P-256 points in Python

`verify_ecdsa` checks a digest using an uncompressed SEC 1 public key and
a fixed-width signature. This example verifies the message `sample` from
[RFC 6979 Appendix A.2.5](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5).
It changes one bit in the digest and checks that verification fails.
Finally it doubles the public point two ways and compares both coordinates.

## Check a signature and change the digest

Use the [full Python build](/python/api/). From the repository root, run
`python ec.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto, Curve, Digest, EcPointOperation, WorkBudget

crypto = Crypto(sys.argv[1])
key = bytes.fromhex(
    "04"
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
)
signature = bytes.fromhex(
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
)
digest = crypto.digest(Digest.SHA256, b"sample")
if not crypto.verify_ecdsa(Curve.P256, key, digest, signature):
    raise RuntimeError("Signature rejected")
changed = bytes([digest[0] ^ 1]) + digest[1:]
if crypto.verify_ecdsa(Curve.P256, key, changed, signature):
    raise RuntimeError("Changed digest accepted")
print("Verified the published signature and rejected the changed digest")

curve = Curve.P256
add = crypto.ec_point_work(curve, EcPointOperation.ADD)
multiply = crypto.ec_point_work(curve, EcPointOperation.MULTIPLY)
if not add or not multiply:
    raise NotImplementedError("Enable P-256 addition and multiplication")
budget = WorkBudget(add + multiply)
double = crypto.ec_point_add(curve, key, key, work=budget)
product = crypto.ec_point_multiply(curve, (2).to_bytes(32, "big"), key, work=budget)
if double != product or budget.remaining != 0:
    raise RuntimeError("Point doubling failed")
print("Both coordinates agree for P + P and 2P")
```

## Check the byte formats

The public key starts with `04`, followed by the 32-byte X and Y coordinates.
The 64-byte signature contains two 32-byte integers, `r` followed by `s`. Preserve
leading zero bytes in each fixed-width field.

For a DER signature, use [`crypto.der_ecdsa_signature`](/python/der/).
Left-pad each unsigned magnitude to 32 bytes. Hash the original message
once. A malformed key or signature returns `False`, an empty digest
raises `ValueError` and a disabled curve raises `NotImplementedError`.
Stop on any of these outcomes. Bind the key to a trusted identity
separately, for example with [certificate validation](/python/x509-path/).

## Derive public keys and agree on a shared secret

P-256 defines a starting point called the generator, written `G`.
A scalar is an integer. Multiplying `G` by a private scalar gives the
corresponding public point. Here Alice's scalar is one, so her point is
`G`. Bob's scalar is two, so his point is `2G`. These tiny scalars make
the arithmetic easy to check and are public test values.

In elliptic curve Diffie-Hellman (ECDH), each side multiplies the
other side's public point by its own scalar. Alice computes `1 × (2G)`
and Bob computes `2 × G`. Both get the same point. The ECDH operation
returns its X coordinate. The full-point operations let you check both
coordinates independently.

Run this second program with the same library argument.

```python
import sys
from secrets import compare_digest
from tiny_crypto import Crypto, Curve, EcPointOperation, WorkBudget

crypto = Crypto(sys.argv[1])
curve = Curve.P256
generator = bytes.fromhex(
    "04"
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)
expected = bytes.fromhex(
    "04"
    "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
    "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
)
one = (1).to_bytes(32, "big")
two = (2).to_bytes(32, "big")


def cost(operation):
    units = crypto.ec_point_work(curve, operation)
    if not units:
        raise NotImplementedError(f"Enable P-256 {operation.name}")
    return units

op = EcPointOperation
budget = WorkBudget(
    2 * cost(op.PUBLIC_KEY) + 2 * cost(op.VALIDATE) +
    cost(op.ADD) + cost(op.MULTIPLY) + 2 * cost(op.ECDH)
)
alice = crypto.ec_public_key(curve, one, work=budget)
bob = bytearray(crypto.ec_point_size(curve))
crypto.ec_public_key_into(curve, two, bob, work=budget)
if alice != generator or bob != expected:
    raise ValueError("Unexpected public key")
if not crypto.ec_validate_public_key(curve, bob, work=budget):
    raise ValueError("Invalid peer key")

doubled = bytearray(len(bob))
product = bytearray(len(bob))
crypto.ec_point_add_into(curve, alice, alice, doubled, work=budget)
crypto.ec_point_multiply_into(curve, two, alice, product, work=budget)
if doubled != expected or product != expected:
    raise ValueError("Expected G + G and 2 × G to equal Bob's public key")

left = crypto.ecdh(curve, one, bob, work=budget)
right = bytearray(32)
try:
    crypto.ecdh_into(curve, two, alice, right, work=budget)
    if not compare_digest(left, right) or not compare_digest(left, expected[1:33]):
        raise ValueError("Shared X coordinate mismatch")
finally:
    right[:] = bytes(len(right))

bob[0] = 0
if crypto.ec_validate_public_key(curve, bob, work=budget):
    raise ValueError("Accepted an invalid point marker")
if budget.remaining:
    raise RuntimeError("Unexpected work charge")
print("2G and both ECDH secrets matched")
```

The slice `expected[1:33]` skips the `04` marker and takes all 32 bytes
of X, including any leading zeros. Feed that value to the protocol's
[key derivation function](/python/kdf/). For a live exchange, generate
unpredictable private scalars and authenticate the peer. Point validation
checks the encoding and curve membership. It cannot tell you who owns a key.

`ecdh` returns immutable `bytes`. Use `ecdh_into` when you need to erase
the result after use. Give it a separate writable `bytearray` with at
least `(crypto.ec_point_size(curve) - 1) // 2` bytes. The public key,
addition and multiplication methods with an `_into` suffix need room
for the entire point. Only success writes the result.

## Budget the exchange

Omit `work=` to fund one operation per call. The second program shares
a `WorkBudget` across eight calls, including the final rejection test.
The validator charges for a full-length key even if the point marker
is wrong. It returns `False` for an invalid key. Invalid operands in
the arithmetic methods raise `ValueError`. An exhausted budget raises
`OverflowError`.

Use `ec_point_work` to check each operation you need. A build may
support ECDH without full-point arithmetic. For both programs enable
P-256 verification, public key derivation, validation and ECDH, plus
SHA-256 and `TINY_CRYPTO_EC_ENABLE_POINT_OPS=ON`.
