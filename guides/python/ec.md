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

## Check the ECDH calculation with public test points

P-256 defines a starting point called the generator, written `G`.
A scalar is an integer. Multiplying `G` by a private scalar gives the
corresponding public point. Here Alice's scalar is one, so her point is
`G`. Bob's scalar is two, so his point is `2G`. These tiny scalars make
the arithmetic easy to check and are public test values.

This second program uses full-point operations to show how elliptic
curve Diffie-Hellman (ECDH) works. Each side multiplies the other side's
public point by its own scalar. Alice computes `1 × (2G)` and Bob computes
`2 × G`. Run it with the same library argument.

```python
import sys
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
add = crypto.ec_point_work(curve, EcPointOperation.ADD)
multiply = crypto.ec_point_work(curve, EcPointOperation.MULTIPLY)
if not add or not multiply:
    raise NotImplementedError("Enable P-256 addition and multiplication")
budget = WorkBudget(add + 4 * multiply)

alice = crypto.ec_point_multiply(curve, one, generator, work=budget)
bob = crypto.ec_point_multiply(curve, two, generator, work=budget)
doubled = bytearray(crypto.ec_point_size(curve))
crypto.ec_point_add_into(curve, generator, generator, doubled, work=budget)
if alice != generator or bob != expected or doubled != expected:
    raise ValueError("Public point mismatch")

left = crypto.ec_point_multiply(curve, one, bob, work=budget)
right = bytearray(len(doubled))
crypto.ec_point_multiply_into(curve, two, alice, right, work=budget)
if left != right or left != expected or budget.remaining != 0:
    raise ValueError("Shared point mismatch")
x = left[1:33]
print(f"Both parties obtained 2G with a {len(x)}-byte X coordinate.")
```

The first byte is the `04` prefix. The next 32 bytes, `left[1:33]`,
are the shared point's X coordinate, including any leading zeros.
An [ECDH protocol](https://www.rfc-editor.org/rfc/rfc5903.html#section-4)
can use that value as input to its [key derivation step](/python/kdf/).
A real exchange also needs unpredictable private scalars and authenticated
peer keys.

## Budget full-point operations

The second program funds one addition and four multiplications. Omit
`work=` to fund one operation per call. A shared `WorkBudget` puts an
overall limit on a batch. A malformed prefix or width leaves the budget
intact. Once arithmetic starts, even an invalid result consumes work.

An invalid point, invalid scalar or result at infinity raises
`ValueError`. An exhausted budget raises `OverflowError`. The `_into`
methods need a separate writable `bytearray` with at least
`ec_point_size(curve)` bytes. Only a successful operation writes the
point. Keep private values out of logs.
