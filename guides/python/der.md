<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read DER values and keys in Python

## Inspect the two algorithm identifiers in Python

Pass the complete row to `der_algorithm_identifier`. Compare `oid` to
identify the hash, then inspect `parameters`. Python represents an omitted
field as `None`. An explicit NULL gives you a view of the two bytes
`05 00`.

Use the [full Python build](/python/api/). Each program on this page runs
on its own. Save one as `der.py` and run `python der.py "$LIB"` from the
repository root.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
first = bytes.fromhex("30 0b 06 09 60 86 48 01 65 03 04 02 01")
second = bytes.fromhex("30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00")
absent = crypto.der_algorithm_identifier(first)
explicit = crypto.der_algorithm_identifier(second)

if explicit.oid != absent.oid or explicit.oid != bytes.fromhex("608648016503040201"):
    raise RuntimeError("Unexpected object identifier")
if explicit.parameters != b"\x05\x00" or absent.parameters is not None:
    raise RuntimeError("Parameter encoding changed")

try:
    crypto.der_algorithm_identifier(second[:-1])
except ValueError:
    pass
else:
    raise RuntimeError("Expected a decoding error")
print("SHA-256, absent and NULL, truncation rejected")
```

Expect `SHA-256, absent and NULL, truncation rejected`. The slice
`second[:-1]` removes the last byte. The sequence still declares 13 bytes
of content, so the reader raises `ValueError`.

## Read the contents of a SEQUENCE and a SET

The first six bytes below encode a SEQUENCE containing one INTEGER.
The SEQUENCE reader removes `30 04`, leaving the complete INTEGER
`02 02 00 80`. The first `02` means INTEGER. The second says that
two bytes follow.

DER uses signed integers. The byte `80` alone represents −128. A leading
`00` makes it positive 128. The signed reader keeps that zero, while
`der_positive_integer` returns the magnitude `80`. The methods ending
in `_contents` accept just the value bytes after another reader has
consumed the tag and length.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
integer = bytes(crypto.der_sequence(bytes.fromhex("30 04 02 02 00 80")))
signed = crypto.der_integer(integer)
contents = bytes(signed.twos_complement)
crypto.der_integer_contents(contents)
if signed.negative or contents != b"\x00\x80":
    raise ValueError("Expected the signed representation of 128")
if crypto.der_positive_integer(integer) != b"\x80":
    raise ValueError("Unexpected magnitude")
number = crypto.der_uint32(integer)
if number != 128 or crypto.der_uint32_contents(contents) != number:
    raise ValueError("The integer readers disagree")
try:
    crypto.der_uint32(bytes.fromhex("02 01 80"))
except ValueError:
    pass
else:
    raise ValueError("The unsigned reader accepted a negative number")

member = crypto.der_set(bytes.fromhex("31 03 01 01 ff"))
flag = crypto.der_boolean(bytes(member))
if not flag:
    raise ValueError("Expected TRUE")
oid = crypto.der_oid(bytes.fromhex("06 03 2a 03 04"))
crypto.der_oid_contents(bytes(oid))
if oid != bytes.fromhex("2a 03 04"):
    raise ValueError("Expected the OID 1.2.3.4")
crypto.der_null(bytes.fromhex("05 00"))

bits, unused = crypto.der_bit_string(bytes.fromhex("03 02 03 a0"))
count = 8 * len(bits) - unused
if bits != b"\xa0" or count != 5:
    raise ValueError("Expected the five bits 10100")

pair = crypto.der_ecdsa_signature(bytes.fromhex("30 07 02 02 00 80 02 01 03"))
r = int.from_bytes(pair.r, "big")
s = int.from_bytes(pair.s, "big")
if (r, s) != (128, 3):
    raise ValueError("Unexpected ECDSA components")
print(f"{number}, {str(flag).lower()}, 1.2.3.4, {count} bits, r={r} s={s}")
```

Expect `128, true, 1.2.3.4, 5 bits, r=128 s=3`. The SET holds one
BOOLEAN, so the program passes its entire contents to `der_boolean`.
For several members, [walk the individual values](/python/tlv/) and
check their order against the rules for that SET.

The first two numbers of the OID share a byte. Here `2a` is decimal 42,
or `40 × 1 + 2`. The next two bytes give 3 and 4. In the BIT STRING,
the first content byte says to ignore the last three bits of `a0`,
leaving `10100`.

The ECDSA example reads two integers. For the [P-256 verifier](/python/ec/),
form the fixed-width signature with `r.to_bytes(32, "big") + s.to_bytes(32, "big")`.
Verification also needs the signer’s public key and the digest of the
original message.

## Compare the public fields of two RSA keys

A SubjectPublicKeyInfo (SPKI) container carries public key bytes in a
BIT STRING. A PKCS #8 container carries private key bytes in an OCTET
STRING. The algorithm identifier in each container tells you which
reader to use next. These toy keys use `rsaEncryption`, so the inner
values follow PKCS #1.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
spki = bytes.fromhex("301b300d06092a864886f70d0101010500030a00300702020ca1020111")
pkcs8 = bytes.fromhex(
    "3033020100300d06092a864886f70d0101010500041f"
    "301d02010002020ca102011102020ac102013d020135020135020131020126"
)
outer_public = crypto.der_subject_public_key(spki)
outer_private = crypto.der_private_key_info(pkcs8)
rsa_oid = bytes.fromhex("2a864886f70d010101")
for algorithm in (outer_public.algorithm, outer_private.algorithm):
    if algorithm.oid != rsa_oid:
        raise ValueError("Expected rsaEncryption")
    if algorithm.parameters != b"\x05\x00":
        raise ValueError("Expected explicit NULL parameters in this fixture")

# The final bit is zero, but marking it unused leaves an incomplete byte.
unaligned = bytes.fromhex("301b300d06092a864886f70d0101010500030a01300702020ca1020110")
try:
    crypto.der_subject_public_key(unaligned)
except ValueError:
    pass
else:
    raise ValueError("Expected a byte-alignment error")

public = crypto.der_rsa_public(bytes(outer_public.key))
private = crypto.der_rsa_private(bytes(outer_private.key))
if public.modulus != private.modulus or public.exponent != private.public_exponent:
    raise ValueError("The public fields differ")
n = int.from_bytes(public.modulus, "big")
e = int.from_bytes(public.exponent, "big")
if (n, e) != (3233, 17):
    raise ValueError("Unexpected toy key")
print(f"Matching public fields, n={n} e={e}")
```

Expect `Matching public fields, n=3233 e=17`. The SPKI reader checks
that the BIT STRING ends on a byte boundary before returning its payload.
In the second SPKI, `03 0a 01` declares one unused bit. The reader rejects
that input before the RSA reader sees it.

The comparison checks only the modulus and public exponent. These small
numbers are for parsing practice. A real key also needs mathematical
validation and a trusted source. See [RSA signature verification](/python/rsa/).

The readers return read-only `memoryview` objects that keep the original
bytes alive. Passing a view to `bytes()` makes a separate immutable copy
for the next reader. Keep both lifetimes short when handling private key
data and avoid logging the contents. Malformed encodings raise
`ValueError`. A reader omitted from the build raises `NotImplementedError`.
