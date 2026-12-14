<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check LDS data group hashes in Python

A Logical Data Structure (LDS) Security Object lists the digest for each
data group the issuer covered. If a reader delivers a group in pieces,
pass them to the hash check in the order they arrived. The check computes
one digest over the whole group.

This synthetic object uses SHA-256. Group 1 contains the three bytes
`abc`. Group 16 has a digest for zero bytes. Group 2 has no entry.
The last two cases matter when you decide whether a document contains
all the groups your application requires.

## Read the object and check a group

Use the [full Python build](/python/api/). Save this script as
`lds.py` and run `python lds.py "$LIB"`, where `LIB` points to the
native library. Use `content=True` when your input still includes the
OCTET STRING around the data.

The program reads the same 98-byte object twice. First it reads the
object directly in DER. Then it simulates fragmented CMS content by
putting the first 20 bytes in one OCTET STRING and the remaining
78 bytes in another. The outer tag `24` tells the reader to join them.
These two fragments carry the hash list. The pieces `a` and `bc` carry
the actual group data.

```python
import sys
from tiny_crypto import Crypto, Digest, ParseLimits

crypto = Crypto(sys.argv[1])
limits = ParseLimits(max_input=512, max_value=512, max_elements=64, max_depth=8, work=10000)
der = bytes.fromhex(
    "3060020100300B0609608648016503040201304E30250201010420BA7816BF8F"
    "01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD3025020110"
    "0420E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852"
    "B855"
)
octets = b"\x24\x66\x04\x14" + der[:20] + b"\x04\x4e" + der[20:]

obj = crypto.lds_read(der, limits)
if obj.version != 0 or obj.algorithm != Digest.SHA256 or obj.groups != 0x8001:
    raise ValueError("Unexpected group list")
joined = crypto.lds_read(octets, limits, content=True)
if joined.encoded != der:
    raise ValueError("Unexpected content after joining the fragments")

expected = crypto.lds_hash(der, 1, limits)
if expected is None or len(expected) != 32 or crypto.lds_hash(der, 2, limits) is not None:
    raise ValueError("Unexpected digest entries")

parts = [b"a", b"bc"]
if crypto.lds_hash_check(bytes(joined.encoded), 1, parts, limits) is not True:
    raise ValueError("Group 1 absent or changed")
if crypto.lds_hash_check(der, 1, parts[::-1], limits) is not False:
    raise ValueError("Expected a mismatch")
if crypto.lds_hash_check(der, 2, parts, limits) is not None:
    raise ValueError("Unexpected group 2")
if crypto.lds_hash_check(der, 16, [], limits) is not True:
    raise ValueError("Expected the digest of empty input")

try:
    crypto.lds_hash(der, 1, ParseLimits(512, 512, 64, 8, 0))
except OverflowError:
    pass
else:
    raise ValueError("Lookup succeeded with no work budget")
print("LDS: group 1 matches, reversed parts differ, group 2 absent, group 16 empty")
```

## Interpret the comparisons

The program prints `LDS: group 1 matches, reversed parts differ, group 2 absent, group 16 empty`.

The `groups` bit mask sets bit `n - 1` for group `n`. Here `0x8001`
marks groups 1 and 16. `lds_hash` returns a view of the digest or
`None` for an absent group. The check returns `True`, `False` or
`None`. Use `is False` when you need to distinguish a mismatch from
an absent group.

Each call starts with the specified work budget. A zero budget raises
`OverflowError`. The binding joins fragmented content internally.
`bytes(joined.encoded)` gives the check the DER bytes it expects.

Reversing the two pieces of group 1 produces `bca`, so the comparison
finishes with a mismatch. Group 16 matches an empty sequence of pieces.
For group 2 there is no expected digest to compare. Require a positive
match for each mandatory group.

## Use the right bytes

For a real document, authenticate the [CMS signed content](/python/cms/)
and validate the signer before trusting this list. Anyone can construct
an unsigned list like the one above. Use the original bytes that the
document profile assigns to each group. Decoding a field and re-encoding
its value can change the bytes covered by the digest.

The reader accepts versions 0 and 1 with 2 to 16 distinct groups numbered
1 through 16. Version 1 also records the LDS and Unicode versions.
