<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check passport data group hashes in Python

The Logical Data Structure (LDS) Security Object lists hashes by data group.
This synthetic object contains SHA-256 entries for groups 1 and 16.
The example checks group 1 from two chunks and looks for an absent group.

Use the [full Python build](/python/api/). From the repository root, run
`python lds.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto, Digest, ParseLimits

crypto = Crypto(sys.argv[1])
limits = ParseLimits(max_input=512, max_value=512, max_elements=100, max_depth=10, work=10000)
der = bytes.fromhex(
    "3060020100300b0609608648016503040201304e30250201010420"
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    "30250201100420"
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)
obj = crypto.lds_read(der, limits)
if obj.algorithm != Digest.SHA256:
    raise ValueError("Unexpected digest algorithm")
if crypto.lds_hash_check(der, 1, [b"a", b"bc"], limits) is not True:
    raise ValueError("Group 1 absent or changed")
if crypto.lds_hash(der, 2, limits) is not None:
    raise ValueError("Unexpected group 2 entry")
print("Group 1 matches")
```

## Interpret all three outcomes

`lds_hash_check` returns `True` for a match, `False` for a mismatch and
`None` for a group with no entry. Require `True` for every mandatory group.
The first check hashes `b"a"` and `b"bc"` in sequence, which gives the
same result as hashing `b"abc"` once. Preserve the original encoding and
chunk order.

The example bounds each parse by size, element count, nesting and work.
For a real document, authenticate the enclosing CMS signature and its signer
before relying on the hashes. A matching hash alone only connects the bytes
to the supplied object.
