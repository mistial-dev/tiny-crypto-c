<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive key material with HKDF in Python

`Crypto.hkdf_derive` performs extraction and expansion in one call. The
intermediate pseudorandom key stays in native storage. This example checks
all 42 output bytes from RFC 5869 Appendix A.1.

Use the [full Python build](/python/api/). From the repository root, run
`python hkdf.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto, Digest

crypto = Crypto(sys.argv[1])
salt = bytes(range(13))
ikm = b"\x0b" * 22
info = bytes(range(0xf0, 0xfa))
expected = bytes.fromhex(
    "3cb25f25faacd57a90434f64d0362f2a"
    "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    "34007208d5b887185865"
)
derived = crypto.hkdf_derive(Digest.SHA256, salt, ikm, info, 42)
if derived != expected:
    raise RuntimeError("RFC 5869 test case 1 failed")
print("HKDF-SHA256 verified")
```

## Keep the inputs in order

Pass the salt first, followed by the input key material and the context
bytes. Use the exact context encoding your protocol specifies. Different
contexts let the same input material yield keys for different purposes.

The last argument counts bytes. HKDF-SHA256 can expand to 255 blocks of
32 bytes each. The returned `bytes` object is immutable. Avoid logging it
or including it in exceptions.
