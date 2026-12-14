<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check a legacy MD5 checksum in Python

Use `Digest.MD5` to reproduce a legacy checksum when the original format
requires it. This test hashes the three bytes `61 62 63` and checks the
result against the MD5 test suite in RFC 1321.

Use the [full Python build](/python/api/). From the repository root, run
`python md5.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto, Digest

crypto = Crypto(sys.argv[1])
expected = bytes.fromhex("900150983cd24fb0d6963f7d28e17f72")
checksum = crypto.digest(Digest.MD5, b"abc")
if checksum != expected:
    raise RuntimeError("MD5 checksum mismatch")
print(checksum.hex())
```

## Preserve the original bytes

The program prints `900150983cd24fb0d6963f7d28e17f72` for `b"abc"`.
The result contains 16 bytes. Use `.hex()` only when the other system expects
32 hexadecimal characters. A trailing newline changes the checksum. Read
files in binary mode to preserve line endings.

MD5 collisions make it unsuitable for signature or authenticity decisions.
For a new file format, use [SHA-256](/python/examples/) and authenticate
the expected digest.
