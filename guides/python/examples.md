<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Hash a file in chunks with Python

Use `Crypto.hash` when you want bounded memory use or the input arrives in
parts. This example reads the repository license as binary data and checks
its digest against Python's `hashlib`.

Use the [full Python build](/python/api/). From the repository root, run
`python examples.py "$LIB"` with the following script.

```python
import hashlib
import sys
from tiny_crypto import Crypto, Digest

crypto = Crypto(sys.argv[1])
reference = hashlib.sha256()
with open("LICENSE", "rb") as source, crypto.hash(Digest.SHA256) as stream:
    for chunk in iter(lambda: source.read(4096), b""):
        stream.update(chunk)
        reference.update(chunk)
    result = stream.hexdigest()

if result != reference.hexdigest():
    raise RuntimeError("SHA-256 mismatch")
print(result)
```

A successful run prints one 64-character hexadecimal string. Both hash
implementations read the same bytes, so changing the chunk size should
leave that string unchanged.

## Finish the stream once

`digest()` returns raw bytes and `hexdigest()` returns hexadecimal text.
Both finalize the stream. A second call or another update raises `RuntimeError`.
The `with` statement releases the native workspace even when a file read fails.
Open a fresh stream for each file.

For small messages, [`Crypto.digest`](/python/api/) takes the entire input in
one call. To verify an expected file digest, get it from a trusted source.
