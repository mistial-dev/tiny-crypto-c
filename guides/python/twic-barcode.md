<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read AAMVA barcode fields in Python

Start with the decoded barcode bytes, including the control characters.
The AAMVA directory gives the offset and length of each subfile.
Here `ID00310015` locates the 15-byte ID subfile at byte offset 31.
Converting line endings before parsing can shift that offset.
This synthetic example distinguishes an empty field from a missing one.

Use the [full Python build](/python/api/). From the repository root, run
`python twic-barcode.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
payload = b"@\n\x1e\rANSI 999999100001ID00310015IDDAA\nDABVALUE\r"
subfile = crypto.aamva_find_subfile(payload, b"ID")
if subfile is None:
    raise ValueError("ID subfile missing")
value = crypto.aamva_find_field(subfile, b"DAB")
if value is None:
    raise ValueError("DAB field missing")
if crypto.aamva_find_field(subfile, b"DAA") != b"":
    raise ValueError("Expected an empty DAA")
if crypto.aamva_find_field(subfile, b"DAC") is not None:
    raise ValueError("Unexpected DAC")
if crypto.aamva_find_subfile(payload, b"DL") is not None:
    raise ValueError("Unexpected DL subfile")
try:
    crypto.aamva_find_subfile(payload[:-1], b"ID")
except ValueError:
    pass
else:
    raise ValueError("Accepted a truncated barcode")
print(bytes(value).decode("ascii"))
```

## Handle missing fields explicitly

The program prints `VALUE`. A present, empty field returns a zero-length
`memoryview`. Missing fields return `None`. Both are false in a Boolean
test, so check `is None` first.

The views borrow the original payload. Truncation or malformed directory
entries can raise `ValueError`. Treat barcode text as unverified data until
you check it against an authenticated source.
