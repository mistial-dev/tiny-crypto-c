<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Update a CRC across Python byte strings

The update methods return a running register. For CRC-32 with the final
complement used here, start with `0xffffffff` and complement the register
exactly once after the last chunk.

Use the [full Python build](/python/api/). From the repository root, run
`python crc.py "$LIB"` with the following script.

```python
import sys
import zlib
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
parts = (b"123", b"456", b"789")
crc = 0xffffffff
for chunk in parts:
    crc = crypto.crc32_update(crc, chunk)

checksum = crc ^ 0xffffffff
if checksum != zlib.crc32(b"".join(parts)):
    raise RuntimeError("CRC-32 mismatch")
print(f"{checksum:08x}")
```

## Match the protocol

The output is `cbf43926`. Before the final XOR the register is `340bc6d9`.
Passing the complemented value back to `crc32_update` changes the next chunk's
result. Python's bitwise complement operator also flips bits above bit 31, so use the
explicit 32-bit mask.

For CRC-A, `crypto.crc16_update(0x6363, b"123456789")` returns `0xbf05`.
Use the seed, final transform and wire byte order specified by your protocol.
A CRC detects transmission errors. Authenticate messages separately.
