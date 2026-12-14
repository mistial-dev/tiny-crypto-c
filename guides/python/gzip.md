<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Decode bounded GZIP members in Python

`Crypto.gzip_decode_into` accepts complete GZIP members as `bytes` or
`bytearray` and writes the result into a separate `bytearray`. The
destination length caps the combined output. A `GzipBudget` caps decoder
work across all members and any further calls that share the same budget.

## Check a concatenated stream

Use the [full Python build](/python/api/) or enable
`TINY_CRYPTO_ENABLE_GZIP` in a custom host build. Save the program as
`decode_members.py` and run `python decode_members.py "$LIB"`.

A GZIP member is one compressed stream with its own header and trailer.
The standard library creates two independent members. Tiny-Crypto decodes
both, then rejects a change to the second member's CRC. The example checks
that the rejection clears the first member's bytes too.

```python
import gzip
import sys
from tiny_crypto import Crypto, GzipBudget

crypto = Crypto(sys.argv[1])
encoded = bytearray(gzip.compress(b"abc", mtime=0) + gzip.compress(b"def", mtime=0))
output = bytearray(b"!" * 7)
work = GzipBudget(100_000)

written = crypto.gzip_decode_into(encoded, output, work)
if written != 6 or output != b"abcdef!":
    raise RuntimeError("Unexpected decoded data")
print(f"Decoded {written} bytes with {work.remaining} work units left")

encoded[-8] ^= 1
try:
    crypto.gzip_decode_into(encoded, output, work)
except ValueError:
    if any(output):
        raise RuntimeError("Partial output survived")
else:
    raise RuntimeError("Invalid CRC accepted")
```

## Set output and work limits

Pass a destination sized to the largest object your application accepts.
The trailer's size field comes from the sender and covers only one member.
For successful calls, use `memoryview(output)[:written]` to consume the
result without copying it. Keep both buffers exclusive during decoding
and finish using that view before reusing the destination.

The native decoder charges for input, Huffman tables, expansion and CRC
checks. `work.remaining` reports the unspent balance even after a failed
call. A single budget can cap multiple requests in a batch. A fresh
`GzipBudget` starts an independent allowance.

`GZIP_CODE_BITS`, `GZIP_LITERAL_CODES` and `GZIP_DISTANCE_CODES` describe
the DEFLATE tables. The native library supplies its own scratch space.

## Handle rejected input

- `OverflowError` means the destination or work allowance ran out.
- `ValueError` covers malformed or incomplete members, checksum or size
  mismatches, trailing data and overlapping buffers.
- `NotImplementedError` indicates a disabled decoder or a member whose
  compression method differs from DEFLATE.

Decoding failures wipe the full destination. A disabled decoder and
argument errors such as overlap leave it unchanged. A valid empty member
can decode into an empty bytearray. An empty input is invalid. For a
compressed certificate, [check the certificate path](/python/x509-path/)
before relying on the decoded identity.
