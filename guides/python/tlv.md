<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encode an ISO 7816 data object in Python

Use `tlv_encode` for a single tag, length and value. For repeated writes,
`tlv_encoded_size` calculates the required capacity before `tlv_encode_into`
fills a caller-owned buffer.

Use the [full Python build](/python/api/). From the repository root, run
`python tlv.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto, TlvProfile

crypto = Crypto(sys.argv[1])
profile = TlvProfile.ISO7816
tag = bytes.fromhex("5f20")
value = b"LEE"
size = crypto.tlv_encoded_size(profile, tag, len(value))
output = bytearray(size)
written = crypto.tlv_encode_into(profile, tag, value, output)
encoded = crypto.tlv_encode(profile, tag, value)
if output[:written] != encoded or encoded != bytes.fromhex("5f20034c4545"):
    raise RuntimeError("TLV encoding mismatch")
print(encoded.hex())
```

## Account for the header

Pass the tag as its encoded bytes. Here the two-byte tag and one-byte
length precede three bytes of data. Larger values may require more length
bytes, so compute the size again when the value changes.

For an oversized destination, use only `memoryview(output)[:written]`.
The view shares the underlying buffer. Copy it to `bytes` before reusing
the buffer if another consumer needs the previous encoding.
