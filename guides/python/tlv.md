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
tag = bytes.fromhex("53")
value = bytes.fromhex("0102")
size = crypto.tlv_encoded_size(profile, tag, len(value))
output = bytearray(size)
written = crypto.tlv_encode_into(profile, tag, value, output)
encoded = crypto.tlv_encode(profile, tag, value)
if output[:written] != encoded or encoded != bytes.fromhex("53020102"):
    raise RuntimeError("TLV encoding mismatch")
print(encoded.hex())
```

## Account for the header

Pass the tag as its encoded bytes. Here the one-byte tag `53` and length
`02` precede the two value bytes `01 02`. Larger values may require more length
bytes, so compute the size again when the value changes.

For an oversized destination, use only `memoryview(output)[:written]`.
The view shares the underlying buffer. Copy it to `bytes` before reusing
the buffer if another consumer needs the previous encoding.

## Check the length boundaries

Append this block to `tlv.py`. ISO 7816 uses a single length byte up to 127.
A value of 128 bytes needs two length bytes. A value of 256 needs three.

```python
for count, field in [(127, b"\x7f"), (128, b"\x81\x80"), (256, b"\x82\x01\x00")]:
    value = bytes(count)
    encoded = crypto.tlv_encode(profile, tag, value)
    if encoded != tag + field + value:
        raise RuntimeError(f"Incorrect encoding for {count} bytes")
    if len(encoded) != crypto.tlv_encoded_size(profile, tag, count):
        raise RuntimeError("Size calculation differs from encoded length")
```

The input value consists of payload bytes only. For a constructed element,
encode each child first, concatenate the children in protocol order and
supply those bytes as the parent value. The encoder writes a definite
length and leaves the contents of the value unchanged.

## Select the tag rules

Set `TINY_CRYPTO_TLV_ENCODE_PROFILES` to `iso7816` for this example or
`all-enabled` to expose every profile supported by the native build.
`TlvProfile.DER`, `BER` and `ISO7816` apply different rules to encoded tags.
For example, the tag `ff20` is valid under DER but rejected under ISO 7816.
The padding variants `ISO7816_PAD_ZERO` and `ISO7816_PAD_ZERO_FF` use
their respective tag restrictions. Encoding adds no padding bytes.

## Test a short buffer

The tag and length take two bytes. Adding the three-byte payload
`b"abc"` requires five bytes, so the four-byte buffer must stay unchanged.
Append this block to `tlv.py`.

```python
output = bytearray(b"....")
try:
    crypto.tlv_encode_into(profile, tag, b"abc", output)
except OverflowError:
    if output != b"....":
        raise RuntimeError("Rejected write changed the destination")
else:
    raise RuntimeError("Short destination accepted")
```

An incomplete tag such as `b"\x5f"` raises `ValueError`. A disabled profile
raises `NotImplementedError`. A short destination or a value that exceeds
the supported length raises `OverflowError`. After any failure, ignore
the previous contents of the destination.
