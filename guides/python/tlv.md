<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read and write TLV records in Python

A tag identifies a field, the length tells you how many bytes to read,
and the value holds the data. Use the [full Python build](/python/api/).
Save each example separately and pass the library path as the first argument.

## Read two records from one buffer

In `30 03 04 01 41 05 00`, the sequence (`30`) contains three bytes.
Those bytes form an octet string (`04`) with a one-byte value, the letter
A (`41`). The last two bytes (`05 00`) form a separate NULL record.

Use `tlv_header_read` as soon as the tag and length arrive. Use `tlv_read`
when you need the outer record. Choose `tlv_read_tree` when you also need
to know whether each child fits inside its parent.

```python
import sys
from tiny_crypto import Crypto, ParseLimits, TlvProfile

crypto = Crypto(sys.argv[1])
limits = ParseLimits(max_input=64, max_value=32, max_elements=8, max_depth=4, work=0)
der = TlvProfile.DER
data = bytes.fromhex("30 03 04 01 41 05 00")
header = crypto.tlv_header_read(der, data[:2], limits)
assert header.constructed and header.value_length == 3

first = crypto.tlv_read_tree(der, data, limits)
child = crypto.tlv_read(der, first.value, limits)
assert child.header.number == 4 and child.value == b"A"
rest = memoryview(data)[len(first.encoded):]
second = crypto.tlv_read(der, rest, limits)
assert second.header.number == 5 and len(second.value) == 0
print(child.value.tobytes().decode("ascii"))

# The sequence still fits, but the child now claims two bytes.
bad = bytes.fromhex("30 03 04 02 41")
assert len(crypto.tlv_read(der, bad, limits).value) == 3
try:
    crypto.tlv_read_tree(der, bad, limits)
except ValueError:
    print("Child extends past the sequence")
else:
    raise AssertionError("Expected a malformed child")

ber = TlvProfile.BER
data = bytes.fromhex("30 80 04 01 41 00 00")
assert crypto.tlv_header_read(ber, data[:2], limits).value_length is None
record = crypto.tlv_read_tree(ber, data, limits)
assert record.value == first.value and record.encoded == data
```

Advance by `len(record.encoded)`. In the BER example that counts both
bytes of the end marker. The value excludes them. The returned views
keep the original immutable bytes alive. Passing a contiguous slice of
those bytes as a memoryview makes a temporary copy for the native call.

The tree reader allows up to 32 nested constructed records. A smaller
`max_depth` lowers that ceiling. These readers use the four framing limits
and leave the work budget unused. Expect `OverflowError` for an exceeded
limit, `ValueError` for incomplete or malformed input, and
`NotImplementedError` for an unavailable profile or a shallow read of
indefinite BER. Use the [DER readers](/python/der/) to check typed values.

## Read siblings, walk a tree or handle a message in chunks

Suppose the first record now contains the two bytes `AB`. The sequence
and the NULL after it are siblings at the root. The octet string belongs
to the sequence. Choose a reader based on how the data arrives.

- **Complete buffer, one level at a time.** `tlv_reader` yields definite
  roots. Pass a constructed element to `tlv_children` to read one level
  inside it. Each iterator counts siblings separately. Exhaust it to
  catch an incomplete final record.
- **Complete buffer, every level.** `tlv_walk` checks the entire message
  against one element and depth budget. Omit the visitor to check framing
  alone. Pass a visitor to inspect the records as the parser finds them.
- **Several reads.** `tlv_stream` keeps partial headers and counts across
  calls to `feed`. Call `finish` when the transport signals the end of the
  message. A successful `feed` consumes the whole chunk. Its return value
  is `True` between roots and `False` when the parser needs more bytes.
  Both the stream and walk support up to 32 nested constructed records.

Run this as a separate script with the full library. It splits every
header and the two-byte value across reads. The last test drops the
length byte of the final NULL to check how the stream reports truncation.

```python
import sys
from tiny_crypto import Crypto, ParseLimits, TlvEventKind, TlvProfile

crypto = Crypto(sys.argv[1])
profile = TlvProfile.DER
limits = ParseLimits(max_input=8, max_value=4, max_elements=3, max_depth=1, work=0)
data = bytes.fromhex("30 04 04 02 41 42 05 00")

sequence, null = crypto.tlv_reader(profile, data, limits)
child, = crypto.tlv_children(profile, sequence, limits)
if (sequence.header.tag != b"\x30" or null.encoded != b"\x05\x00"
        or child.header.tag != b"\x04" or child.value != b"AB"):
    raise ValueError("Unexpected records")


def check(events):
    tags = [(e.depth, e.header.number) for e in events if e.kind == TlvEventKind.BEGIN]
    closes = [e.depth for e in events if e.kind == TlvEventKind.CLOSE]
    value = b"".join(e.data for e in events if e.kind == TlvEventKind.VALUE)
    if tags != [(0, 16), (1, 4), (0, 5)] or closes != [1, 0, 0] or value != b"AB":
        raise ValueError("Unexpected event sequence")


walked = []
crypto.tlv_walk(profile, data, limits, walked.append)
check(walked)

streamed = []
with crypto.tlv_stream(profile, limits) as stream:
    for byte in data:
        stream.feed(bytes([byte]), streamed.append)
    stream.finish()
check(streamed)

with crypto.tlv_stream(profile, limits) as stream:
    stream.feed(data[:-1])
    try:
        stream.finish()
    except ValueError:
        pass
    else:
        raise AssertionError("Truncated NULL accepted")

print("2 roots, 1 child, AB")
```

Expect `2 roots, 1 child, AB`. The sequence tag `30` encodes the
constructed bit and tag number 16. Its `BEGIN` event has depth zero.
The octet string opens at depth one. The walk sends `AB` together,
while the stream sends two `VALUE` events. Assemble the pieces before
interpreting the value. A `CLOSE` event marks the end of one element.

These small lists make the two event sequences easy to inspect. For
larger messages, keep only the fields your application needs. Walk events
borrow the original immutable input. Stream events copy their bytes so
you can keep them after the chunk is gone. Each event's `offset` counts
bytes from the start of the message.

A visitor can raise an exception to stop delivery. If the visitor or
parser fails, discard the partial result and start a new stream. Wait for
the walk or `finish` to succeed before acting on any event. Leaving the
`with` block wipes the workspace. Only `finish` checks the final boundary.

## Encode an ISO 7816 data object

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
