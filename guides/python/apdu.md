<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encode commands and read APDU responses in Python

A command APDU is the byte sequence you send to a smart card.
Use `ApduCommand` to hold the four header bytes and the command data.
`Crypto.apdu_command_encode` returns a complete command as `bytes`. For a
reader that reuses a transmit buffer, reserve `apdu_command_size` bytes and
send only the prefix that `apdu_command_encode_into` writes.

## Frame two commands and inspect a reply

Follow the [full Python build instructions](/python/api/) and run
`python apdu.py "$LIB"`. This example checks the wire bytes without a reader.
It uses a short command, then a proprietary command that requests 65,536
response bytes. The final check rejects a malformed reply.

```python
import sys
import tiny_crypto as tc

crypto = tc.Crypto(sys.argv[1])
data = bytes.fromhex("12 34")
command = tc.ApduCommand(0x00, 0xA4, 0x04, 0x00, data)
wire = crypto.apdu_command_encode(command, ne=256)
if wire != bytes.fromhex("00 A4 04 00 02 12 34 00"):
    raise ValueError("unexpected short command")

custom = tc.ApduCommand(0x90, 0x01, 0x02, 0x03, data)
options = dict(ne=65536, format=tc.ApduFormat.EXTENDED,
               kind=tc.ApduKind.PROPRIETARY)
buffer = bytearray(crypto.apdu_command_size(custom, **options))
count = crypto.apdu_command_encode_into(custom, buffer, **options)
if memoryview(buffer)[:count] != bytes.fromhex("90 01 02 03 00 00 02 12 34 00 00"):
    raise ValueError("unexpected proprietary command")

reply = crypto.apdu_response_read(bytes.fromhex("DE AD BE EF 90 00"))
if crypto.apdu_status_classify(reply.status_word) != tc.ApduStatusClass.SUCCESS:
    raise ValueError(f"card returned {reply.status_word:04X}")
print(reply.data.hex())  # deadbeef

try:
    crypto.apdu_response_read(bytes.fromhex("01 6A 82"))
except ValueError:
    pass
else:
    raise ValueError("accepted data with a checking error")
```

## Choose the length and class

`ne` counts expected data bytes, excluding the two status bytes. The default
`0` omits the expected-length field (Le). In short form, `ne=256` writes one zero byte.
Short commands accept up to 255 data bytes. Select `ApduFormat.EXTENDED` when the card
supports it and you need up to 65,535 data bytes or 65,536 reply bytes.
The encoder keeps the short form whenever both lengths fit.

`ApduKind.STANDARD` accepts class bytes `00` through `0F`. The channel owns
the chaining bit. `ApduKind.PROPRIETARY` preserves every bit of class bytes
`80` through `FF`. Pass the same options to sizing and encoding.
Invalid lengths and short destinations raise `ValueError`. An unsupported
class or disabled operation raises `NotImplementedError`.

## Handle a card status separately from a framing error

`apdu_response_read` takes immutable `bytes`. The returned `memoryview`
keeps that frame alive. Call `bytes(reply.data)` to keep just the payload.
A valid frame can report a failed command. For example, `6A82` alone
returns empty data and `ApduStatusClass.CHECKING`. Appending that status
to a payload raises `ValueError`, as do a missing status byte and an
invalid status word.

`apdu_status_classify` accepts a raw 16-bit integer and returns `INVALID`
for a word such as `6000`. `MORE_DATA` (`61xx`) and `WRONG_LE` (`6Cxx`)
signal that the caller may need a follow-up command. Keep transport,
retries and secure messaging in the [channel layer](/c/apdu/).
