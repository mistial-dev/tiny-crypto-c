<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read a PIV cardholder identifier in Python

The Cardholder Unique Identifier (CHUID) carries a FASC-N, card UUID and
expiration date. This example constructs a synthetic PIV object with a
placeholder signature to test the parser.

Use the [full Python build](/python/api/). From the repository root, run
`python piv-card.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import ChuidProfile, Crypto, Fascn

crypto = Crypto(sys.argv[1])
fascn = crypto.fascn_write(Fascn(1, 22, 333, 4, 5, 6, 7, 8, 9))
guid = bytes.fromhex("00000000000040008000000000000000")
body = (
    b"\x30\x19" + fascn + b"\x34\x10" + guid
    + b"\x35\x08" + b"20360229" + b"\x3e\x01x\xfe\x00"
)
wrapped = bytes((0x53, len(body))) + body
chuid = crypto.chuid(wrapped, ChuidProfile.PIV)
if chuid.fascn != fascn or chuid.card_uuid != guid:
    raise ValueError("Unexpected identifier")
print(bytes(chuid.expiration).decode("ascii"))
```

The program prints `20360229`, the expiration date in year-month-day
order. The parser extracts this field even with the placeholder signature.

## Keep the signed bytes

The default input includes the outer `53` data object. Pass `wrapped=False`
if your reader already removed that layer. The example's short-form length
fits this fixture. For longer values use the [TLV encoder](/python/tlv/).

The returned fields are views into the immutable input.
For a signed card, preserve the order of
`signed_content` and [validate the detached signature](/python/validation/)
before using the identifier.
