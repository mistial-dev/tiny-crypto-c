<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message with HMAC-SHA-256

A sender and receiver share a secret key. The sender sends `payload`
in the clear along with a 32-byte message authentication code (MAC).
The receiver uses the key and the exact message bytes to check the tag.
Anyone who can read the packet can read the message. For private data,
use [authenticated encryption](/python/aead/).

## Change one bit in the tag

Use the [full Python build](/python/api/). Save this program as
`check_mac.py` and run `python check_mac.py "$LIB"`.

The program generates a fresh key for each run.

```python
import secrets
import sys
from tiny_crypto import Crypto, Mac

crypto = Crypto(sys.argv[1])
key = secrets.token_bytes(32)
message = b"payload"
algorithm = Mac.HMAC_SHA256
tag = crypto.mac(algorithm, key, message, 32)
if len(tag) != 32 or not crypto.verify_mac(algorithm, key, message, tag):
    raise ValueError("Authentic message rejected")

changed = bytes([tag[0] ^ 1]) + tag[1:]
if crypto.verify_mac(algorithm, key, message, changed):
    raise AssertionError("Changed tag accepted")
print("Changed tag rejected")
```

Expect `Changed tag rejected`. The first verification checks the tag that the
sender created. The second flips the low bit of its first byte. A receiver
should discard the message when verification fails.

## Decide which bytes to authenticate

Specify the exact encoding of every field. For example, a newline after
`payload` changes the tag. If a receiver must detect replay, include a
sequence number in the authenticated bytes and track the numbers already
accepted. A valid tag alone can travel with a replayed message.

Use the verifier with the tag length required by your protocol. This example
uses all 32 bytes. For an unkeyed file checksum, see [hashing](/python/hash/).
