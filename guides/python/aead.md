<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encrypt a packet and check its header

Suppose a receiver reads a version number before it can decode a packet.
The version must stay visible, and changing it must invalidate the packet.
AES-GCM can authenticate that header along with the encrypted payload.
The header is called associated data.

Here the sender encrypts the seven bytes of `payload` and authenticates the
two bytes of `v1`. Keep the 12-byte nonce and 16-byte tag with the seven
ciphertext bytes. Both parties already have the same secret key.

## Open the same packet with two headers

Use the [full Python build](/python/api/). Save this program as
`check_aead.py` and run `python check_aead.py "$LIB"`.

The program generates a fresh key for each run.

```python
import sys
import secrets
from tiny_crypto import Aead, Crypto

crypto = Crypto(sys.argv[1])
key = secrets.token_bytes(16)
nonce = secrets.token_bytes(12)
packet, tag = crypto.seal(Aead.GCM, key, nonce, b"v1", b"payload")
if len(tag) != 16 or crypto.open(Aead.GCM, key, nonce, b"v1", packet, tag) != b"payload":
    raise ValueError("Authentic packet rejected")

try:
    crypto.open(Aead.GCM, key, nonce, b"v2", packet, tag)
except ValueError:
    print("Changed header rejected")
else:
    raise AssertionError("Changed header accepted")
```

Expect `Changed header rejected`. The first open recovers `payload`.
The second changes only the version to `v2`. The tag still covers `v1`,
so the receiver must discard the packet.

## Put the packet on the wire

Choose a nonce allocation scheme that keeps each nonce unique under its key,
including across restarts. Send the original header bytes with the packet.
Even an extra space changes the associated data. Check the agreed tag length
before opening the packet and use the output only after a successful check.

If your format requires CBC or CTR, see [AES block modes](/python/aes/).
Those modes need a separate authentication step specified by the protocol.
