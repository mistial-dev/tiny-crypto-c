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

## Map the packet fields to CCM, EAX and EAX-prime

An existing packet format determines which mode to use. CCM and EAX
take the header as associated data and the nonce separately. ANSI C12.22
EAX-prime takes the entire cleartext header in the nonce argument. Pass
empty associated data and explicitly select its four-byte tag on both
calls. The two bytes `v1` stand in for a header in this test.

Run this as a separate program with the same library argument. The key
and nonce patterns are public test values. Each mode uses a different key.

```python
import sys
from tiny_crypto import Aead, Crypto

crypto = Crypto(sys.argv[1])
for mode, first_byte in [(Aead.CCM, 0x42), (Aead.EAX, 0x43), (Aead.EAX_PRIME, 0x44)]:
    key = bytes([first_byte]) + bytes(15)
    if not crypto.can_seal(mode, len(key)) or not crypto.can_open(mode, len(key)):
        raise NotImplementedError(f"Build lacks {mode.name} with a 16-byte key")
    prime = mode == Aead.EAX_PRIME
    nonce = b"v1" if prime else b"\x22" + bytes(11)
    header = b"" if prime else b"v1"
    size = 4 if prime else 16
    packet, tag = crypto.seal(mode, key, nonce, header, b"payload",
                              tag_length=size, short_tag=prime)
    if len(tag) != size:
        raise ValueError("Unexpected tag length")
    if crypto.open(mode, key, nonce, header, packet, tag, short_tag=prime) != b"payload":
        raise ValueError("Packet did not round-trip")

    changed = bytes([tag[0] ^ 1]) + tag[1:]
    try:
        crypto.open(mode, key, nonce, header, packet, changed, short_tag=prime)
    except ValueError:
        print(mode.name, "rejected the changed tag")
    else:
        raise AssertionError("Changed tag accepted")
```

Each mode should reject the changed tag. Check the key, nonce and tag
lengths before processing a received packet. A malformed input can fail
before the receiver gets to the authentication step.

- CCM takes a 7 to 13-byte nonce. A 13-byte nonce leaves two bytes for
  the payload length, so it limits the plaintext to 65,535 bytes.
  The default build accepts even tag lengths from 8 to 16 bytes.
- EAX accepts variable-length nonces and normally takes 8 to 16 tag
  bytes. EAX-prime has its own packet layout. Truncating an EAX tag to
  four bytes would give a different result.
- GCM normally takes 12 to 16 tag bytes. Use `short_tag=True` only when
  the protocol specifies a supported short length and limits attempts
  per key. Check the mode and both directions on your installed build.

## Keep two header fields separate with AES-SIV

Suppose the version is `v1` and the record number is `42`. Joining the
fields gives `v142`, which could also mean `v14` and `2`.
[AES-SIV](https://www.rfc-editor.org/rfc/rfc5297.html#section-3) authenticates
each component separately. It accepts up to 126 components in order.
Even an empty component counts.

This test uses a 32-byte combined key. Its first half authenticates the
inputs and its second half encrypts the payload. Keep the 16-byte
synthetic IV as the tag alongside the ciphertext.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
key = bytes(range(32))
fields = (b"v1", b"42")
if not crypto.siv_can_seal(len(key)) or not crypto.siv_can_open(len(key)):
    raise NotImplementedError("Build lacks AES-SIV with a 32-byte key")

packet, tag = crypto.siv_seal(key, fields, b"payload")
if len(tag) != 16 or crypto.siv_open(key, fields, packet, tag) != b"payload":
    raise ValueError("Authentic SIV packet rejected")

changed = bytes([tag[0] ^ 1]) + tag[1:]
for parts, supplied in [(fields, changed), ((b"v14", b"2"), tag)]:
    try:
        crypto.siv_open(key, parts, packet, supplied)
    except ValueError:
        print("Rejected altered SIV packet")
    else:
        raise AssertionError("Altered SIV packet accepted")
```

Expect two rejections. The second check moves a byte between fields
while preserving their concatenation. Keep those boundaries in the
packet format. The example is deterministic. Repeating the same key,
fields and plaintext produces the same packet, revealing repetitions.
When the format uses a nonce, pass it as the last component on both calls.
Builds can enable 32, 48 and 64-byte combined keys separately.
