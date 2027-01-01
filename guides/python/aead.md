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
empty associated data. The tag is four bytes. The header must be longer than
16 bytes, and a shorter one raises `ValueError`. The 23-byte header in this
test is made-up data.

EAX-prime needs a native library built with the
[`TC_FOOTGUN_EAX_PRIME` switch](/footguns-python/#eax), and its calls live in
`tiny_crypto.footguns`. Leave the switch off unless an ANSI C12.22 peer
requires it, because a four-byte tag can be forged by guessing.

Tiny-Crypto 5.0 computes EAX-prime with the C12.22 counter and tag
rules, and records sealed by 4.0 fail to verify. Upgrade both ends
together.

Run this as a separate program with the same library argument. The key
and nonce patterns are public test values. Each mode uses a different key.

```python
import sys
from tiny_crypto import Aead, Crypto, footguns

crypto = Crypto(sys.argv[1])


def rejects(open_packet):
    try:
        open_packet()
    except ValueError:
        return True
    return False


def check_packet(mode, key, nonce, header, size):
    packet, tag = crypto.seal(mode, key, nonce, header, b"payload", tag_length=size)
    if len(tag) != size:
        raise ValueError("Unexpected tag length")
    if crypto.open(mode, key, nonce, header, packet, tag) != b"payload":
        raise ValueError("Packet did not round-trip")

    changed = bytes([tag[0] ^ 1]) + tag[1:]
    if not rejects(lambda: crypto.open(mode, key, nonce, header, packet, changed)):
        raise AssertionError("Changed tag accepted")
    return packet, tag


for mode, first_byte in [(Aead.CCM, 0x42), (Aead.EAX, 0x43)]:
    key = bytes([first_byte]) + bytes(15)
    if not crypto.can_seal(mode, len(key)) or not crypto.can_open(mode, len(key)):
        raise NotImplementedError(f"Build lacks {mode.name} with a 16-byte key")
    check_packet(mode, key, b"\x22" + bytes(11), b"v1", 16)
    packet, tag = check_packet(mode, key, b"\x23" + bytes(11), b"v1", 8)
    print(mode.name.lower() + "-short", packet.hex(), tag.hex())
    print(mode.name, "rejected the changed tag")

# EAX-prime: the cleartext header is the nonce and the tag is four bytes.
key = b"\x44" + bytes(15)
header = b"meter=0001 message=0042"
packet, tag = footguns.eax_prime_seal(crypto, key, header, b"payload")
if footguns.eax_prime_open(crypto, key, header, packet, tag) != b"payload":
    raise ValueError("Packet did not round-trip")
changed = bytes([tag[0] ^ 1]) + tag[1:]
if not rejects(lambda: footguns.eax_prime_open(crypto, key, header, packet, changed)):
    raise AssertionError("Changed tag accepted")
if not rejects(lambda: footguns.eax_prime_seal(crypto, key, header[:16], b"payload")):
    raise AssertionError("16-byte header accepted")
print(Aead.EAX_PRIME.name, "rejected the changed tag")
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
- GCM takes 8 tag bytes or 12 to 16. Use 8 only when the protocol limits
  attempts per key. Check the mode and both directions on your installed build.
- Tags below 8 bytes need the
  [`TC_FOOTGUN_SHORT_TAGS` switch](/footguns-python/#short-tags), which is off
  by default.

### Select the tag length before encryption

The second CCM and EAX packets use a fresh test nonce beginning with
`23` in hex. CCM includes the requested length in its authentication
calculation. Ask for eight bytes when sealing. Cutting a 16-byte CCM tag
to eight bytes gives the wrong value. EAX uses the leading bytes of its
full tag. Here the sender requests eight bytes.

Use truncated tags only for existing formats that require them. Set a fixed
length for each format, check it before opening the packet and limit
failed attempts per key. Discard a packet that fails authentication.
Never retry it with a shorter tag.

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

## Encrypt an AES-GCM packet in chunks

A reader may return seven bytes of a 64-byte header on its first read.
Pass those seven bytes to `update_aad`, then supply the remaining 57.
Once the header is complete, encrypt the payload with `update`. This
example splits the payload after 13 bytes. The ciphertext and tag must
match the result of encrypting all 64 bytes in one call.

Run this separate program with `python stream_gcm.py "$LIB"` using the
[full build](/python/api/). It replays
[NIST AES-128-GCM example 4](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf)
to test the default 16-byte tag and an explicit 8-byte tag. Repeating
the key and nonce here is strictly for the public test vector. For real
packets, choose a fresh nonce for every encryption under a key.

```python
import sys
from tiny_crypto import Aead, Crypto

crypto = Crypto(sys.argv[1])
key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
nonce = bytes.fromhex("cafebabefacedbaddecaf888")
aad = bytes.fromhex(
    "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
    "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4"
)
plain = bytes.fromhex(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
)
expected = bytes.fromhex("64c0232904af398a5b67c10b53a5024d")
if not (crypto.gcm_workspace_size(len(key)) and crypto.can_seal(Aead.GCM, len(key))
        and crypto.can_open(Aead.GCM, len(key))):
    raise NotImplementedError("Enable AES-128-GCM streaming seal and one-shot seal and open")


def replay(truncated):
    options = {"tag_length": 8} if truncated else {}
    with crypto.gcm_sealer(key, nonce, **options) as stream:
        stream.update_aad(aad[:7])
        stream.update_aad(aad[7:])
        packet = stream.update(plain[:13]) + stream.update(plain[13:])
        tag = stream.finish()

    if tag != (expected[:8] if truncated else expected):
        raise ValueError("Unexpected GCM tag")
    if (packet, tag) != crypto.seal(Aead.GCM, key, nonce, aad, plain, **options):
        raise ValueError("Streaming and one-shot results differ")
    if crypto.open(Aead.GCM, key, nonce, aad, packet, tag) != plain:
        raise ValueError("Plaintext mismatch")

    changed = bytes([tag[0] ^ 1]) + tag[1:]
    try:
        crypto.open(Aead.GCM, key, nonce, aad, packet, changed)
    except ValueError:
        pass
    else:
        raise RuntimeError("Accepted a modified tag")
    return packet, tag


packet, tag = replay(False)
second, short_tag = replay(True)
if second != packet:
    raise ValueError("Changing tag length changed ciphertext")
print("ciphertext", packet.hex())
print("tag", tag.hex())
print("short", short_tag.hex())
```

The first payload update ends the associated data phase. `finish()`
returns the tag and consumes the stream. The `with` block releases the
native state even if a read fails. For a writable `bytearray`, use
`update_in_place` to replace plaintext with ciphertext in the same buffer.
On receipt, pass the complete packet to `open`. Discard it on `ValueError`.

Fix the tag length in the protocol and check it before opening a packet.
Use the 16-byte default unless the protocol specifies another length.
GCM also accepts 8 bytes, within the packet and key-use limits in
[NIST SP 800-38D Appendix C](https://doi.org/10.6028/NIST.SP.800-38D).
