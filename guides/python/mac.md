<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message with HMAC, CMAC, a retail MAC or KMAC256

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

## Check AES-CMAC against a published tag

Use CMAC when your protocol specifies a block cipher for message
authentication. [RFC 4493, example 2](https://www.rfc-editor.org/rfc/rfc4493.html#section-4)
gives the expected 16-byte tag for a one-block AES message.
This program also checks the eight-byte TDEA-CMAC used by some
[legacy systems](/python/des/). Both keys are public test values.
Run each program below with the same library argument as above.

```python
import sys
from tiny_crypto import Crypto, Mac

crypto = Crypto(sys.argv[1])

def check(algorithm, key, message, expected):
    size = len(expected)
    if crypto.mac_generate_size(algorithm) != size or crypto.mac_verify_size(algorithm) != size:
        raise NotImplementedError(f"Build lacks {algorithm.name} generation or verification")
    tag = crypto.mac(algorithm, key, message, size)
    if tag != expected or not crypto.verify_mac(algorithm, key, message, tag):
        raise ValueError("CMAC mismatch")
    changed = bytes([tag[0] ^ 1]) + tag[1:]
    if crypto.verify_mac(algorithm, key, message, changed):
        raise AssertionError("Changed tag accepted")
    print(algorithm.name, tag.hex())

check(Mac.AES_CMAC, bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
      bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
      bytes.fromhex("070a16b46b4d4144f79bdd9dd04a287c"))
check(Mac.DES_CMAC, bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123"),
      b"payload", bytes.fromhex("b15e40d9f4764737"))
```

`DES_CMAC` uses the key length to select DES (8 bytes), two-key TDEA
(16) or three-key TDEA (24). Reserve these for existing protocols.
`AES_CMAC` uses the build's fixed AES key width. To choose an enabled
AES key width at runtime, use `crypto.mac_stream(Mac.AES_DYNAMIC_CMAC, key)`
and finish with a full 16-byte tag. Check `mac_stream_size` and
`mac_verify_size` separately. A build may enable only generation.

## Reproduce a retail MAC

A legacy terminal may specify ISO 9797-1 Algorithm 3 with padding method 2.
The seven bytes of `payload` need one more byte to fill the block. Method 2
appends `80` in hexadecimal, then enough zeros to reach a block boundary.
The library applies that padding for you.

```python
import sys
from tiny_crypto import Crypto, Iso9797Algorithm, Iso9797Padding

crypto = Crypto(sys.argv[1])
key = bytes.fromhex("0123456789abcdeffedcba9876543210")
algorithm = Iso9797Algorithm.ALG3
padding = Iso9797Padding.PAD2
message = b"payload"
tag = crypto.iso9797(algorithm, padding, key, message)
if tag.hex() != "0cb43f9ec8d635ae" or not crypto.verify_iso9797(
        algorithm, padding, key, message, tag):
    raise ValueError("Retail MAC mismatch")
changed = bytes([tag[0] ^ 1]) + tag[1:]
if crypto.verify_iso9797(algorithm, padding, key, message, changed):
    raise AssertionError("Changed retail MAC accepted")
print(tag.hex())
```

`ALG3` needs a 16-byte key. Select `ALG3_3KEY_EXTENSION` for the 24-byte
extension or `ALG1` for Algorithm 1 with 16 or 24 bytes. `NONE` requires
nonempty input in whole eight-byte blocks. `PAD1` fills a partial or
empty block with zeros. With aligned input, `PAD2` adds a whole block.
These choices change the tag even with the same key and message.

## Bind a KMAC256 tag to an application

[KMAC256](https://csrc.nist.gov/pubs/sp/800/185/final) takes a customization
string. A receiver expecting `demo` will reject a tag computed for
`other`. Both parties must also agree on the tag length. Request 32 bytes
directly for a 32-byte protocol field. Truncating a longer KMAC output
gives a different answer.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
key = bytes(range(0x40, 0x60))
message = b"payload"
tag = crypto.kmac256(key, message, 32, custom=b"demo")
if not crypto.verify_kmac256(key, message, tag, custom=b"demo"):
    raise ValueError("Authentic KMAC256 tag rejected")
changed = bytes([tag[0] ^ 1]) + tag[1:]
if crypto.verify_kmac256(key, message, changed, custom=b"demo"):
    raise AssertionError("Changed tag accepted")
if crypto.verify_kmac256(key, message, tag, custom=b"other"):
    raise AssertionError("Wrong application accepted")
print(tag.hex())
```

Expect a tag beginning with `d0c2ccac`. For chunked input, open
`mac_stream`, `iso9797_stream` or `kmac256_stream` in a `with` block.
Call `update` in order and finish once with `digest()` or, for KMAC,
`digest(32)`. The block clears native state on early exit.

A verification mismatch returns `False`. An unavailable operation raises
`NotImplementedError`. Check the protocol's tag length before verifying.
Invalid lengths can raise `ValueError`. Use `short_tag=True` only if the
protocol requires a permitted short tag and limits failed attempts.

## Authenticate a message in two reads

A connection can deliver `pay` and `load` in separate reads. Start a
stream once for the message, feed both pieces in order and finish once.
The result must match the tag for `payload` in one call. Computing a
separate tag for each read would make the result depend on the network.

This program uses a public test key and prints one line per algorithm.
The middle column holds the full HMAC or a 32-byte KMAC256. The last
column reproduces an existing four-byte field. Only use short tags when
a protocol requires them and limits failed attempts. Select the algorithm
and length from the protocol before accepting a message. The loop below
compares formats on test data. A receiver should check just the agreed
format. Reserve SHA-1 for legacy traffic.

Run this file as `python read_mac.py "$LIB"` with the full build.

```python
import sys
from tiny_crypto import Crypto, Mac, MacOperation

crypto = Crypto(sys.argv[1])
key = bytes(range(0x40, 0x60))
message = b"payload"


def changed(tag):
    return bytes([tag[0] ^ 1]) + tag[1:]


algorithms = {
    "hmac-sha1": Mac.HMAC_SHA1,
    "hmac-sha224": Mac.HMAC_SHA224,
    "hmac-sha256": Mac.HMAC_SHA256,
    "hmac-sha384": Mac.HMAC_SHA384,
    "hmac-sha512": Mac.HMAC_SHA512,
}

for label, algorithm in algorithms.items():
    size = crypto.mac_generate_size(algorithm)
    if (size == 0 or size != crypto.mac_stream_size(algorithm)
            or size != crypto.mac_verify_size(algorithm)):
        raise NotImplementedError(f"Build needs all three operations for {algorithm.name}")
    full = crypto.mac(algorithm, key, message, size)
    with crypto.mac_stream(algorithm, key) as stream:
        stream.update(message[:3])
        stream.update(message[3:])
        streamed = stream.digest()
    if streamed != full or not crypto.verify_mac(algorithm, key, message, full):
        raise ValueError("Full HMAC failed")
    if crypto.verify_mac(algorithm, key, message, changed(full)):
        raise ValueError("Changed HMAC accepted")

    if not 0 < crypto.mac_minimum_size(algorithm, short_tag=True) <= 4 < crypto.mac_minimum_size(algorithm):
        raise NotImplementedError("Build cannot check four-byte HMACs")
    short = crypto.mac(algorithm, key, message, 4, short_tag=True)
    if short != full[:4] or not crypto.verify_mac(algorithm, key, message, short, short_tag=True):
        raise ValueError("Short HMAC failed")
    if crypto.verify_mac(algorithm, key, message, changed(short), short_tag=True):
        raise ValueError("Changed short HMAC accepted")
    print(label, full.hex(), short.hex())


def kmac(size, *, short_tag=False):
    custom = b"demo"
    tag = crypto.kmac256(key, message, size, custom=custom, short_tag=short_tag)
    with crypto.kmac256_stream(key, custom=custom) as stream:
        stream.update(message[:3])
        stream.update(message[3:])
        streamed = stream.digest(size, short_tag=short_tag)
    if streamed != tag or not crypto.verify_kmac256(
            key, message, tag, custom=custom, short_tag=short_tag):
        raise ValueError("KMAC256 failed")
    if crypto.verify_kmac256(key, message, changed(tag), custom=custom, short_tag=short_tag):
        raise ValueError("Changed KMAC256 accepted")
    return tag


for operation in (MacOperation.GENERATE, MacOperation.STREAM, MacOperation.VERIFY):
    if not crypto.kmac256_available(operation):
        raise NotImplementedError(f"Build lacks KMAC256 {operation.name}")
if not 0 < crypto.kmac256_minimum_size(short_tag=True) <= 4 < crypto.kmac256_minimum_size():
    raise NotImplementedError("Build cannot check four-byte KMACs")
print("kmac256", kmac(32).hex(), kmac(4, short_tag=True).hex())
```

The four-byte HMAC-SHA-256 is `3b3c7b98`, the first four bytes of the
full result. KMAC256 gives `a9135fa6` for four bytes, while its 32-byte
result starts with `d0c2ccac`. The requested length changes the input.
Open a fresh KMAC256 stream for each length.
The `short_tag=True` option selects the short-tag API for this field.

## Stream a CMAC and check an existing four-byte format

Use [NIST AES-CMAC example 2](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf)
for each AES key width. To verify all three dynamic tags, configure
the full build with `-DTINY_CRYPTO_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256`.

Suppose a reader returns the first seven bytes of an AES block, then
the remaining nine. Feed both chunks to one stream. The fixed AES-128
and dynamic AES-128 streams should give the same 16-byte tag. Changing
to a 192- or 256-bit key changes the tag but keeps its length.

Use the [full Python build](/python/api/) and run this separate program
as `python stream_mac.py "$LIB"`. It uses the public keys from the
[AES guide](/python/aes/) and the legacy keys above. The four-byte
checks apply only to existing formats that require short tags.

```python
import sys
from tiny_crypto import Crypto, Iso9797Algorithm, Iso9797Padding, Mac

crypto = Crypto(sys.argv[1])
block = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
keys = [
    bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
    bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
    bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
]


def changed(tag):
    return bytes([tag[0] ^ 1]) + tag[1:]


def cmac(algorithm, key, message, split):
    with crypto.mac_stream(algorithm, key) as stream:
        if algorithm == Mac.AES_CMAC:
            stream.set_iv(bytes(16))
        stream.update(message[:split])
        stream.update(message[split:])
        tag = stream.digest()
    if not crypto.verify_mac(algorithm, key, message, tag):
        raise ValueError("CMAC verification failed")
    if crypto.verify_mac(algorithm, key, message, changed(tag)):
        raise ValueError("Changed CMAC accepted")
    return tag


def check_short(algorithm, key, message, full):
    tag = crypto.mac(algorithm, key, message, 4, short_tag=True)
    if tag != full[:4] or not crypto.verify_mac(algorithm, key, message, tag, short_tag=True):
        raise ValueError("Four-byte CMAC failed")
    if crypto.verify_mac(algorithm, key, message, changed(tag), short_tag=True):
        raise ValueError("Changed four-byte CMAC accepted")


fixed = cmac(Mac.AES_CMAC, keys[0], block, 7)
if fixed.hex() != "070a16b46b4d4144f79bdd9dd04a287c":
    raise ValueError("RFC 4493 mismatch")
check_short(Mac.AES_CMAC, keys[0], block, fixed)
for key in keys:
    tag = cmac(Mac.AES_DYNAMIC_CMAC, key, block, 7)
    if len(key) == 16 and tag != fixed:
        raise ValueError("AES-128 streams disagree")
    print(f"aes{len(key) * 8}", tag.hex())

message = b"payload"
tdea_key = bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123")
tdea = cmac(Mac.DES_CMAC, tdea_key, message, 3)
check_short(Mac.DES_CMAC, tdea_key, message, tdea)
print("tdea", tdea.hex())

algorithm = Iso9797Algorithm.ALG3
padding = Iso9797Padding.PAD2
key = bytes.fromhex("0123456789abcdeffedcba9876543210")
with crypto.iso9797_stream(algorithm, padding, key) as stream:
    stream.update(message[:3])
    stream.update(message[3:])
    retail = stream.digest()
if not crypto.verify_iso9797(algorithm, padding, key, message, retail):
    raise ValueError("Retail MAC failed")
if crypto.verify_iso9797(algorithm, padding, key, message, changed(retail)):
    raise ValueError("Changed retail MAC accepted")
short = crypto.iso9797(algorithm, padding, key, message, 4, short_tag=True)
if short != retail[:4] or not crypto.verify_iso9797(
        algorithm, padding, key, message, short, short_tag=True):
    raise ValueError("Four-byte retail MAC failed")
if crypto.verify_iso9797(algorithm, padding, key, message, changed(short), short_tag=True):
    raise ValueError("Changed four-byte retail MAC accepted")
print("retail", retail.hex())
```

The all-zero initial chaining value is the standard CMAC default.
Set it before the first nonempty update. Only fixed AES-CMAC and
DES-CMAC accept `set_iv`. They require a full block, 16 and 8 bytes
respectively. Dynamic AES-CMAC uses the key length to select the
variant and requires a full tag. The native build must enable streaming
and verification at each requested key width.

For the legacy tests, `pay` and `load` form one seven-byte message.
The retail MAC applies padding once at the end. Streaming always returns
the full tag. The one-shot calls explicitly request its first four bytes.
Enforce the agreed length before verification and limit failed attempts.
Use full tags for new formats.
