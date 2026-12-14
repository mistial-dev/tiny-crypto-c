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
