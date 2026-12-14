<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encrypt and decrypt AES blocks in Python

Suppose a file format calls for AES-128 in cipher block chaining (CBC) mode.
You read the file one block at a time. The first block uses the file's
initialization vector (IV). The second uses the first block of ciphertext
as its IV. Keep the same cipher open across reads so it remembers that value.

CBC protects confidentiality. For new formats, choose
[authenticated encryption](/python/aead/). If the format specifies a
[message authentication code](/python/mac/), verify it over the prescribed
bytes before accepting the plaintext.

## Check two blocks against a published answer

Build the [full Python library](/python/api/), save this as `aes.py` and
run `python aes.py "$LIB"`. The data comes from
[NIST SP 800-38A, Appendix F.2](https://doi.org/10.6028/NIST.SP.800-38A).
The program encrypts two 16-byte blocks separately, restarts the test with
one 32-byte update and decrypts the result in place.

```python
import sys
from tiny_crypto import Crypto, CipherDirection, CipherMode

crypto = Crypto(sys.argv[1])
mode = CipherMode.AES_CBC
key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
plain = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
)
expected = bytes.fromhex(
    "7649abac8119b246cee98e9b12e9197d"
    "5086cb9b507219ee95db113a917678b2"
)

for direction in CipherDirection:
    if not crypto.cipher_workspace_size(mode, direction, len(key)):
        raise NotImplementedError(f"Build lacks AES-128-CBC {direction.name}")

with crypto.cipher(mode, CipherDirection.ENCRYPT, key, iv=iv) as enc:
    short = bytearray(plain[:15])
    try:
        enc.update_in_place(short)
    except ValueError:
        if short != plain[:15]:
            raise ValueError("Rejected CBC update changed the buffer")
    else:
        raise ValueError("CBC accepted a partial block")

    first = enc.update(plain[:16])
    second = enc.update(plain[16:])
    if first + second != expected:
        raise ValueError("CBC chaining differs from the published answer")
    enc.set_iv(iv)  # Replay this test vector from the start.
    if enc.update(plain) != expected:
        raise ValueError("Restarted CBC output differs")
    print(first.hex(), second.hex(), sep="\n")

data = bytearray(first + second)
with crypto.cipher(mode, CipherDirection.DECRYPT, key, iv=iv) as dec:
    dec.update_in_place(data)
if data != plain:
    raise ValueError("CBC decryption failed")
```

The two output lines start with `7649abac` and `5086cb9b`. If only the
first matches, check whether you reset the IV between blocks. Call
`set_iv` at a message boundary. The repeated IV above reproduces a test.
For each real CBC encryption generate a fresh, unpredictable 16-byte IV
and retain it for decryption.

## Choose a mode and key size

AES always uses 16-byte blocks. The fixed modes use the key size selected
when building the library. For applications that choose between 16, 24
and 32-byte keys at runtime, use `AES_DYNAMIC_CBC` or `AES_DYNAMIC_BLOCK`
with the enabled widths. Check each direction as the example does.

- `AES_CBC` and `AES_DYNAMIC_CBC` require whole blocks on each update.
  Apply any padding required by the file format yourself.
- `AES_ECB` and `AES_DYNAMIC_BLOCK` take exactly one block and no IV.
  Use them when a specification calls for the AES block operation.
- `AES_CTR` and `AES_OFB` accept arbitrary byte counts. Set a 16-byte
  initial counter for CTR or a 16-byte IV for OFB. Under one key, keep
  counter ranges disjoint and use a unique OFB IV for each message.

## Handle rejected inputs

The first update deliberately submits 15 bytes. CBC rejects the input
and leaves the buffer and IV intact. If a read gives you 21 bytes,
process 16 and save five until the next read. A partial ciphertext
block at the end of the record indicates a framing error.

A short IV or partial CBC block raises `ValueError`. Using a cipher
before setting a required IV, after closing it or after exhausting its
counter raises `RuntimeError`. The `with` block releases the native key
schedule on exit. `update` returns new bytes, while `update_in_place`
overwrites a writable `bytearray`.

## Check the block operation and the stream position

Run this as a second program with the same library argument. It uses
the ECB, CBC, output feedback (OFB) and counter (CTR) examples in
[NIST SP 800-38A, Appendix F](https://doi.org/10.6028/NIST.SP.800-38A).

Start with one ECB block to confirm the key and plaintext. Then split
the CTR and OFB messages after byte seven. Both modes generate 16 bytes
at a time. After the first update the cipher still has nine bytes to use
before it needs another block. Decrypting in a single call checks that
the split preserved the stream position.

```python
import sys
from tiny_crypto import Crypto, CipherDirection, CipherMode as Mode

crypto = Crypto(sys.argv[1])
message = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
)
key128 = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
key192 = bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b")
key256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
iv = bytes(range(16))
counter = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")

def check(mode, key, initial, split, expected):
    data = message[:16] if initial is None else message
    with crypto.cipher(mode, CipherDirection.ENCRYPT, key, iv=initial) as enc:
        if split:
            encrypted = enc.update(data[:split]) + enc.update(data[split:])
        else:
            encrypted = enc.update(data)
    if encrypted.hex() != expected:
        raise ValueError(f"{mode.name} ciphertext mismatch")
    with crypto.cipher(mode, CipherDirection.DECRYPT, key, iv=initial) as dec:
        if dec.update(encrypted) != data:
            raise ValueError(f"{mode.name} decryption failed")
    print(mode.name, encrypted.hex())

check(Mode.AES_ECB, key128, None, 0, "3ad77bb40d7a3660a89ecaf32466ef97")
check(Mode.AES_CTR, key128, counter, 7,
      "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff")
check(Mode.AES_OFB, key128, iv, 7,
      "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825")
check(Mode.AES_DYNAMIC_BLOCK, key192, None, 0, "bd334f1d6e45f25ff712a214571fa5cc")
check(Mode.AES_DYNAMIC_CBC, key256, iv, 16,
      "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d")

last = b"\xff" * 16
with crypto.cipher(Mode.AES_CTR, CipherDirection.ENCRYPT, key128, iv=last) as ctr:
    data = bytearray(message)
    try:
        ctr.update_in_place(data)
    except RuntimeError:
        if data != message:
            raise ValueError("Rejected CTR update changed the buffer")
    else:
        raise ValueError("CTR crossed the counter limit")
    ctr.update(message[:16])
```

The two dynamic checks use 24-byte and 32-byte keys. Both still process
16-byte AES blocks. If the first three checks pass and a later call raises
`NotImplementedError`, check the dynamic mode and key width in the native
build. If the CTR or OFB result first differs at byte eight, look for an
extra `set_iv` or a new cipher created for the second chunk.

CTR increments the counter as a big-endian integer. Setting all 16 bytes
to `ff` leaves one block available. The last test asks for 32 bytes,
checks that the buffer stayed intact, then uses the remaining 16 bytes.
