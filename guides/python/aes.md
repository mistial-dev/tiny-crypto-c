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

A short IV or partial CBC block raises `ValueError`. Using a cipher
before setting a required IV, after closing it or after exhausting its
counter raises `RuntimeError`. The `with` block releases the native key
schedule on exit. `update` returns new bytes, while `update_in_place`
overwrites a writable `bytearray`.
