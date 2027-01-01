<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read legacy DES and Triple DES records in Python

Use these modes to reproduce old test vectors or read existing records.
[NIST withdrew the Triple DES recommendation](https://csrc.nist.gov/pubs/sp/800/67/r2/final).
Choose [authenticated encryption](/python/aead/) for new data.
If a legacy record includes a [message authentication code](/python/mac/),
verify it according to the protocol before you accept the plaintext.

DES and Triple DES (3DES or TDEA) use the same 8-byte block size. The
length of the key tells `Crypto.cipher` which operation to perform.
An 8-byte key selects DES, 16 bytes select two-key TDEA and 24 bytes
select three-key TDEA. Preserve the key order from the original format.

## Check a single block and a chained record

Use the [full Python build](/python/api/). Save this as `des.py` and run
`python des.py "$LIB"`. The first check isolates the DES block operation
using electronic codebook (ECB) mode. The second checks cipher block
chaining (CBC) with three keys. The space after `time` completes the
second block.

The last check reads a two-key 3DES record. Its key is the 16 bytes
`0123456789abcdef23456789abcdef01`. The cipher uses the first eight
bytes again for the third DES step. With the same IV and text, this
produces `134b98f8eeb3f6079f1a82e0640d5f2f`. Both CBC records are 16
bytes long. Use the key format to choose between them.

The single-block check uses one-key DES. The native library needs the
[`TC_FOOTGUN_SINGLE_DES` switch](/footguns-python/#one-key-des), which is off
by default because exhaustive search recovers a 56-bit key. Leave it off
unless a card or device protocol requires DES. Add `-DTINY_CRYPTO_FOOTGUN_SINGLE_DES=ON` to the CMake configure command and rebuild.
Two- and three-key TDEA are deprecated and need no switch.

```python
import sys
from tiny_crypto import Crypto, CipherDirection, CipherMode

crypto = Crypto(sys.argv[1])
single = bytes.fromhex("133457799bbcdff1")
block = bytes.fromhex("0123456789abcdef")
triple = bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123")
iv = bytes.fromhex("1234567890abcdef")
plain = b"Now is the time "
expected = bytes.fromhex("f3c0ff026c023089656fbb169def7edb")

for mode, key in [(CipherMode.DES_ECB, single), (CipherMode.DES_CBC, triple)]:
    for direction in CipherDirection:
        if not crypto.cipher_workspace_size(mode, direction, len(key)):
            raise NotImplementedError(f"Build lacks {mode.name} {direction.name}")

with crypto.cipher(CipherMode.DES_ECB, CipherDirection.ENCRYPT, single) as enc:
    result = enc.update(block)
if result != bytes.fromhex("85e813540f0ab405"):
    raise ValueError("DES block mismatch")
with crypto.cipher(CipherMode.DES_ECB, CipherDirection.DECRYPT, single) as dec:
    if dec.update(result) != block:
        raise ValueError("DES decryption failed")
print(result.hex())

with crypto.cipher(CipherMode.DES_CBC, CipherDirection.ENCRYPT, triple, iv=iv) as enc:
    record = enc.update(plain[:8]) + enc.update(plain[8:])
if record != expected:
    raise ValueError("Three-key CBC mismatch")
print(record.hex())

with crypto.cipher(CipherMode.DES_CBC, CipherDirection.DECRYPT, triple, iv=iv) as dec:
    recovered = bytearray(record)
    dec.update_in_place(recovered)
    dec.set_iv(iv)  # Read the same record again, this time in two pieces.
    replay = dec.update(record[:8]) + dec.update(record[8:])
if recovered != plain or replay != plain:
    raise ValueError("Three-key CBC decryption failed")
print(recovered.decode("ascii"))

two_key = bytes.fromhex("0123456789abcdef23456789abcdef01")
two_key_record = bytes.fromhex("134b98f8eeb3f6079f1a82e0640d5f2f")
with crypto.cipher(CipherMode.DES_CBC, CipherDirection.DECRYPT, two_key, iv=iv) as dec:
    if dec.update(two_key_record) != plain:
        raise ValueError("Two-key CBC decryption failed")
```

The DES block should print `85e813540f0ab405`. The 3DES record should
print `f3c0ff026c023089656fbb169def7edb`, followed by the original text.
If CBC decryption gives a wrong first block and a correct second block,
check the 8-byte initialization vector (IV). The second block uses the
first ciphertext block in place of the IV.

## Match the record format

Set the mode in `crypto.cipher`. For each independent record, call
`set_iv` with that record's IV or initial counter. A `with` block closes
the cipher and clears the native key schedule.

- `DES_ECB` takes one 8-byte block and no IV. `DES_CBC` takes multiples
  of eight bytes with no automatic padding. `DES_CBC_INVERSE` uses the
  inverse block operation inside CBC. For ordinary CBC decryption, keep
  `DES_CBC` and select `CipherDirection.DECRYPT`.
- `DES_CTR`, `DES_OFB` and `DES_CFB8` accept byte chunks. Pass the
  format's 8-byte initial counter for CTR or its IV for the feedback modes.
- `DES_CFB64` accepts a short final segment. Start another record with
  `set_iv` before passing any more data.
- `DES_CFB1` processes bits most significant first. For nine bits in two
  bytes, use `cipher.update(data, bit_length=9)`. The last seven bits
  retain their original values.

An incorrect IV length, partial CBC block or invalid bit count raises
`ValueError`. A missing IV, exhausted counter or update after a short
CFB64 segment raises `RuntimeError`.

## Check feedback widths and partial records

An old record format may say “CFB” without telling you how many bits
feed back into the next step. The width matters. CFB1 processes one
bit, CFB8 one byte and CFB64 eight bytes at a time. Compare a known
record with the expected output before selecting the mode.

Run this second program with the same library argument. It uses the
three-key TDEA test key and the first 13 bits of `No` for CFB1. Those
bits occupy two bytes. The low three bits of the second byte belong to
the surrounding record and must survive the operation.

```python
import sys
from tiny_crypto import Crypto, CipherDirection, CipherMode as Mode

crypto = Crypto(sys.argv[1])
key = bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123")
iv = bytes.fromhex("1234567890abcdef")
message = b"Now is the time "

with crypto.cipher(Mode.DES_CFB1, CipherDirection.ENCRYPT, key, iv=iv) as enc:
    packed = enc.update(message[:2], bit_length=13)
if packed.hex() != "d9e7" or (packed[1] & 7) != (message[1] & 7):
    raise ValueError("CFB1 data or spare bits changed unexpectedly")
with crypto.cipher(Mode.DES_CFB1, CipherDirection.DECRYPT, key, iv=iv) as dec:
    if dec.update(packed, bit_length=13) != message[:2]:
        raise ValueError("CFB1 decryption failed")
print("DES_CFB1", packed.hex())

def check(mode, data, split, expected):
    with crypto.cipher(mode, CipherDirection.ENCRYPT, key, iv=iv) as enc:
        encrypted = enc.update(data[:split]) + enc.update(data[split:])
        if mode == Mode.DES_CFB64:
            try:
                enc.update(b"x")
            except RuntimeError:
                pass  # The five-byte final segment ended this record.
            else:
                raise AssertionError("CFB64 continued after the final segment")
    if encrypted.hex() != expected:
        raise ValueError(f"{mode.name} ciphertext mismatch")
    with crypto.cipher(mode, CipherDirection.DECRYPT, key, iv=iv) as dec:
        if dec.update(encrypted) != data:
            raise ValueError(f"{mode.name} decryption failed")
    print(mode.name, encrypted.hex())

check(Mode.DES_CFB8, message, 3, "ee9b04ffcacec80670606800fa2ee5df")
check(Mode.DES_CFB64, message[:13], 8, "ee7ec75c1a101301c4ab2f1046")
check(Mode.DES_CTR, message, 3, "ee7ec75c1a101301e26ace7f78596747")
check(Mode.DES_OFB, message, 3, "ee7ec75c1a1013019a8a610002668e07")
check(Mode.DES_CBC_INVERSE, message, 8, "ff421b4bb38e2b327d1291bcfbdc2734")
```

The CFB64, CTR and OFB lines start with the same eight bytes,
`ee7ec75c1a101301`. In this test all three start by encrypting the
same initial value. Their next blocks differ because CFB64 feeds back
ciphertext, CTR advances a big-endian counter and OFB feeds back the
previous stream block. A single block would miss that distinction.

The CFB64 test sends eight bytes followed by five. If your input arrives
in shorter reads, buffer it until you have eight bytes or reach the end
of the record. For inverse CBC, both updates must contain whole blocks.
