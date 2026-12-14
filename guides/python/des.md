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
