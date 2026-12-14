<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Process ChaCha20 and Salsa20 streams in Python

A stream cipher generates bytes from a secret key, a nonce and a block
counter. It combines those bytes with the message using XOR. Applying the
same sequence to the ciphertext recovers the plaintext. This is why
encryption and decryption both use `update`.

Keep each nonce unique for its key. A repeated sequence exposes the XOR
of the two messages. These ciphers also allow undetected changes to a
message. Choose [authenticated encryption](/python/aead/) for a new
protocol. When an existing protocol specifies a [MAC](/python/mac/),
verify it before accepting the plaintext.

## Encrypt in two pieces and decrypt in one

Build the [full Python library](/python/api/), save this as `stream.py`
and run `python stream.py "$LIB"`. The test uses public inputs so you can
reproduce both answers. It encrypts bytes 0 through 69 in two calls.
The first call stops after seven bytes, partway through a 64-byte block.
The next call consumes the remaining 57 bytes from that block and six
from the next.

```python
import sys
from tiny_crypto import Crypto, StreamCipherAlgorithm

crypto = Crypto(sys.argv[1])
key = bytes(range(32))
plain = bytes(range(70))
counter = 1
cases = (
    (StreamCipherAlgorithm.CHACHA20, 12, "89fa0a032d12a347", "3939fe8ea151"),
    (StreamCipherAlgorithm.SALSA20, 8, "a13b295add017d8a", "c701fda4967a"),
)

for algorithm, size, first, last in cases:
    if not crypto.stream_cipher_workspace_size(algorithm):
        raise NotImplementedError(f"Build lacks {algorithm.name}")
    nonce = bytes(range(size))
    with crypto.stream_cipher(algorithm, key, nonce, counter) as enc:
        encrypted = enc.update(plain[:7]) + enc.update(plain[7:])
    if encrypted[:8].hex() != first or encrypted[64:].hex() != last:
        raise ValueError(f"{algorithm.name} stream position mismatch")

    recovered = bytearray(encrypted)
    with crypto.stream_cipher(algorithm, key, nonce, counter) as dec:
        dec.update_in_place(recovered)
    if recovered != plain:
        raise ValueError(f"{algorithm.name} decryption failed")
    print(algorithm.name, encrypted[:8].hex(), encrypted[64:].hex())
```

Each line shows the first eight and last six ciphertext bytes, checked
against libsodium. If byte eight differs, check whether the second update
started a new cipher. If the last six differ, check the counter. Start
a fresh cipher for decryption with the original key, nonce and initial
counter. `update` returns new bytes. `update_in_place` overwrites a
`bytearray` that belongs to you.

## Match the counter to the protocol

Both algorithms require a 32-byte key. The counter selects a 64-byte
block. Pass the starting block number once and let the cipher advance it.

- [ChaCha20 (RFC 8439)](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.4)
  takes a 12-byte nonce and a counter from 0 through `2**32 - 1`.
- [Salsa20/20](https://cr.yp.to/snuffle/spec.pdf) takes an 8-byte nonce
  and a counter from 0 through `2**64 - 1`.

An incorrect key length, nonce length or counter value raises `ValueError`.
A request that crosses the last block raises `OverflowError` and preserves
the buffer and stream position. Starting at the highest counter leaves
64 bytes available. Stop before wraparound. The `with` block clears the
native key and any unused stream bytes when it exits.
