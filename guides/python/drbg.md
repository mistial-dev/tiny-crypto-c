<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Generate random bytes in Python

A deterministic random bit generator (DRBG) starts with a secret seed and
updates its state each time it produces bytes. By default, `Crypto.drbg()`
gets fresh randomness from the operating system through `os.urandom`.

Suppose you want 32 bytes for one challenge and then enough random data to
fill a 65,537-byte test buffer. A single request can produce at most 65,536
bytes. You can see where that limit applies by trying both methods on the
same buffer.

## Generate a challenge and fill a larger buffer

Use the [full Python build](/python/api/). Save this as `drbg.py` and run
`python drbg.py "$LIB"` from the repository root.

```python
import sys
from tiny_crypto import Crypto, Digest, DrbgMechanism

crypto = Crypto(sys.argv[1])
challenge = bytearray(32)
batch = bytearray(65_537)
try:
    with crypto.drbg(
        DrbgMechanism.HMAC,
        digest=Digest.SHA256,
        personalization=b"reader demo",
        prediction_resistance=True,
    ) as rng:
        rng.generate_into(challenge, additional=b"challenge", prediction_resistance=True)
        print(f"Generated {len(challenge)} bytes")

        try:
            rng.generate_into(batch)
        except OverflowError:
            print("Single request too large")
        else:
            raise RuntimeError("Expected a size limit")

        rng.reseed(additional=b"next batch")
        rng.fill(batch)
        print(f"Filled {len(batch)} bytes")
finally:
    challenge[:] = bytes(len(challenge))
    batch[:] = bytes(len(batch))
```

The script prints `Generated 32 bytes`, `Single request too large` and
`Filled 65537 bytes`. The rejected call leaves the buffer and generator
unchanged. `fill` splits the work into two requests. It takes no extra
input. Use `generate_into` when a particular request needs a label or a
fresh seed.

The `with` block closes the generator and clears its internal state.
Your application owns the output arrays. The example overwrites them
after use instead of printing their contents.

## Choose the mechanism

| Mechanism | Settings for `crypto.drbg(...)` |
| --- | --- |
| HMAC_DRBG, the default | `DrbgMechanism.HMAC, digest=Digest.SHA256` |
| Hash_DRBG | `DrbgMechanism.HASH, digest=Digest.SHA256` |
| CTR_DRBG | `DrbgMechanism.CTR, aes_key_bytes=32, derivation_function=True` |

Hash and HMAC accept the enabled SHA digests from `Digest.SHA1` through
`Digest.SHA512`. CTR uses AES with a 16-, 24- or 32-byte key. Leave
`nonce` empty so the generator draws it when required. With CTR derivation
disabled, omit the nonce and use exactly the key length plus 16 bytes of
entropy. That same size caps each personalization or additional input.

## Decide when to reseed

`personalization` identifies the generator's purpose when you create it.
`additional` applies to one request. Both labels can be public. The OS
supplies the secret seed.

`reseed()` draws fresh entropy immediately. To request a reseed just
before a particular output, enable `prediction_resistance=True` at creation
and pass it again to `generate_into`, as the example does. The constructor's
`reseed_interval` counts requests, including each chunk of a large fill.
Zero selects the native default for both `reseed_interval` and `entropy_bytes`.

A custom `entropy` callable must return exactly the requested number of
bytes as a `bytes` object. Keep it independent of the generator. A source
failure raises `RuntimeError`. Discard the output on any failure. If the
selected mechanism was omitted from the build, expect `NotImplementedError`.
