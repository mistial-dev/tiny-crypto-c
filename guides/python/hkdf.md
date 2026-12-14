<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive key material with HKDF in Python

`Crypto.hkdf_derive` performs extraction and expansion in one call. The
intermediate pseudorandom key stays in native storage. This example checks
all 42 output bytes from RFC 5869 test case 1 (Appendix A.1).

Use the [full Python build](/python/api/). From the repository root, run
`python hkdf.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto, Digest

crypto = Crypto(sys.argv[1])
salt = bytes(range(13))
ikm = b"\x0b" * 22
info = bytes(range(0xf0, 0xfa))
expected = bytes.fromhex(
    "3cb25f25faacd57a90434f64d0362f2a"
    "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    "34007208d5b887185865"
)
derived = crypto.hkdf_derive(Digest.SHA256, salt, ikm, info, 42)
if derived != expected:
    raise RuntimeError("RFC 5869 test case 1 failed")
print("HKDF-SHA256 verified")
```

## Keep the inputs in order

Pass the salt first, followed by the input key material (`ikm`) and
the context bytes (`info`).
Use the exact context encoding your protocol specifies. Different
contexts let the same input material yield keys for different purposes.

The last argument counts bytes. HKDF-SHA256 can expand to 255 blocks of
32 bytes each. The returned `bytes` object is immutable. Avoid logging it
or including it in exceptions.

## Extract once for two purposes

Use `hkdf_extract` and `hkdf_expand` separately when the protocol derives
multiple keys from the same shared secret. Append this block to `hkdf.py`.
It checks the intermediate key from the same RFC vector and derives separate
keys for the two directions of a sample protocol.

```python
from tiny_crypto import HkdfOperation

algorithm = Digest.SHA256
for operation in (HkdfOperation.EXTRACT, HkdfOperation.EXPAND):
    if crypto.hkdf_size(algorithm, operation) != 32:
        raise NotImplementedError(f"Enable HKDF-SHA256 {operation.name}")

prk = crypto.hkdf_extract(algorithm, salt, ikm)
if prk != bytes.fromhex(
    "077709362c2e32df0ddc3f0dc47bba63"
    "90b6c73bb50f9c3122ec844ad7c2b3e5"
):
    raise RuntimeError("Unexpected pseudorandom key")
if crypto.hkdf_expand(algorithm, prk, info, 42) != derived:
    raise RuntimeError("Split and one-shot derivations differ")

outbound = crypto.hkdf_expand(algorithm, prk, b"example v1 client to server", 32)
inbound = crypto.hkdf_expand(algorithm, prk, b"example v1 server to client", 32)
if outbound == inbound:
    raise RuntimeError("Identical directional keys")
```

Choose unambiguous labels that both peers encode identically. Each direction
uses the same label on the sender and receiver. For example, the client
sends using `outbound` and the server receives using that same key.

## Configure and validate inputs

Enable `TINY_CRYPTO_ENABLE_HMAC`, `TINY_CRYPTO_ENABLE_HKDF` and the
selected SHA family. The binding supports SHA-1, SHA-224, SHA-256, SHA-384
and SHA-512 when enabled. Probe `hkdf_size` for each required operation.
It returns the digest length in bytes or zero when unavailable.

Pass a single `bytes` object as the input key material. For a protocol that
specifies `Z || T`, concatenate the two encoded components in that order.
An empty salt `b""` selects the RFC default. Supply the protocol's exact
`info` bytes, including any length field the protocol requires.

Expansion accepts a pseudorandom key of at least one digest. Output lengths
run from 1 to `255 * HashLen` bytes, or 1 to 8160 for SHA-256. An invalid
length raises `ValueError`, a mutable input raises `TypeError`, and a
disabled operation raises `NotImplementedError`.

The split API exposes the pseudorandom key as immutable Python bytes.
For a single output, `hkdf_derive` keeps that key inside the native call
and clears it after expansion.
