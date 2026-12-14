<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Hash data with SHA-2 and BLAKE2 in Python

A file can arrive in many reads. Feed each chunk to the same hash object
and finish once at the end. The digest depends on the bytes and their
order, so changing the read size leaves the answer unchanged.

Compare a file's digest with a value from a trusted source. If someone can
replace both the file and its checksum, that comparison proves little.
Use a [message authentication code](/python/mac/) when the sender and
receiver share a secret and need to authenticate the message.

## Hash the same three bytes two ways

Build the [full Python library](/python/api/), save this as `hashes.py`
and run `python hashes.py "$LIB"`. Each hash receives `a` followed by
`bc`, with no spaces or newline. The program checks the complete digests
of `abc`. Both results are 32 bytes long.

```python
import sys
from tiny_crypto import Blake2Algorithm, Crypto, Digest

crypto = Crypto(sys.argv[1])
if crypto.hash_size(Digest.SHA256) != 32:
    raise NotImplementedError("Build lacks streaming SHA-256")
if not crypto.blake2_workspace_size(Blake2Algorithm.BLAKE2S):
    raise NotImplementedError("Build lacks BLAKE2s")

with crypto.hash(Digest.SHA256) as sha:
    sha.update(b"a")
    sha.update(b"bc")
    sha_hex = sha.hexdigest()

with crypto.blake2s(digest_size=32) as blake:
    blake.update(b"a")
    blake.update(b"bc")
    blake_hex = blake.hexdigest()

if sha_hex != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad":
    raise ValueError("SHA-256 mismatch")
if blake_hex != "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982":
    raise ValueError("BLAKE2s-256 mismatch")
print("SHA-256", sha_hex)
print("BLAKE2s-256", blake_hex)
```

Each output has 64 hexadecimal characters because each byte takes two
digits. For a file, open it with `"rb"` and call `update(chunk)` for
each nonempty read. Binary mode preserves the file's original line endings.

## Choose the algorithm and output length

`Digest.SHA224`, `SHA256`, `SHA384` and `SHA512` produce 28, 32, 48 and
64 bytes respectively. For a complete message in memory,
`crypto.digest(Digest.SHA256, b"abc")` returns raw bytes. Smaller builds
can enable this call and streaming separately. Check `crypto.digest_size`
for the single call and `crypto.hash_size` for streaming.

BLAKE2 includes the output length in the calculation. For a 16-byte
BLAKE2s digest, use `crypto.blake2s(digest_size=16)`. Cutting a 32-byte
result in half gives a different answer. BLAKE2s accepts 1 to 32 output
bytes and BLAKE2b accepts 1 to 64. Both default to their maximum.
An optional `key=` selects [keyed BLAKE2](https://www.rfc-editor.org/rfc/rfc7693.html#section-2.5).
The maximum key sizes are 32 and 64 bytes respectively. An empty key
selects ordinary hashing. Invalid lengths raise `ValueError`.

## Finish once per message

Choose `digest()` for bytes, `hexdigest()` for text or `digest_into(buffer)`
for a writable `bytearray`. A short buffer raises `ValueError`. Retry
with at least `digest_size` bytes while the hash is still open. A successful
finish clears the native state. Further updates raise `RuntimeError`.
The `with` block also cleans up if a file read fails midway.
