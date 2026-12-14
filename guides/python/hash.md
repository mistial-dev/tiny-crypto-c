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
and run `python hashes.py "$LIB"`. The program hashes `abc` in one
call, then feeds `a` and `bc` to a stream. Both SHA results must match
the expected digest for the same three bytes. The BLAKE2 checks use
two output lengths and a keyed example.

```python
import sys
from tiny_crypto import Blake2Algorithm, Crypto, Digest

crypto = Crypto(sys.argv[1])


def check_stream(stream, name, expected):
    stream.update(b"a")
    stream.update(b"bc")
    actual = stream.hexdigest()
    if actual != expected:
        raise ValueError(f"{name} streaming mismatch")
    print(name, actual)


answers = {
    Digest.SHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    Digest.SHA224: "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    Digest.SHA384: (
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
        "8086072ba1e7cc2358baeca134c825a7"
    ),
    Digest.SHA512: (
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    ),
    Digest.SHA1: "a9993e364706816aba3e25717850c26c9cd0d89d",
}
for algorithm, expected in answers.items():
    if not crypto.digest_size(algorithm) or not crypto.hash_size(algorithm):
        raise NotImplementedError(f"Enable both forms of {algorithm.name}")
    if crypto.digest(algorithm, b"abc").hex() != expected:
        raise ValueError(f"{algorithm.name} one-shot mismatch")
    with crypto.hash(algorithm) as sha:
        check_stream(sha, algorithm.name, expected)

for variant in (Blake2Algorithm.BLAKE2S, Blake2Algorithm.BLAKE2B):
    if not crypto.blake2_workspace_size(variant):
        raise NotImplementedError(f"Enable {variant.name}")

with crypto.blake2s(digest_size=32) as blake:
    check_stream(blake, "BLAKE2s-256",
                 "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
with crypto.blake2s(digest_size=16) as blake:
    check_stream(blake, "BLAKE2s-128", "aa4938119b1dc7b87cbad0ffd200d0ae")
with crypto.blake2b(digest_size=32, key=b"key") as blake:
    check_stream(blake, "Keyed BLAKE2b-256",
                 "0330531d097355a3f72e80d55c1245ccf79f1704431c6e3887938320442c23c0")
```

Each byte prints as two hexadecimal digits. The SHA-256 line has 64
digits and the SHA-512 line has 128. For a file, open it with `"rb"`
and call `update(chunk)` for each nonempty read. Binary mode preserves
the file's original line endings.

## Choose the algorithm and output length

The 20-byte SHA-1 case covers legacy data. Use SHA-256 or another
SHA-2 variant for new checks. The three ASCII bytes `key` make the
keyed test reproducible. Keep real authentication keys secret.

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
