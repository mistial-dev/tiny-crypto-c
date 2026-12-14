<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive keys with HKDF in Python

A client and server share a secret and need a separate key for each direction.
HKDF extracts a pseudorandom key (PRK) from the salt and the shared secret.
Each side expands that PRK twice, using a different label for each direction.
The client’s sending key then matches the server’s receiving key.

## Check the inputs and output

Use the [full Python build](/python/api/). Save this program as `hkdf.py`
and run `python hkdf.py "$LIB"`. It checks the SHA-256 result from
[RFC 5869 Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1).
It reuses those same inputs with four other hash functions, including
SHA-1 for legacy protocols. Each line prints 42 bytes of output key
material in hex. These test inputs are public. Keep real keys out of logs.

```python
import sys
from tiny_crypto import Crypto, Digest, HkdfOperation

crypto = Crypto(sys.argv[1])
salt = bytes(range(13))
ikm = b"\x0b" * 22
parts = (ikm[:7], ikm[7:])
info = bytes(range(0xf0, 0xfa))


def check_sha256(prk, output):
    if prk.hex() != "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5":
        raise ValueError("RFC 5869 extraction failed")
    if output != bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c"
        "5db02d56ecc4c5bf34007208d5b887185865"
    ):
        raise ValueError("RFC 5869 expansion failed")

    client = crypto.hkdf_expand(Digest.SHA256, prk, b"example v1 client to server", 32)
    server = crypto.hkdf_expand(Digest.SHA256, prk, b"example v1 server to client", 32)
    if client == server:
        raise ValueError("Identical directional keys")
    try:
        crypto.hkdf_expand(Digest.SHA256, prk, info, 0)
    except ValueError:
        pass
    else:
        raise RuntimeError("Accepted a zero-length output")


def check(algorithm):
    size = crypto.hkdf_size(algorithm, HkdfOperation.EXTRACT)
    if not size or any(crypto.hkdf_size(algorithm, op) != size for op in HkdfOperation):
        raise NotImplementedError(f"Enable all HKDF operations for {algorithm.name}")

    output = crypto.hkdf_derive(algorithm, salt, ikm, info, 42)
    prk = crypto.hkdf_extract(algorithm, salt, ikm)
    if len(prk) != size or crypto.hkdf_extract_parts(algorithm, salt, parts) != prk:
        raise ValueError("Unexpected multipart extraction")
    if crypto.hkdf_expand(algorithm, prk, info, 42) != output:
        raise ValueError("Separate extraction and expansion differ from derive")
    if crypto.hkdf_derive_parts(algorithm, salt, parts, info, 42) != output:
        raise ValueError("Unexpected multipart derivation")
    if algorithm == Digest.SHA256:
        check_sha256(prk, output)
    print(algorithm.name.lower(), output.hex())


for digest in (Digest.SHA1, Digest.SHA224, Digest.SHA256, Digest.SHA384, Digest.SHA512):
    check(digest)
```

## Choose the right call

Use `hkdf_derive` for a single key. The native call clears the intermediate
PRK after expansion. If your protocol calls for multiple keys, extract
once and expand separately with the exact `info` bytes assigned to each
purpose. Both peers must use the same label for each direction. Changing
only the length gives a prefix of the longer output.

`hkdf_extract_parts` and `hkdf_derive_parts` read up to 128 byte strings
in order. They insert no separators. The example splits one input at
byte seven to check this property. When a protocol supplies two separate
components, pass them directly as a tuple in the specified order.

## Size the result and handle errors

`hkdf_size` reports the digest size for each operation, or zero when
unavailable. Enable HMAC, HKDF and the selected SHA family. Disabled
operations raise `NotImplementedError`. Use immutable `bytes` for each
input. Mutable buffers raise `TypeError`. An empty salt selects the RFC
default.

Expansion needs a PRK at least one digest long. Request between one byte
and 255 digest lengths (8,160 bytes for SHA-256). An invalid length raises
`ValueError`. Python returns immutable bytes, including the PRK from
`hkdf_extract`. Keep these values in a short-lived scope because Python
cannot reliably erase them in place.
