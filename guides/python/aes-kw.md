<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# AES key wrap in Python

Call `crypto.wrap_key(KeyWrap.KW, kek, key)` to wrap a key. Use the same mode
and key-encryption key to recover it. A failed integrity check raises `ValueError`.

## Wrap and verify

Follow the [Python installation steps](/python/#install) and add
`-DTINY_CRYPTO_AES_ENABLE_KW=ON` to the CMake configuration. Save this
as `wrap.py` and run `python wrap.py /absolute/path/to/libtiny-crypto-c-ffi.so`
with the trusted library for your system. The KW example uses the public test keys
from RFC 3394 section 4.1. KWP wraps the first 13 bytes of the same key data.

```python
import sys
from tiny_crypto import Crypto, KeyWrap

crypto = Crypto(sys.argv[1])
kek = bytes(range(16))
key = bytes.fromhex("00112233445566778899aabbccddeeff")

for mode, data, expected in [
    (KeyWrap.KW, key, "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"),
    (KeyWrap.KWP, key[:13], "4d599cbe3abe0c9f59b94077c77d3d8b0c862be0f7eb093a"),
]:
    wrapped = crypto.wrap_key(mode, kek, data)
    if wrapped != bytes.fromhex(expected) or crypto.unwrap_key(mode, kek, wrapped) != data:
        raise RuntimeError(f"{mode.name} known answer failed")

    modified = bytes([wrapped[0] ^ 1]) + wrapped[1:]
    try:
        crypto.unwrap_key(mode, kek, modified)
    except ValueError:
        print(f"{mode.name} rejected the modified wrap")
    else:
        raise RuntimeError(f"{mode.name} accepted a modified wrap")
```

KWP accepts nonempty key data and returns the original bytes without padding.
Python owns the immutable `bytes` returned by both methods.
