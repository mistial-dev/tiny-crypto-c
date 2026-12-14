<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# AES key wrap in Python

Use `Crypto.wrap_key` to protect a content key for storage under a separate
key-encryption key (KEK). `Crypto.unwrap_key` checks the integrity of the
stored bytes before returning the original key. Choose the wrapping format
required by the file format or protocol.

## Build the Python client and native library

From the repository root, activate a Python 3.9+ virtual environment.
This build enables wrapping and unwrapping with a 128-bit KEK.

```sh
python -m pip install ./bindings/python
cmake -S . -B build-kw -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_ENABLE_AES=ON -DTINY_CRYPTO_AES_ENABLE_KW=ON \
  -DTINY_CRYPTO_AES_KEY_BITS=128
cmake --build build-kw --config Release
export LIB="$PWD/build-kw/libtiny-crypto-c-ffi.so"
```

On macOS, use `libtiny-crypto-c-ffi.dylib`. On Windows, pass the absolute
path to the Release DLL as the script's first argument. Use a trusted build
that matches the Python interpreter's architecture.

## Store and recover a 32-byte content key

Save this script as `store.py` and run `python store.py "$LIB"`.
It creates two independent random keys. Only the 40-byte wrapped value goes
to disk. The temporary directory lasts for one run.

```python
import secrets
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from tiny_crypto import Crypto, KeyWrap

crypto = Crypto(sys.argv[1])


def store(path, kek, content_key):
    if len(content_key) != 32:
        raise ValueError("Expected a 32-byte content key")
    wrapped = crypto.wrap_key(KeyWrap.KW, kek, content_key)
    with path.open("xb") as record:
        record.write(wrapped)


def recover(path, kek):
    with path.open("rb") as record:
        wrapped = record.read(41)
    if len(wrapped) != 40:
        raise ValueError("Invalid key record")
    return crypto.unwrap_key(KeyWrap.KW, kek, wrapped)


kek = secrets.token_bytes(16)
content_key = secrets.token_bytes(32)
with TemporaryDirectory() as directory:
    path = Path(directory) / "content.kw"
    store(path, kek, content_key)
    recovered = recover(path, kek)
    if not secrets.compare_digest(recovered, content_key):
        raise RuntimeError("Recovered key mismatch")
    print("Recovered the 32-byte key")
```

The extra byte in `read(41)` detects trailing data without loading an
arbitrarily large file. Opening with `"xb"` protects an existing key record
from accidental replacement.

For persistent storage, retrieve the same KEK from a trusted key store when
reading the record. Losing the KEK also loses access to the content key.
Keep the KEK separate from the record. If a record carries metadata such as
a key identifier or purpose, authenticate that association separately.

## Choose KW or KWP

In the table, `n` counts the bytes in the content key before wrapping.

| Python mode              | Key data                                          | Wrapped length           |
| ------------------------ | ------------------------------------------------- | ------------------------ |
| `KeyWrap.KW` (RFC 3394)  | At least 16 bytes in multiples of 8               | `n + 8`                  |
| `KeyWrap.KWP` (RFC 5649) | Any nonempty byte string within the length limits | `8 * ((n + 7) // 8) + 8` |

Both modes wrap a 32-byte key into 40 bytes. They use different integrity
values, so length alone cannot identify the mode. Select it from trusted
configuration before calling `unwrap_key`. Reject a failed unwrap without
trying another mode.

KWP records the original length and verifies the padding. A 13-byte key
produces a 24-byte record. The native working area holds 16 bytes during
unwrap and Python returns exactly 13. A key of 1 to 8 bytes produces the
shortest KWP record, 16 bytes.

## Select KEK widths

The KEK length determines the AES variant. The example wraps 32 bytes with
AES-128 because its KEK is 16 bytes. AES-192 and AES-256 take 24-byte and
32-byte KEKs respectively. Enable the corresponding widths for each
operation the application needs.

| Mode | Wrap setting                      | Unwrap setting                      |
| ---- | --------------------------------- | ----------------------------------- |
| KW   | `TINY_CRYPTO_AES_KW_WRAP_WIDTHS`  | `TINY_CRYPTO_AES_KW_UNWRAP_WIDTHS`  |
| KWP  | `TINY_CRYPTO_AES_KWP_WRAP_WIDTHS` | `TINY_CRYPTO_AES_KWP_UNWRAP_WIDTHS` |

The default `configured` follows `TINY_CRYPTO_AES_DYNAMIC_WIDTHS` for dynamic
AES and `TINY_CRYPTO_AES_KEY_BITS` for fixed AES. See [configuration](/configuration/)
for explicit combinations. A reader can enable only unwrapping by selecting
`none` for both wrap settings.

## Input types and buffer ownership

Pass a `KeyWrap` enum and two immutable `bytes` objects. Each method allocates
its own output, so callers can reuse the input objects without arranging
overlap or reserving space for padding. The native in-place layouts described
in the [C guide](/c/aes-kw/) require caller-owned writable storage.

The binding clears the temporary output after copying a successful result
and on failure. The returned Python `bytes` belong to the caller and remain
immutable. Deleting a variable gives no guarantee that Python erased the
underlying key bytes. Keep plaintext keys out of logs and exception messages.

## Handle rejection

| Exception             | What to check                                                                                                |
| --------------------- | ------------------------------------------------------------------------------------------------------------ |
| `TypeError`           | Use `KeyWrap.KW` or `KeyWrap.KWP` and `bytes` for both inputs.                                               |
| `NotImplementedError` | Check that the loaded build supports this operation and KEK width.                                           |
| `ValueError`          | Check record length, mode and integrity. A wrong KEK of the correct width also fails integrity verification. |
| `RuntimeError`        | The native operation failed. Stop processing the record.                                                     |

Use a recovered key only after `unwrap_key` returns successfully. Give
untrusted callers a single rejection result for malformed or unauthenticated
records. Track failed attempts per KEK and enforce the application's retry
limit as described in SP 800-38F Appendix A.3.

## Check known answers and altered records

Save this second program as `check.py` and run `python check.py "$LIB"`.
The KW case uses the public test keys and result from RFC 3394 section 4.1.
The KWP case uses the first 13 bytes of that test key. Each check compares
the entire record, verifies the recovered bytes and modifies one bit to
exercise the rejection path.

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

The expected output is `KW rejected the modified wrap` followed by
`KWP rejected the modified wrap`. The Python binding suite also exercises
the Wycheproof vectors and KWP lengths on either side of 8-byte boundaries
in `tests/ffi/smoke.py`.
