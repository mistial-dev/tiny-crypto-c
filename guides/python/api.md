<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Load Tiny-Crypto-Python and check native support

The `tiny_crypto` module exposes the Python API. Your native build determines
which operations are available. Load one `Crypto` object and reuse it across
calls. When it opens the library, it checks the binary interface version
(ABI 3) and the layout of the temporary storage used by native operations.

## Build the full profile

Use Python 3.9 or later. From the repository root in a virtual environment, run

```sh
python -m pip install ./bindings/python
cmake -S . -B build-ffi-full -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_COUNTER_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_FEEDBACK_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_PIPELINE_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_TARGET=full -DTINY_CRYPTO_AES_ENABLE_KW=ON -DTINY_CRYPTO_TLV_ENCODE_PROFILES=all-enabled
cmake --build build-ffi-full --config Release
export LIB="$PWD/build-ffi-full/libtiny-crypto-c-ffi.so"
```

On macOS, set `LIB` to the `.dylib` file. On Windows, pass the absolute path
of the Release DLL as the script's first argument. Choose a trusted build
for your interpreter's architecture.

## Verify the installation

Save this as `api.py` and run `python api.py "$LIB"`.

```python
import sys
from tiny_crypto import Crypto, Digest

crypto = Crypto(sys.argv[1])
if crypto.hash_size(Digest.SHA256) != 32:
    raise RuntimeError("SHA-256 streaming unavailable")
print(crypto.digest(Digest.SHA256, b"abc").hex())
```

## Read the result

The expected SHA-256 digest is
`ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.
`hash_size` probes streaming support. The final line calls the one-shot API.
Smaller builds can expose those operations independently.

Pass immutable `bytes` to the digest methods. `TypeError` indicates an
incorrect Python type. `NotImplementedError` means the loaded library lacks
the requested operation. See [streaming hashes](/python/examples/) for a
file example and [installation](/python/#install) for a smaller build.
