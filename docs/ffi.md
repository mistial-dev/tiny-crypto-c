<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Calling tiny-crypto-c from .NET, Python, or Rust

ABI version 1 exposes one-shot SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 digests, and ECDSA
verification on P-192, P-256 and P-384. Each operation follows the native build's feature choices.
SHA digests are available through the ABI when their public one-shot forms are enabled.
Use the standalone header as the ABI reference. [C header](../ffi/tiny_crypto/ffi.h)

## Build and install

This host build enables SHA-256 and EC use with key generation compiled out.

```sh
cmake -S . -B build-ffi -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_ENABLE_SHA256=ON \
  -DTINY_CRYPTO_ENABLE_EC=ON -DTINY_CRYPTO_EC_ENABLE_KEYGEN=OFF
cmake --build build-ffi --config Release
cmake --install build-ffi --config Release --prefix build-ffi/install
```

The install adds `tiny_crypto/ffi.h` and the native shared library. Look for
`libtiny-crypto-c-ffi.so` on Linux, `libtiny-crypto-c-ffi.dylib` on macOS, or
`tiny-crypto-c-ffi.dll` and its linker import library on Windows. Load a library built for the
process architecture. The host shared library is opt-in. Firmware builds use the native C API.

## Call the ABI

Check that `TC_FFI_abi_version` returns 1 before making other calls. Use the C calling
convention, signed 32-bit results, unsigned 32-bit identifiers, and native-width `size_t`
lengths. Lay out `TC_FFI_workspace` as a C struct and pass its size and the offset of
`capacity` to `TC_FFI_workspace_layout_matches`. A result of zero means the layouts differ.

Query `TC_FFI_digest_size` before allocating the digest buffer. A zero result means the
algorithm is unavailable. Pass input as bytes and a length. A null input pointer is valid
with zero length. The output may overlap the input, and errors leave the output unchanged.

ECDSA verification takes a precomputed digest, a SEC 1 uncompressed public key, and a
fixed-width signature made by concatenating the big-endian `r` and `s` values. Query
`TC_FFI_ecdsa_workspace_size` and `TC_FFI_ecdsa_workspace_alignment` for the selected curve.
If either returns zero, verification is unavailable. Allocate at least the requested size
at the requested alignment and keep the scratch buffer separate from the inputs and the
workspace descriptor. Keep all buffers valid until the call returns. The library clears
the scratch it uses after the arithmetic, and the caller frees its own storage.

Both operations return `TC_FFI_OK` on success. `TC_FFI_UNSUPPORTED` means the requested
algorithm is unavailable. `TC_FFI_LIMIT` means the output or workspace is too small.
`TC_FFI_ARGUMENT` means a buffer argument is invalid. ECDSA returns `TC_FFI_INVALID` for an
invalid signature or malformed key. `TC_FFI_ERROR` reports other native failures.

## Interop examples

The smoke clients check version and layout, hash a known message, verify a P-256 signature,
and check rejected calls. Run all three against the install above with Python 3, a Rust
toolchain, and the .NET 8 SDK available.

```sh
python3 tests/ffi/smoke.py --prefix build-ffi/install --mode enabled
```

Repeat the smoke test with digest and ECDSA verification disabled. This build
keeps EC key generation enabled and checks that the installed ABI reports the
disabled operations as unavailable.

```sh
cmake -S . -B build-ffi-disabled -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_ENABLE_AES=OFF -DTINY_CRYPTO_ENABLE_SHA256=OFF \
  -DTINY_CRYPTO_ENABLE_EC=ON -DTINY_CRYPTO_EC_ENABLE_KEYGEN=ON -DTINY_CRYPTO_EC_ENABLE_USE=OFF
cmake --build build-ffi-disabled --config Release
cmake --install build-ffi-disabled --config Release --prefix build-ffi-disabled/install
python3 tests/ffi/smoke.py --prefix build-ffi-disabled/install --mode disabled
```

[Python ctypes](../tests/ffi/smoke.py) · [.NET LibraryImport](../tests/ffi/dotnet/Program.cs) ·
[Rust extern C](../tests/ffi/smoke.rs)
