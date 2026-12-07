<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# tiny-crypto-c

[![CI](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml)
[![License: GPL v2+](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)
[![CLA assistant](https://cla-assistant.io/readme/badge/mistial-dev/tiny-crypto-c)](https://cla-assistant.io/mistial-dev/tiny-crypto-c)

tiny-crypto-c is a heap-free C99 library for embedded cryptography. Enable the algorithms and
operations your application uses and link them as a static library. The library also provides
freestanding C++11 wrappers, a `no_std` Rust crate, and readers and validators for smart-card
credentials.

Use AES for encryption and authentication, SHA and HMAC for digests and message authentication,
and ECC or RSA for public-key operations. The library also includes key derivation, deterministic
random bit generators, and legacy DES and TDEA for existing protocols.

Your application supplies the buffers and workspaces. Parsed fields borrow the original encoded
bytes, so keep those bytes available while you use the result.

## Quick start in C

Build the default library from a checkout with CMake 3.24 or newer and a C compiler. This build
enables AES-128 CTR and SHA-256.

```sh
cmake -S . -B build-quick -DTINY_CRYPTO_BUILD_TESTS=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build build-quick --parallel
```

Save this program as `sha256-demo.c` to hash `abc` and print the digest.

```c
#include <stdio.h>
#include <tiny_crypto/tiny_crypto.h>

int main(void)
{
  static const uint8_t message[] = "abc";
  uint8_t digest[TC_SHA256_DIGESTLEN];

  if (TC_SHA256_digest((TC_bytes){message, sizeof message - 1}, digest) != TC_OK)
    return 1;

  for (size_t i = 0; i < sizeof digest; ++i)
    printf("%02x", (unsigned)digest[i]);
  putchar('\n');
  return 0;
}
```

With a Unix-style toolchain and a single-config CMake build, compile and run the example.

```sh
cc -std=c99 -I src sha256-demo.c build-quick/libtiny-crypto-c.a -o build-quick/sha256-demo
./build-quick/sha256-demo
```

Expected output is `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.

For CMake projects on any supported host, add the checkout as a subdirectory and link its target.

```cmake
add_subdirectory(path/to/tiny-crypto-c)
target_link_libraries(firmware PRIVATE tiny-crypto-c::tiny-crypto-c)
```

The build guide covers installation, Arduino, and direct-source builds. [Building and integrating](docs/building.md)

## Use Rust

Add `tiny-crypto-rust` from a sibling checkout and enable `sha256` to run the
example below. Cargo needs Rust 1.85 or newer, CMake 3.24 or newer, a C compiler,
and libclang.

```toml
[dependencies]
tiny-crypto-rust = { path = "../tiny-crypto-c/bindings/rust/safe", default-features = false, features = ["sha256"] }
```

```rust
use tiny_crypto_rust::hash::Sha256;

fn main() -> Result<(), tiny_crypto_rust::Error> {
    let digest = Sha256::digest(b"abc")?;
    assert_eq!(digest[..4], [0xba, 0x78, 0x16, 0xbf]);
    Ok(())
}
```

Use Cargo features for a library dependency or a manifest to set the limits for
the whole application. [Configure a Rust build](docs/rust.md#select-an-application-profile)

Build and flash the AES-128 example for Pico or Pico 2.
[Pico instructions](docs/rust-testing.md#run-aes-128-on-pico-or-pico-2)

## Fit the build to your application

Enable individual operations to control flash and RAM use. For example, a Rust build with
`aes128-block-encrypt` includes AES-128 block encryption. Enable an authenticated mode such as
GCM if your protocol needs message protection, and follow its nonce and tag requirements.
[Authenticated encryption](docs/api.md#authenticated-encryption)

The C build separates application targets from the `micro`, `mini`, and `desktop` resource
profiles, which tune memory and speed. The configuration guide lists switches for individual
operations and options such as the AES S-box implementation.
[Application targets](docs/targets.md) · [Configuration](docs/configuration.md)

Size caller-owned workspaces for the operations you use. The benchmark guide reports flash and
static RAM for Arduino Uno and Raspberry Pi Pico 2. The API guide explains work budgets for
operations such as parsing certificates. [Benchmarks](docs/benchmarks.md) ·
[Workspaces and limits](docs/api.md#workspaces-and-limits)

## Integrate a credential reader

Select the CMake `TINY_CRYPTO_TARGET` for your application.

| Application         | Target value                                                                      |
| ------------------- | --------------------------------------------------------------------------------- |
| DESFire application | `desfire` for AES and TDEA modes, chained CMAC, AN10922, and CRCs                 |
| PIV reader          | `piv` for PIV commands, secure messaging, certificate validation, and card checks |
| TWIC reader         | `twic` for the PIV features plus TWIC Legacy and NEXGEN                           |
| ePassport reader    | `mrtd` for Doc 9303 cryptographic primitives, LDS, and EAC CVC parsing            |

Choose the card profile and supply your APDU transport and trust sources. The C reader example
shows how to collect the card objects, validate the credential, and select the checks your
application requires before accepting it. [Credential reader](docs/credential-reader.md) ·
[Card check](docs/piv-card-check.md)

## Link from a host application

Enable the optional shared library to call SHA digests and ECDSA verification through a
versioned C ABI. The interop examples show calls from .NET, Python, and Rust.
[FFI guide](docs/ffi.md)

## Test and review a build

With Make, CMake 3.24 or newer, CTest, Python 3, and a C/C++ toolchain, run the
quick host suite from a checkout.

```sh
make test
```

The test guide covers extended suites and optional card hardware tests. The verification guide
lists the test vectors, captured fixtures, sanitizers, and fuzz targets.
[Testing](docs/testing.md) · [Verification](docs/verification.md)

## Documentation

- **API and platforms.** [C API](docs/api.md), [C++ wrappers](docs/cpp.md), [ESP32-P4](docs/esp32-p4.md),
  and [migrating from 1.x](docs/migration-2.0.md).
- **Cryptography.** [Block modes](docs/api.md#block-cipher-modes),
  [DES and TDEA](docs/api.md#des-and-tdea), [DES MACs](docs/api.md#des-message-authentication),
  [chained CMAC](docs/api.md#chained-cmac), [AES key wrap](docs/aes-kw.md),
  [hashes and KDFs](docs/api.md#hashes-and-key-derivation), [HKDF](docs/hkdf.md),
  [AN10922](docs/an10922.md), [MD5](docs/md5.md), [DRBGs](docs/drbg.md),
  [elliptic curves](docs/ec.md), and [RSA](docs/rsa.md).
- **Parsing.** [TLV](docs/tlv.md), [DER](docs/der.md), [GZIP](docs/gzip.md), and [CRC](docs/crc.md).
- **Certificates and signed data.** [Native signatures](docs/x509-crypto.md),
  [X.509 paths](docs/x509-path.md), [certificate stores](docs/x509-store.md),
  [trust anchors](docs/x509-trust-anchors.md), [CRL parsing](docs/x509-crl.md),
  [revocation](docs/x509-revocation.md), [OCSP](docs/x509-ocsp.md), [CMS](docs/cms.md),
  and [validation contexts](docs/validation.md).
- **Smart cards.** [APDUs](docs/apdu.md), [PIV commands](docs/piv-card.md),
  [secure messaging](docs/piv-sm.md), [PIV CVCs](docs/piv-cvc.md), [FASC-N](docs/fascn.md),
  [PIV and TWIC validation](docs/credential-validation.md), [TWIC canceled card lists](docs/twic-ccl.md),
  [TWIC barcodes](docs/twic-barcode.md), and [LDS security objects](docs/lds.md).

## Versioning

Releases follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). The C API
comprises the installed headers, documented behavior and status values, build options, and the
installed CMake target. The Rust crate has its own Cargo version. Rebuild the library with the
application toolchain when upgrading. Callers upgrading from 1.x follow
[Migrating to 2.0](docs/migration-2.0.md).

## License

Project code is licensed under [GPL-2.0-or-later](LICENSE), with an additional permission to link
substantially unmodified Espressif ESP-IDF libraries, including by static linking (see the top of
[LICENSE](LICENSE)). Unicode normalization tables use the
[Unicode License v3](LICENSES/Unicode-3.0.txt). Bundled test suites and corpora retain their own
licenses under `tests/` and `LICENSES/` and are excluded from installed packages and embedded
builds.

For alternate licensing terms, email [licensing@mistial.dev](mailto:licensing@mistial.dev).
