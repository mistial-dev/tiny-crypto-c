<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# tiny-crypto-c

[![CI](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml)
[![License: GPL v2+](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)
[![CLA assistant](https://cla-assistant.io/readme/badge/mistial-dev/tiny-crypto-c)](https://cla-assistant.io/mistial-dev/tiny-crypto-c)

tiny-crypto-c is a heap-free cryptography library for C99, with C++11 wrappers and a `no_std`
Rust API. Protect packets and stored records, authenticate messages, or verify signed firmware
with a build that includes only the operations your application selects. You supply the buffers
and workspaces, so you can size them alongside the rest of your firmware.

| I need to…                                                | Start with                                                                                            |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| Encrypt and authenticate packets or stored records        | [AES-GCM or AES-CCM](docs/api.md#authenticated-encryption)                                            |
| Verify a firmware signature with a provisioned public key | [ECDSA](docs/ec.md) or [RSA](docs/rsa.md) verification. Key generation is a separate build option.    |
| Authenticate messages or derive keys                      | [HMAC and key derivation](docs/api.md#hashes-and-key-derivation), [AES-CMAC](docs/api.md#tag-lengths) |

[Start in C](#quick-start-in-c) · [Start in Rust](docs/rust.md) · [Measure flash and RAM](docs/benchmarks.md)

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

Use `find_package(tiny-crypto-c CONFIG REQUIRED)` if you've installed the library separately.
[CMake installation](docs/building.md#installing) · [Arduino and direct-source builds](docs/building.md#direct-source-builds)

## Fit the build to your application

**C and C++.** Select operations with CMake switches, then choose the `micro`, `mini`, or
`desktop` resource profile to tune settings such as the AES S-box implementation.
[Minimal C build](docs/configuration.md#minimal-build) · [C++ wrappers](docs/cpp.md)

**Rust.** Cargo features start empty. Pick `aes128-block-encrypt` for a protocol that calls only
the AES-128 block primitive, or choose your protocol's authenticated mode to protect a message.
[Cargo features and examples](docs/rust.md) · [Pico and Pico 2 builds](docs/rust-testing.md#run-aes-128-on-pico-or-pico-2)

The Arduino Uno and Pico 2 benchmarks report linked flash and static RAM by operation. Use
those figures to compare configurations and measure stack use with your own firmware.
[Embedded benchmarks](docs/benchmarks.md) · [Workspaces and limits](docs/api.md#workspaces-and-limits)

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

- **API and platforms.** [C API](docs/api.md), [C++ wrappers](docs/cpp.md), [Rust](docs/rust.md),
  [shared C ABI and .NET, Python, and Rust interop](docs/ffi.md), [ESP32-P4](docs/esp32-p4.md),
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
- **Smart cards.** [Application targets](docs/targets.md), [credential reader](docs/credential-reader.md),
  [card check](docs/piv-card-check.md), [APDUs](docs/apdu.md), [PIV commands](docs/piv-card.md),
  [secure messaging](docs/piv-sm.md), [GlobalPlatform secure channel](docs/scp.md),
  [OSDP Secure Channel](docs/osdp-sc.md), [PIV CVCs](docs/piv-cvc.md), [FASC-N](docs/fascn.md),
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
