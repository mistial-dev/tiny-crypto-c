<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# tiny-crypto-c

[![CI](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml)
[![License: GPL v2+](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)
[![CLA assistant](https://cla-assistant.io/readme/badge/mistial-dev/tiny-crypto-c)](https://cla-assistant.io/mistial-dev/tiny-crypto-c)

tiny-crypto-c is a heap-free C99 library for embedded cryptography and smart-card credential
validation. It builds as a static library and includes freestanding C++11 wrappers. You provide
the buffers and workspaces. Parsers borrow slices of your input, so keep those bytes available
while you use the parsed result.

## Build and run the tests

From a checkout with CMake 3.24 or newer, Make, Python 3, and a C/C++ toolchain, run the quick
host suite.

```sh
make test
```

The default library enables AES-128 CTR and SHA-256. Save this program as `sha256-demo.c` to hash
`abc` and print the digest. Use a MAC when the receiver needs to authenticate a message.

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

```sh
cc -std=c99 -I src sha256-demo.c build/libtiny-crypto-c.a -o build/sha256-demo
./build/sha256-demo
```

To link the library from an existing CMake project, add the checkout as a subdirectory.

```cmake
add_subdirectory(path/to/tiny-crypto-c)
target_link_libraries(firmware PRIVATE tiny-crypto-c::tiny-crypto-c)
```

The build guide covers installation, Arduino, and direct-source builds.
[Building and integrating](docs/building.md)

For .NET, Python, or Rust, the optional host shared library exposes hashing and ECDSA
verification through a versioned C ABI. [FFI guide](docs/ffi.md)

## Use Rust

The Rust crate is `no_std` and heap-free. Enable the algorithms your application uses. For
example, add SHA-256 from a sibling checkout:

```toml
[dependencies]
tiny-crypto-rust = { path = "../tiny-crypto-c/bindings/rust/safe", features = ["sha256"] }
```

Call `tiny_crypto_rust::hash::Sha256::digest(message)?` to get a 32-byte digest.
The build guide lists the other features, toolchain setup, and examples for RP2040 and
RP2350. [Rust build guide](docs/rust.md)

## Choose a build for your application

Set the application target before adding the subdirectory, or pass it on the CMake command line.
Pick the `micro`, `mini`, or `desktop` resource profile separately to tune memory and speed.

| If you are building…             | Start with…                                                                       |
| -------------------------------- | --------------------------------------------------------------------------------- |
| A DESFire application            | `desfire` for AES and TDEA modes, chained CMAC, AN10922, and CRCs                 |
| A PIV reader                     | `piv` for PIV commands, secure messaging, certificate validation, and card checks |
| A TWIC reader                    | `twic` for the PIV features plus TWIC Legacy and NEXGEN                           |
| An ePassport reader              | `mrtd` for Doc 9303 cryptographic primitives, LDS, and EAC CVC parsing            |
| A custom protocol or data format | Individual feature switches, or `full` to explore the library                     |

The target guide lists the exact feature sets and legacy algorithms. The configuration guide
covers individual switches, including authenticated encryption and the available AES S-box
implementations. [Application targets](docs/targets.md) · [Configuration](docs/configuration.md)

## Plan an integration

- **Protect a message.** Enable the authenticated mode and follow its nonce and tag requirements.
  Check every result before consuming the output.
  [Authenticated encryption](docs/api.md#authenticated-encryption)
- **Read or validate a credential.** Choose the card profile explicitly, provide the APDU transport
  and trust sources, then select the report checks your application requires. The reader example
  shows the flow from the card inventory to the acceptance decision.
  [Credential reader](docs/credential-reader.md) ·
  [Card check](docs/piv-card-check.md)
- **Budget flash, RAM, and work.** Size caller-owned workspaces for the operations you enable.
  Review published flash and static RAM measurements for Arduino Uno and Raspberry Pi Pico 2
  alongside the work limits for certificate and object parsing. [Benchmarks](docs/benchmarks.md) ·
  [Workspaces and limits](docs/api.md#workspaces-and-limits)
- **Review the evidence.** The verification guide names the test vectors, captured fixtures,
  sanitizer jobs, and fuzz targets. Use the test guide to run the checks for your build.
  [Verification](docs/verification.md) · [Testing](docs/testing.md)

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

Releases follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). The public API
comprises the installed headers, documented behavior and status values, build options and the
installed CMake target. Rebuild the library with the application toolchain when upgrading. Callers
upgrading from 1.x follow [Migrating to 2.0](docs/migration-2.0.md).

## License

Project code is licensed under [GPL-2.0-or-later](LICENSE), with an additional permission to link
substantially unmodified Espressif ESP-IDF libraries, including by static linking (see the top of
[LICENSE](LICENSE)). Unicode normalization tables use the
[Unicode License v3](LICENSES/Unicode-3.0.txt). Bundled test suites and corpora retain their own
licenses under `tests/` and `LICENSES/` and are excluded from installed packages and embedded
builds.

For alternate licensing terms, email [licensing@mistial.dev](mailto:licensing@mistial.dev).
