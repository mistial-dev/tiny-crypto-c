<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Tiny-Crypto · A full crypto library that builds tiny programs

[![CI](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml)
[![License: GPL v2+](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)
[![CLA assistant](https://cla-assistant.io/readme/badge/mistial-dev/tiny-crypto-c)](https://cla-assistant.io/mistial-dev/tiny-crypto-c)

Tiny-Crypto covers a lot: authenticated encryption, hashes, key derivation, RSA and elliptic curves,
X.509 path validation with revocation, CMS, and the protocols that PIV, TWIC, DESFire and
GlobalPlatform cards use. Your program carries only the parts it calls. You pick the operations at
build time, the linker drops everything else, and nothing in the C library allocates memory.

These are linked programs for a Raspberry Pi Pico 2 (RP2350), startup code included:

| Program                                               |     Flash |
| ----------------------------------------------------- | --------: |
| Empty program                                         | 100 bytes |
| SHA-256                                               |   1.7 KiB |
| AES-128-GCM                                           |   3.2 KiB |
| Verify an ECDSA P-256 signature                       |   4.2 KiB |
| Verify an RSA-2048 signature                          |   5.5 KiB |
| Validate an X.509 chain with P-256 keys, ASCII names  |  49.2 KiB |
| Read a PIV card, validate it and check for revocation | 192.1 KiB |

The PIV program is linked with a placeholder card reader and trust store to measure its size. The
others also run and check their results in an emulator.

[Embedded sizes](docs/embedded-sizes.md) has 19 programs with their RAM and stack use, the same set
on the Flipper Zero's STM32WB55, and the command that measures them. For an 8-bit AVR, see the
[benchmarks](docs/benchmarks.md).

The same C99 code runs on a desktop. Python, .NET and Rust call it too, so a server can apply the
checks a card reader applies.

## Choose a language

| Library                                                               | Language      | Packages                                                                                                                                                           | How you use it                                                                                      |
| --------------------------------------------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| [Tiny-Crypto-C](https://tiny-crypto.mistial.dev/c/)                   | C99 and C++11 | [PlatformIO](https://registry.platformio.org/libraries/mistial/tiny-crypto-c) · [Flipper source](https://github.com/mistial-dev/tiny-crypto-c/tree/flipper-v4.0.0) | Select firmware features at compile time and budget [flash, RAM and stack](docs/benchmarks.md).     |
| [Tiny-Crypto-Rust](https://tiny-crypto.mistial.dev/rust/)             | Rust          | crates.io · [Safe API](https://crates.io/crates/tiny-crypto-rust) · [Raw bindings](https://crates.io/crates/tiny-crypto-c-sys)                                     | Choose operations with Cargo features and use the safe `no_std` API or raw bindings.                |
| [OpenPhysical.TinyCryptoNet](https://tiny-crypto.mistial.dev/dotnet/) | .NET 8 to 11  | [NuGet](https://www.nuget.org/packages/OpenPhysical.TinyCryptoNet)                                                                                                 | Pass spans to a managed assembly with no third-party managed dependencies.                          |
| [Tiny-Crypto-Python](https://tiny-crypto.mistial.dev/python/)         | Python 3.9+   | [PyPI](https://pypi.org/project/tiny-crypto-python/)                                                                                                               | Import `tiny_crypto` and load a matching native library to verify signatures or run card protocols. |

[Browse the library guide](https://tiny-crypto.mistial.dev/guide/) or check which
operations each client exposes through the [host ABI](docs/ffi.md).

## Features

- **Firmware that checks its own updates.** [Verify a signed image](docs/ec.md#verify-a-signed-image-in-c)
  against a P-256 key you provision, or check an [RSA signature](docs/rsa.md).
- **Devices that send protected messages.** Encrypt packets with
  [AES-GCM or AES-CCM](docs/api.md#authenticated-encryption), authenticate them with
  [HMAC](docs/api.md#hashes-and-key-derivation) or [AES-CMAC](docs/api.md#tag-lengths), and derive
  keys with [HKDF](docs/hkdf.md).
- **Smart card and door readers.** Exchange [APDUs](docs/apdu.md), open a
  [GlobalPlatform secure channel](docs/scp.md), and check
  [PIV and TWIC credentials](docs/credential-validation.md) and
  [TWIC canceled card lists](docs/twic-ccl.md). [OSDP Secure Channel](docs/osdp-sc.md) covers the
  link from the reader to the controller.
- **Offline certificate checks.** Read [CMS signed data](docs/cms.md), build
  [X.509 paths](docs/x509-path.md), and check [CRLs](docs/x509-revocation.md) or
  [OCSP responses](docs/x509-ocsp.md) against the trust anchors you supply.

It runs on [Arduino and PlatformIO](docs/building.md#platformio) boards,
[ESP-IDF](docs/esp32-p4.md), the [Pico SDK](docs/embedded-sizes.md#use-it-with-the-pico-sdk) and
[Flipper Zero](docs/flipper.md).

Projects that use Tiny-Crypto:

- [DFC core](https://github.com/cindersocket/dfc-core), a C library that reads and emulates DESFire
  cards
- [Seader](https://github.com/bettse/seader), a Flipper Zero app that reads HID iCLASS, DESFire and
  Seos credentials

## Supported Algorithms

| Operation                    | Algorithms and modes                              |
| ---------------------------- | ------------------------------------------------- |
| Authenticated encryption     | AES-GCM, AES-CCM, AES-EAX, AES-SIV                |
| Key wrap                     | AES-KW, AES-KWP                                   |
| Digests                      | SHA-1, SHA-2, BLAKE2b, BLAKE2s                    |
| Message authentication       | HMAC, AES-CMAC, KMAC256                           |
| Key derivation               | HKDF, PBKDF2, KBKDF, SSKDF                        |
| Random generation            | Hash_DRBG, HMAC_DRBG, CTR_DRBG                    |
| Signatures and key agreement | RSA PKCS #1 v1.5, RSA-PSS, ECDSA, ECDH            |
| Certificate and CMS checks   | The signatures above, plus Ed25519, Ed448, ML-DSA |
| Existing cards and data      | DES and TDEA, Blowfish decryption, NXP LRP, MD5   |

Defaults are strict. Certificate checks follow RFC 5280, and weak keys and SHA-1 signatures are
refused unless you set the named exception. The default build leaves out DES, MD5, Blowfish and LRP,
and verification with Ed25519, Ed448 and ML-DSA. The `full` profile adds ML-DSA.
The [configuration reference](docs/configuration.md) lists every option.

## Quick Start

Run the signed firmware example from a checkout with CMake 3.24+, Python 3 and a C/C++ toolchain.
It checks a known signature and rejects modified inputs.

```sh
cmake -S . -B build-demo -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_TESTS=ON
cmake --build build-demo --config Release --target test_signed_image_example --parallel 4
ctest --test-dir build-demo -C Release -R '^test_signed_image_example$' --no-tests=error --output-on-failure
```

For a microcontroller build, use [PlatformIO](docs/building.md#platformio) with the included
Arduino Uno projects. Each sketch prints its self-test result at 115200 baud on the board.

```sh
pio run -d examples/AESCTR
pio run -d examples/SHA256
```

## API Reference

The [library guide](docs/README.md) links the [API reference](docs/api.md),
[build instructions](docs/building.md), [configuration options](docs/configuration.md)
and [examples](docs/examples.md). For a card reader,
[choose a validation workflow](docs/README.md#choose-a-credential-workflow).

## Test coverage

The full native suite checks more than **116,000 NIST vector cases** and more than
**34,000 Wycheproof cases**. For example, AES-GCM tests cover 23,625 encryption
records and 23,625 decryption records from NIST. The credential tests include 421
certificate path cases from Limbo and BetterTLS, 55 ICAM card inventories and
32 recorded TWIC test cards.

The full build selects more than **2,800 C cases** across build configurations.
The C++ suite adds about 250 test cases. Rust runs more than **1,700 tests** with all
features and extended tests enabled. The installed Python client replays more than
**10,000** of the Wycheproof cases. Python, .NET and Rust also test the native
library under four build profiles each.

Run `make test` for quick feedback or `make test-full` for the full native suite
with OpenSSL comparisons. See [exact test counts by suite and algorithm](docs/verification.md#test-counts),
[host and hardware tests](docs/testing.md) and [Rust tests](docs/rust-testing.md).

## Versioning

Releases follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). The C API
comprises the installed headers, documented behavior and status values, build options, and the
installed CMake target. Include `<tiny_crypto/common.h>` for the integer macros
`TC_VERSION_MAJOR`, `TC_VERSION_MINOR` and `TC_VERSION_PATCH`. They identify the headers at
compile time. Check the [configuration](docs/configuration.md) for enabled operations and
the [host ABI](docs/ffi.md#scope) when loading a shared library. The C and C++ library, Rust crates,
Python package and .NET assembly share one release version. The host ABI has its own version,
which the shared library name carries.

Version 4.1.0 is in development. The [changelog](CHANGELOG.md) lists each change that can affect
your code. [Migrating to 4.1](docs/migration-4.1.md) covers the move from 4.0, and
[Migrating to 4.0](docs/migration-4.0.md) the move from 3.x. For 2.x upgrades,
[rebuild consumers](docs/migration-3.0.md) and review
[CMS envelope defaults](docs/migration-3.0.md#update-cms-envelope-settings) and
[DES performance](docs/migration-3.0.md#check-des-and-triple-des-performance).
Callers upgrading from 1.x follow
[Migrating to 2.0](docs/migration-2.0.md).

## Security

Report vulnerabilities as described in the [security policy](SECURITY.md).

## Copyright

The Tiny-Crypto suite of families is Copyright 2026, The CORE Group.  Available under GPL, or
alternate commercial license.

## License

Project code is licensed under [GPL-2.0-or-later](LICENSE), with an additional permission to link
substantially unmodified Espressif ESP-IDF libraries, including by static linking (see the top of
[LICENSE](LICENSE)). Unicode normalization tables use the
[Unicode License v3](LICENSES/Unicode-3.0.txt). Bundled test suites and corpora retain their own
licenses under `tests/` and `LICENSES/` and are excluded from installed packages and embedded
builds.

For alternate licensing terms, email licensing@thecoregroup.net.
