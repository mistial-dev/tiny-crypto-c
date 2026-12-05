<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# tiny-crypto-c

[![CI](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml)
[![License: GPL v2+](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)
[![CLA assistant](https://cla-assistant.io/readme/badge/mistial-dev/tiny-crypto-c)](https://cla-assistant.io/mistial-dev/tiny-crypto-c)

tiny-crypto-c is a heap-free C99 and C++11 cryptography and smart-card credential library for
embedded systems, from 8-bit microcontrollers to 64-bit hosts.

## Why tiny-crypto-c

- **Zero dynamic allocation**: Callers supply every buffer and workspace. Parsers return borrowed
  spans over caller-owned memory, keeping RAM predictable and bounded.
- **Pay only for what you use**: Every algorithm, mode and format is a compile-time switch. With
  all features off, the library compiles down to a single support file (`src/common.c`). Predefined
  [application targets](docs/targets.md) (`desfire`, `piv`, `twic`, `mrtd`, `full`) and resource
  profiles (`micro`, `mini`, `desktop`) tailor flash and RAM to the device.
- **Constant-time defaults and secret wiping**: Algebraic S-boxes, constant-time comparisons,
  bounded work budgets and unconditional secret wiping on exit are enabled by default.
- **Portable C99 and freestanding C++11**: C++ wrappers in namespace `tiny_crypto` require no
  standard library or exceptions, delete unsafe copies and mark results `[[nodiscard]]`.
- **End-to-end credential validation**: Beyond low-level primitives, the library implements TLV,
  DER, X.509 paths, CRLs, OCSP, CMS, APDU framing, PIV secure messaging, TWIC Legacy/NEXGEN rules
  and ICAO 9303 LDS objects.
- **Verified against standard corpora**: Tested against NIST CAVP, Wycheproof, OpenSSL 3
  cross-checks, sanitizers, libFuzzer targets and automated Arduino Uno (AVR) and RP2350 resource
  budgets.

## What it includes

| Area                 | Capabilities                                                                       |
| -------------------- | ---------------------------------------------------------------------------------- |
| Symmetric & MACs     | AES-128/192/256 (CTR, CBC, ECB, OFB, GCM, CCM, EAX, EAX', SIV, CMAC, KW/KWP),      |
|                      | DES/TDEA (CTR, ECB, CBC, OFB, CFB1/8/64, CMAC, ISO 9797-1), HMAC, KMAC256          |
| Hashes, KDFs & DRBGs | SHA-1, SHA-224/256/384/512, MD5, SP 800-108r1 KBKDF, HKDF, SP 800-56C SSKDF,       |
|                      | AN10922 key diversification, SP 800-90A Hash/HMAC/CTR DRBGs                        |
| Asymmetric           | EC (P-192/P-256/P-384 ECDH, ECDSA, keygen), RSA (1024–4096 PSS, PKCS#1 v1.5, OAEP) |
| Formats & PKI        | Bounded TLV/BER/DER, GZIP, CRC-32 & ISO 14443-3 CRC-16, X.509 paths, RFC 5914      |
|                      | trust anchors, streaming CRLs, OCSP, CMS SignedData                                |
| Smart cards & IDs    | ISO 7816-4 APDUs, PIV (SP 800-73-5, SM, VCI, card check), TWIC Legacy & NEXGEN,    |
|                      | ICAO 9303 LDS (ePassport/MRTD), EAC CVC, FASC-N, AAMVA                             |

## Quick start

Build the default profile (AES-128 CTR and SHA-256) and run the quick test suite:

```sh
make
make test
```

Include `<tiny_crypto/tiny_crypto.h>` and pass byte ranges as `TC_bytes` and `TC_buffer` spans:

```c
#include <tiny_crypto/tiny_crypto.h>

/* Encrypt length bytes of message in place with AES-128-CTR. */
TC_status encrypt_in_place(const uint8_t key[TC_AES_KEYLEN],
                           const uint8_t iv[TC_AES_BLOCKLEN], uint8_t* message, size_t length)
{
  struct TC_AES_ctx ctx;
  TC_status status = TC_AES_init(&ctx, (TC_bytes){key, TC_AES_KEYLEN});
  if (status == TC_OK)
    status = TC_AES_set_iv(&ctx, (TC_bytes){iv, TC_AES_BLOCKLEN});
  if (status == TC_OK)
    status = TC_AES_CTR_crypt(&ctx, (TC_buffer){message, length});
  TC_AES_ctx_clear(&ctx); /* wipes the key schedule and IV on every path */
  return status;          /* TC_ERROR leaves no usable output in message */
}
```

Next steps: [Building and integrating](docs/building.md), [Configuration](docs/configuration.md),
[Working with the API](docs/api.md) and [C++ wrappers](docs/cpp.md).

## Documentation

Getting started and build guides:

- [Building and integrating](docs/building.md): Make, CMake, installation and direct-source builds.
- [Configuration](docs/configuration.md): resource profiles, feature switches and tuning options.
- [Application targets](docs/targets.md) and [ESP32-P4 and PIV targets](docs/esp32-p4.md).
- [Working with the API](docs/api.md): spans, results, failure and wipe rules, workspaces and work
  budgets.
- [C++ wrappers](docs/cpp.md): the freestanding C++11 layer.
- [Running the tests](docs/testing.md), [test vectors and CI verification](docs/verification.md)
  and [resource benchmarks](docs/benchmarks.md).
- [Migrating to 2.0](docs/migration-2.0.md) and the [changelog](CHANGELOG.md).

Cryptography:

- [Authenticated encryption](docs/api.md#authenticated-encryption),
  [block cipher modes](docs/api.md#block-cipher-modes), [DES and TDEA](docs/api.md#des-and-tdea),
  [DES message authentication](docs/api.md#des-message-authentication) and
  [chained CMAC](docs/api.md#chained-cmac).
- [Hashes and key derivation](docs/api.md#hashes-and-key-derivation), [HKDF](docs/hkdf.md),
  [AN10922 key diversification](docs/an10922.md), [MD5](docs/md5.md),
  [AES key wrap](docs/aes-kw.md) and [DRBGs](docs/drbg.md).
- [Elliptic curves](docs/ec.md), [RSA](docs/rsa.md) and
  [native signature verification](docs/x509-crypto.md).

Encodings, certificates and CMS:

- [TLV parsing](docs/tlv.md), [DER values](docs/der.md), [GZIP decoding](docs/gzip.md) and
  [CRC checksums](docs/crc.md).
- [Certificates and card objects](docs/api.md#parsing-signatures-and-trust),
  [path validation](docs/x509-path.md), [certificate store](docs/x509-store.md) and
  [trust anchors](docs/x509-trust-anchors.md).
- [CRL parsing](docs/x509-crl.md), [path revocation](docs/x509-revocation.md) and
  [OCSP](docs/x509-ocsp.md).
- [CMS](docs/cms.md) and [credential validation](docs/validation.md).

Smart cards and credentials:

- [Smart-card APDUs](docs/apdu.md), [PIV card commands](docs/piv-card.md),
  [secure messaging](docs/piv-sm.md) and [secure-messaging CVCs](docs/piv-cvc.md).
- [PIV card check](docs/piv-card-check.md), [credential reader example](docs/credential-reader.md)
  and [composing PIV and TWIC validation](docs/credential-validation.md).
- [FASC-N](docs/fascn.md), [LDS security objects](docs/lds.md),
  [TWIC canceled card lists](docs/twic-ccl.md) and [TWIC barcodes](docs/twic-barcode.md).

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
