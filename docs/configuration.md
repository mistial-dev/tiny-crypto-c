<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Configuration

All build options are CMake cache variables. Secret wiping and public argument checks are always
on.

## Resource profiles

`TINY_CRYPTO_RESOURCE_PROFILE` tunes the build for a device class:

- Empty (default): enables AES-128 CTR and SHA-256.
- `micro`: favors small flash and RAM, selects byte-limb EC and RSA arithmetic, bitwise GHASH and
  smaller report limits.
- `mini`: uses native arithmetic and keeps optional algorithms off.
- `desktop`: enables the supported capabilities, including SHA-1, DES, MD5 and both PIV
  secure-messaging suites.

## Application targets

`TINY_CRYPTO_TARGET` selects a predefined algorithm set for an application, independent of the
resource profile:

| Target    | Contents                                                                                    |
| --------- | ------------------------------------------------------------------------------------------- |
| `full`    | Every algorithm and format                                                                  |
| `piv`     | SP 800-73-5 with the SP 800-78-5 algorithms                                                 |
| `twic`    | `piv` plus SHA-1, RSA-1024, TWIC privacy keys, object encryption and the canceled card list |
| `desfire` | AES-128 and DES/TDEA ECB, CBC and CMAC, AN10922 key diversification and CRC                 |
| `mrtd`    | ICAO Doc 9303 ePassport/MRTD: BAC, PACE, passive authentication and EAC certificates        |

A target overrides the profile defaults below. It fixes the feature switches in its definition and
turns off the others. EC and RSA key generation follow their parent algorithms by default, and
you can switch generation off independently. Leave `TINY_CRYPTO_TARGET` empty to choose every
switch individually. [Application targets](targets.md)

## How feature switches work

Feature options accept `AUTO`, `ON` or `OFF`. `AUTO` follows the selected profile, and explicit
settings survive a profile change. Each option name is `TINY_CRYPTO_` followed by its `config.h`
macro without the `TC_` prefix: `TINY_CRYPTO_AES_ENABLE_CBC` sets `TC_AES_ENABLE_CBC`. A
sub-feature, such as a mode, TDEA or a curve, takes effect only while its parent algorithm is on.
[`cmake/features.json`](../cmake/features.json) lists every feature with its description, parent,
value set and sources.

Configuration compiles `config.h` with the selected values and stops with its `#error` text when an
option lacks a dependency, so CMake and direct-source builds accept the same combinations. It also
stops on an unknown `TINY_CRYPTO_*` name and names the replacement of a retired one. Remove such an
entry with `cmake -U <name>` or use a new build directory.

The tables below give the `AUTO` value under each profile. Default is the build with no profile.

Host builds can also set `TINY_CRYPTO_BUILD_FFI=ON`. The shared library uses the selected
features and reports their availability at runtime. [FFI build and capability queries](ffi.md)

## Minimal build

With every feature option `OFF`, the archive holds only `src/common.c`: secret wiping,
constant-time comparison and the span helpers every module uses. Shared helpers, such as the hash
core, the block-mode core and the PKI storage planner, compile only while a feature that uses them
is on. Start from that build and enable the features an application needs. Configuration names each
dependency that `config.h` requires.

## Algorithms

| Option                                 | Default   | micro     | mini      | desktop   | Purpose                                                            |
| -------------------------------------- | --------- | --------- | --------- | --------- | ------------------------------------------------------------------ |
| `TINY_CRYPTO_ENABLE_AES`               | ON        | ON        | ON        | ON        | AES block cipher with the key size from `TINY_CRYPTO_AES_KEY_BITS` |
| `TINY_CRYPTO_AES_ENABLE_DYNAMIC`       | OFF       | OFF       | OFF       | ON        | Per-context AES-128/192/256 keys, CBC and CMAC                     |
| `TINY_CRYPTO_AES_DYNAMIC_CBC`          | dynamic   | dynamic   | dynamic   | dynamic   | CBC with length-aware AES keys                                     |
| `TINY_CRYPTO_AES_DYNAMIC_CMAC`         | dynamic   | dynamic   | dynamic   | dynamic   | CMAC with length-aware AES keys                                    |
| `TINY_CRYPTO_ENABLE_DES`               | OFF       | OFF       | OFF       | ON        | DES, with TDEA and the DES modes below                             |
| `TINY_CRYPTO_DES_ENABLE_TDES`          | ON        | ON        | ON        | ON        | Two- and three-key TDEA                                            |
| `TINY_CRYPTO_ENABLE_EC`                | OFF       | OFF       | OFF       | ON        | ECDH, ECDSA and key generation on the enabled curves               |
| `TINY_CRYPTO_EC_ENABLE_KEYGEN`         | EC        | EC        | EC        | EC        | Randomized EC key pair generation                                  |
| `TINY_CRYPTO_EC_ENABLE_USE`            | EC        | EC        | EC        | EC        | Public-key derivation, validation, ECDH and ECDSA                  |
| `TINY_CRYPTO_EC_ENABLE_P192`           | OFF       | OFF       | OFF       | OFF       | P-192                                                              |
| `TINY_CRYPTO_EC_ENABLE_P256`           | ON        | ON        | ON        | ON        | P-256                                                              |
| `TINY_CRYPTO_EC_ENABLE_P384`           | ON        | ON        | ON        | ON        | P-384                                                              |
| `TINY_CRYPTO_EC_SMALL`                 | OFF       | ON        | OFF       | OFF       | Byte limbs for EC arithmetic (always used on AVR)                  |
| `TINY_CRYPTO_ENABLE_RSA`               | OFF       | OFF       | OFF       | ON        | RSA verification, signing, OAEP, key validation and key generation |
| `TINY_CRYPTO_RSA_ENABLE_KEYGEN`        | RSA       | RSA       | RSA       | RSA       | Incremental RSA key generation                                     |
| `TINY_CRYPTO_RSA_ENABLE_USE`           | RSA       | RSA       | RSA       | RSA       | RSA key operations, validation and padding                         |
| `TINY_CRYPTO_RSA_ENABLE_1024`          | OFF       | OFF       | OFF       | OFF       | RSA-1024 keys, requires an explicit override                       |
| `TINY_CRYPTO_RSA_ENABLE_2048`          | ON        | ON        | ON        | ON        | RSA-2048                                                           |
| `TINY_CRYPTO_RSA_ENABLE_3072`          | ON        | ON        | ON        | ON        | RSA-3072                                                           |
| `TINY_CRYPTO_RSA_ENABLE_4096`          | ON        | ON        | ON        | ON        | RSA-4096                                                           |
| `TINY_CRYPTO_RSA_SMALL`                | OFF       | ON        | OFF       | OFF       | Byte limbs for RSA arithmetic (always used on AVR)                 |
| `TINY_CRYPTO_ENABLE_SHA1`              | OFF       | OFF       | OFF       | ON        | SHA-1                                                              |
| `TINY_CRYPTO_SHA1_PUBLIC`              | SHA-1     | SHA-1     | SHA-1     | SHA-1     | Public digest operations                                           |
| `TINY_CRYPTO_ENABLE_SHA224`            | OFF       | OFF       | OFF       | ON        | SHA-224 on the SHA-256 core                                        |
| `TINY_CRYPTO_SHA224_PUBLIC`            | SHA-224   | SHA-224   | SHA-224   | SHA-224   | Public digest operations                                           |
| `TINY_CRYPTO_ENABLE_SHA256`            | ON        | ON        | ON        | ON        | SHA-256                                                            |
| `TINY_CRYPTO_SHA256_PUBLIC`            | SHA-256   | SHA-256   | SHA-256   | SHA-256   | Public digest operations                                           |
| `TINY_CRYPTO_ENABLE_SHA384`            | OFF       | OFF       | OFF       | ON        | SHA-384 on the SHA-512 core                                        |
| `TINY_CRYPTO_SHA384_PUBLIC`            | SHA-384   | SHA-384   | SHA-384   | SHA-384   | Public digest operations                                           |
| `TINY_CRYPTO_ENABLE_SHA512`            | OFF       | OFF       | OFF       | ON        | SHA-512                                                            |
| `TINY_CRYPTO_SHA512_PUBLIC`            | SHA-512   | SHA-512   | SHA-512   | SHA-512   | Public digest operations                                           |
| `TINY_CRYPTO_ENABLE_MD5`               | OFF       | OFF       | OFF       | ON        | MD5 checksums (RFC 1321)                                           |
| `TINY_CRYPTO_ENABLE_HMAC`              | OFF       | OFF       | OFF       | ON        | HMAC over the enabled SHA algorithms                               |
| `TINY_CRYPTO_HMAC_SHA1_GENERATE`       | SHA-1     | SHA-1     | SHA-1     | SHA-1     | Tag generation and streaming                                       |
| `TINY_CRYPTO_HMAC_SHA1_VERIFY`         | SHA-1     | SHA-1     | SHA-1     | SHA-1     | Tag verification                                                   |
| `TINY_CRYPTO_HMAC_SHA224_GENERATE`     | SHA-224   | SHA-224   | SHA-224   | SHA-224   | Tag generation and streaming                                       |
| `TINY_CRYPTO_HMAC_SHA224_VERIFY`       | SHA-224   | SHA-224   | SHA-224   | SHA-224   | Tag verification                                                   |
| `TINY_CRYPTO_HMAC_SHA256_GENERATE`     | SHA-256   | SHA-256   | SHA-256   | SHA-256   | Tag generation and streaming                                       |
| `TINY_CRYPTO_HMAC_SHA256_VERIFY`       | SHA-256   | SHA-256   | SHA-256   | SHA-256   | Tag verification                                                   |
| `TINY_CRYPTO_HMAC_SHA384_GENERATE`     | SHA-384   | SHA-384   | SHA-384   | SHA-384   | Tag generation and streaming                                       |
| `TINY_CRYPTO_HMAC_SHA384_VERIFY`       | SHA-384   | SHA-384   | SHA-384   | SHA-384   | Tag verification                                                   |
| `TINY_CRYPTO_HMAC_SHA512_GENERATE`     | SHA-512   | SHA-512   | SHA-512   | SHA-512   | Tag generation and streaming                                       |
| `TINY_CRYPTO_HMAC_SHA512_VERIFY`       | SHA-512   | SHA-512   | SHA-512   | SHA-512   | Tag verification                                                   |
| `TINY_CRYPTO_ENABLE_KMAC256`           | OFF       | OFF       | OFF       | ON        | Fixed-output KMAC256 with customization                            |
| `TINY_CRYPTO_KMAC256_GENERATE`         | KMAC256   | KMAC256   | KMAC256   | KMAC256   | Whole-message and streaming tag generation                         |
| `TINY_CRYPTO_KMAC256_VERIFY`           | KMAC256   | KMAC256   | KMAC256   | KMAC256   | Tag verification                                                   |
| `TINY_CRYPTO_ENABLE_KDF`               | OFF       | OFF       | OFF       | ON        | SP 800-108r1 KBKDF over the enabled HMAC and CMAC PRFs             |
| `TINY_CRYPTO_KBKDF_FIXED_INPUT_PUBLIC` | KBKDF     | KBKDF     | KBKDF     | KBKDF     | Build the fixed-input encoder                                      |
| `TINY_CRYPTO_KBKDF_SHA1_COUNTER`       | SHA-1     | SHA-1     | SHA-1     | SHA-1     | HMAC-SHA-1 KBKDF counter mode                                      |
| `TINY_CRYPTO_KBKDF_SHA1_FEEDBACK`      | SHA-1     | SHA-1     | SHA-1     | SHA-1     | HMAC-SHA-1 KBKDF feedback mode                                     |
| `TINY_CRYPTO_KBKDF_SHA1_PIPELINE`      | SHA-1     | SHA-1     | SHA-1     | SHA-1     | HMAC-SHA-1 KBKDF pipeline mode                                     |
| `TINY_CRYPTO_KBKDF_SHA224_COUNTER`     | SHA-224   | SHA-224   | SHA-224   | SHA-224   | HMAC-SHA-224 KBKDF counter mode                                    |
| `TINY_CRYPTO_KBKDF_SHA224_FEEDBACK`    | SHA-224   | SHA-224   | SHA-224   | SHA-224   | HMAC-SHA-224 KBKDF feedback mode                                   |
| `TINY_CRYPTO_KBKDF_SHA224_PIPELINE`    | SHA-224   | SHA-224   | SHA-224   | SHA-224   | HMAC-SHA-224 KBKDF pipeline mode                                   |
| `TINY_CRYPTO_KBKDF_SHA256_COUNTER`     | SHA-256   | SHA-256   | SHA-256   | SHA-256   | HMAC-SHA-256 KBKDF counter mode                                    |
| `TINY_CRYPTO_KBKDF_SHA256_FEEDBACK`    | SHA-256   | SHA-256   | SHA-256   | SHA-256   | HMAC-SHA-256 KBKDF feedback mode                                   |
| `TINY_CRYPTO_KBKDF_SHA256_PIPELINE`    | SHA-256   | SHA-256   | SHA-256   | SHA-256   | HMAC-SHA-256 KBKDF pipeline mode                                   |
| `TINY_CRYPTO_KBKDF_SHA384_COUNTER`     | SHA-384   | SHA-384   | SHA-384   | SHA-384   | HMAC-SHA-384 KBKDF counter mode                                    |
| `TINY_CRYPTO_KBKDF_SHA384_FEEDBACK`    | SHA-384   | SHA-384   | SHA-384   | SHA-384   | HMAC-SHA-384 KBKDF feedback mode                                   |
| `TINY_CRYPTO_KBKDF_SHA384_PIPELINE`    | SHA-384   | SHA-384   | SHA-384   | SHA-384   | HMAC-SHA-384 KBKDF pipeline mode                                   |
| `TINY_CRYPTO_KBKDF_SHA512_COUNTER`     | SHA-512   | SHA-512   | SHA-512   | SHA-512   | HMAC-SHA-512 KBKDF counter mode                                    |
| `TINY_CRYPTO_KBKDF_SHA512_FEEDBACK`    | SHA-512   | SHA-512   | SHA-512   | SHA-512   | HMAC-SHA-512 KBKDF feedback mode                                   |
| `TINY_CRYPTO_KBKDF_SHA512_PIPELINE`    | SHA-512   | SHA-512   | SHA-512   | SHA-512   | HMAC-SHA-512 KBKDF pipeline mode                                   |
| `TINY_CRYPTO_ENABLE_AN10922`           | OFF       | OFF       | OFF       | ON        | [AN10922 key diversification](an10922.md) over CMAC                |
| `TINY_CRYPTO_AN10922_ENABLE_AES128`    | AES-CMAC  | AES-CMAC  | AES-CMAC  | AES-CMAC  | AES-128 card key diversification                                   |
| `TINY_CRYPTO_AN10922_ENABLE_TDEA2`     | TDEA-CMAC | TDEA-CMAC | TDEA-CMAC | TDEA-CMAC | Two-key TDEA card key diversification                              |
| `TINY_CRYPTO_AN10922_ENABLE_TDEA3`     | TDEA-CMAC | TDEA-CMAC | TDEA-CMAC | TDEA-CMAC | Three-key TDEA card key diversification                            |
| `TINY_CRYPTO_ENABLE_HKDF`              | OFF       | OFF       | OFF       | ON        | RFC 5869 HKDF over the enabled HMAC-SHA algorithms                 |
| `TINY_CRYPTO_HKDF_SHA1_EXTRACT`        | SHA-1     | SHA-1     | SHA-1     | SHA-1     | Extract a pseudorandom key                                         |
| `TINY_CRYPTO_HKDF_SHA1_EXPAND`         | SHA-1     | SHA-1     | SHA-1     | SHA-1     | Expand a pseudorandom key                                          |
| `TINY_CRYPTO_HKDF_SHA1_DERIVE`         | SHA-1     | SHA-1     | SHA-1     | SHA-1     | Extract and expand in one call                                     |
| `TINY_CRYPTO_HKDF_SHA224_EXTRACT`      | SHA-224   | SHA-224   | SHA-224   | SHA-224   | Extract a pseudorandom key                                         |
| `TINY_CRYPTO_HKDF_SHA224_EXPAND`       | SHA-224   | SHA-224   | SHA-224   | SHA-224   | Expand a pseudorandom key                                          |
| `TINY_CRYPTO_HKDF_SHA224_DERIVE`       | SHA-224   | SHA-224   | SHA-224   | SHA-224   | Extract and expand in one call                                     |
| `TINY_CRYPTO_HKDF_SHA256_EXTRACT`      | SHA-256   | SHA-256   | SHA-256   | SHA-256   | Extract a pseudorandom key                                         |
| `TINY_CRYPTO_HKDF_SHA256_EXPAND`       | SHA-256   | SHA-256   | SHA-256   | SHA-256   | Expand a pseudorandom key                                          |
| `TINY_CRYPTO_HKDF_SHA256_DERIVE`       | SHA-256   | SHA-256   | SHA-256   | SHA-256   | Extract and expand in one call                                     |
| `TINY_CRYPTO_HKDF_SHA384_EXTRACT`      | SHA-384   | SHA-384   | SHA-384   | SHA-384   | Extract a pseudorandom key                                         |
| `TINY_CRYPTO_HKDF_SHA384_EXPAND`       | SHA-384   | SHA-384   | SHA-384   | SHA-384   | Expand a pseudorandom key                                          |
| `TINY_CRYPTO_HKDF_SHA384_DERIVE`       | SHA-384   | SHA-384   | SHA-384   | SHA-384   | Extract and expand in one call                                     |
| `TINY_CRYPTO_HKDF_SHA512_EXTRACT`      | SHA-512   | SHA-512   | SHA-512   | SHA-512   | Extract a pseudorandom key                                         |
| `TINY_CRYPTO_HKDF_SHA512_EXPAND`       | SHA-512   | SHA-512   | SHA-512   | SHA-512   | Expand a pseudorandom key                                          |
| `TINY_CRYPTO_HKDF_SHA512_DERIVE`       | SHA-512   | SHA-512   | SHA-512   | SHA-512   | Extract and expand in one call                                     |
| `TINY_CRYPTO_ENABLE_SSKDF`             | OFF       | OFF       | OFF       | ON        | SP 800-56C one-step hash KDF over the enabled SHA algorithms       |
| `TINY_CRYPTO_SSKDF_SHA1_PUBLIC`        | SHA-1     | SHA-1     | SHA-1     | SHA-1     | Public one-step derivation                                         |
| `TINY_CRYPTO_SSKDF_SHA224_PUBLIC`      | SHA-224   | SHA-224   | SHA-224   | SHA-224   | Public one-step derivation                                         |
| `TINY_CRYPTO_SSKDF_SHA256_PUBLIC`      | SHA-256   | SHA-256   | SHA-256   | SHA-256   | Public one-step derivation                                         |
| `TINY_CRYPTO_SSKDF_SHA384_PUBLIC`      | SHA-384   | SHA-384   | SHA-384   | SHA-384   | Public one-step derivation                                         |
| `TINY_CRYPTO_SSKDF_SHA512_PUBLIC`      | SHA-512   | SHA-512   | SHA-512   | SHA-512   | Public one-step derivation                                         |
| `TINY_CRYPTO_ENABLE_DRBG`              | OFF       | OFF       | OFF       | ON        | [SP 800-90A DRBGs](drbg.md)                                        |
| `TINY_CRYPTO_DRBG_ENABLE_HASH`         | OFF       | OFF       | OFF       | ON        | Hash_DRBG over the enabled SHA algorithms                          |
| `TINY_CRYPTO_DRBG_HASH_SHA1`           | SHA-1     | SHA-1     | SHA-1     | SHA-1     | Hash_DRBG with SHA-1                                               |
| `TINY_CRYPTO_DRBG_HASH_SHA224`         | SHA-224   | SHA-224   | SHA-224   | SHA-224   | Hash_DRBG with SHA-224                                             |
| `TINY_CRYPTO_DRBG_HASH_SHA256`         | SHA-256   | SHA-256   | SHA-256   | SHA-256   | Hash_DRBG with SHA-256                                             |
| `TINY_CRYPTO_DRBG_HASH_SHA384`         | SHA-384   | SHA-384   | SHA-384   | SHA-384   | Hash_DRBG with SHA-384                                             |
| `TINY_CRYPTO_DRBG_HASH_SHA512`         | SHA-512   | SHA-512   | SHA-512   | SHA-512   | Hash_DRBG with SHA-512                                             |
| `TINY_CRYPTO_DRBG_ENABLE_HMAC`         | OFF       | OFF       | OFF       | ON        | HMAC_DRBG, requires HMAC                                           |
| `TINY_CRYPTO_DRBG_HMAC_SHA1`           | SHA-1     | SHA-1     | SHA-1     | SHA-1     | HMAC_DRBG with SHA-1                                               |
| `TINY_CRYPTO_DRBG_HMAC_SHA224`         | SHA-224   | SHA-224   | SHA-224   | SHA-224   | HMAC_DRBG with SHA-224                                             |
| `TINY_CRYPTO_DRBG_HMAC_SHA256`         | SHA-256   | SHA-256   | SHA-256   | SHA-256   | HMAC_DRBG with SHA-256                                             |
| `TINY_CRYPTO_DRBG_HMAC_SHA384`         | SHA-384   | SHA-384   | SHA-384   | SHA-384   | HMAC_DRBG with SHA-384                                             |
| `TINY_CRYPTO_DRBG_HMAC_SHA512`         | SHA-512   | SHA-512   | SHA-512   | SHA-512   | HMAC_DRBG with SHA-512                                             |
| `TINY_CRYPTO_DRBG_ENABLE_CTR`          | OFF       | OFF       | OFF       | ON        | CTR_DRBG over the selected AES widths                              |

Each public HMAC operation follows its digest setting by default when HMAC is enabled.
Key derivation and HMAC_DRBG can use the HMAC core with both public operations disabled.

KBKDF needs at least one HMAC digest and mode, `TINY_CRYPTO_AES_CMAC_KDF_PROVIDER`, or
`TINY_CRYPTO_DES_CMAC_KDF_PROVIDER`. Each HMAC mode follows its digest setting by default.
The two CMAC providers follow their cipher's CMAC switch by default. Each provider can be
turned off separately.
HKDF needs HMAC and at least one enabled digest and operation. Its
extract, expand, and derive options follow the corresponding digest by default. AN10922
uses the AES or TDEA cipher with shared CMAC internals. Its algorithm switches follow
the public CMAC settings by default and can be set independently.
PIV secure messaging uses the one-step KDF for each selected cipher suite.
Disable the corresponding public switches to keep derivation internal to secure messaging.

## Block-cipher modes

| Option                                    | Default    | micro      | mini       | desktop    | Purpose                                                  |
| ----------------------------------------- | ---------- | ---------- | ---------- | ---------- | -------------------------------------------------------- |
| `TINY_CRYPTO_AES_ENABLE_CTR`              | ON         | ON         | ON         | ON         | AES-CTR                                                  |
| `TINY_CRYPTO_AES_ENABLE_CBC`              | OFF        | OFF        | OFF        | ON         | AES-CBC                                                  |
| `TINY_CRYPTO_AES_BINDING_BLOCK`           | OFF        | OFF        | OFF        | OFF        | Single-block AES backends for Rust                       |
| `TINY_CRYPTO_AES_BINDING_IV_MODES`        | OFF        | OFF        | OFF        | OFF        | Internal CBC, CTR and OFB APIs used by the Rust bindings |
| `TINY_CRYPTO_AES_ENABLE_ECB`              | OFF        | OFF        | OFF        | ON         | AES-ECB                                                  |
| `TINY_CRYPTO_AES_ENABLE_OFB`              | OFF        | OFF        | OFF        | ON         | AES-OFB                                                  |
| `TINY_CRYPTO_AES_ENABLE_GCM`              | OFF        | OFF        | OFF        | ON         | AES-GCM                                                  |
| `TINY_CRYPTO_AES_ENABLE_CCM`              | OFF        | OFF        | OFF        | ON         | AES-CCM                                                  |
| `TINY_CRYPTO_AES_ENABLE_EAX`              | OFF        | OFF        | OFF        | ON         | AES-EAX                                                  |
| `TINY_CRYPTO_AES_ENABLE_EAX_PRIME`        | OFF        | OFF        | OFF        | ON         | ANSI C12.22 EAX'                                         |
| `TINY_CRYPTO_AES_ENABLE_SIV`              | OFF        | OFF        | OFF        | ON         | AES-SIV (RFC 5297)                                       |
| `TINY_CRYPTO_AES_ENABLE_CMAC`             | OFF        | OFF        | OFF        | ON         | AES-CMAC                                                 |
| `TINY_CRYPTO_AES_CMAC_KDF_PROVIDER`       | AES-CMAC   | AES-CMAC   | AES-CMAC   | AES-CMAC   | AES-CMAC for KBKDF                                       |
| `TINY_CRYPTO_AES_ENABLE_KW`               | OFF        | OFF        | OFF        | ON         | AES key wrap, KW and KWP (SP 800-38F)                    |
| `TINY_CRYPTO_AES_WIDE_OPS`                | OFF        | OFF        | ON         | ON         | Native-width AES helpers                                 |
| `TINY_CRYPTO_AES_TINY`                    | OFF        | ON         | OFF        | OFF        | Reject the 256-byte `fast-table` GHASH context           |
| `TINY_CRYPTO_DES_ENABLE_CTR`              | ON         | ON         | ON         | ON         | DES-CTR                                                  |
| `TINY_CRYPTO_DES_ENABLE_ECB`              | OFF        | OFF        | OFF        | ON         | DES-ECB                                                  |
| `TINY_CRYPTO_DES_ENABLE_CBC`              | OFF        | OFF        | OFF        | ON         | DES-CBC                                                  |
| `TINY_CRYPTO_DES_ENABLE_OFB`              | OFF        | OFF        | OFF        | ON         | DES-OFB                                                  |
| `TINY_CRYPTO_DES_ENABLE_CFB1`             | OFF        | OFF        | OFF        | ON         | DES-CFB1                                                 |
| `TINY_CRYPTO_DES_ENABLE_CFB8`             | OFF        | OFF        | OFF        | ON         | DES-CFB8                                                 |
| `TINY_CRYPTO_DES_ENABLE_CFB64`            | OFF        | OFF        | OFF        | ON         | DES-CFB64                                                |
| `TINY_CRYPTO_DES_ENABLE_CMAC`             | OFF        | OFF        | OFF        | ON         | TDEA-CMAC                                                |
| `TINY_CRYPTO_DES_CMAC_DES_GENERATE`       | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | Generate DES-CMAC tags                                   |
| `TINY_CRYPTO_DES_CMAC_DES_VERIFY`         | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | Verify DES-CMAC tags                                     |
| `TINY_CRYPTO_DES_CMAC_TDEA2_GENERATE`     | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | Generate two-key TDEA-CMAC tags                          |
| `TINY_CRYPTO_DES_CMAC_TDEA2_VERIFY`       | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | Verify two-key TDEA-CMAC tags                            |
| `TINY_CRYPTO_DES_CMAC_TDEA3_GENERATE`     | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | Generate three-key TDEA-CMAC tags                        |
| `TINY_CRYPTO_DES_CMAC_TDEA3_VERIFY`       | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | Verify three-key TDEA-CMAC tags                          |
| `TINY_CRYPTO_DES_CMAC_KDF_PROVIDER`       | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | TDEA-CMAC  | DES and TDEA CMAC for KBKDF                              |
| `TINY_CRYPTO_DES_CMAC_KDF_DES_COUNTER`    | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | DES-CMAC KBKDF counter mode                              |
| `TINY_CRYPTO_DES_CMAC_KDF_TDEA2_COUNTER`  | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | Two-key TDEA-CMAC KBKDF counter mode                     |
| `TINY_CRYPTO_DES_CMAC_KDF_TDEA3_COUNTER`  | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | Three-key TDEA-CMAC KBKDF counter mode                   |
| `TINY_CRYPTO_DES_CMAC_KDF_DES_FEEDBACK`   | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | DES-CMAC KBKDF feedback mode                             |
| `TINY_CRYPTO_DES_CMAC_KDF_TDEA2_FEEDBACK` | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | Two-key TDEA-CMAC KBKDF feedback mode                    |
| `TINY_CRYPTO_DES_CMAC_KDF_TDEA3_FEEDBACK` | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | Three-key TDEA-CMAC KBKDF feedback mode                  |
| `TINY_CRYPTO_DES_CMAC_KDF_DES_PIPELINE`   | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | DES-CMAC KBKDF pipeline mode                             |
| `TINY_CRYPTO_DES_CMAC_KDF_TDEA2_PIPELINE` | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | Two-key TDEA-CMAC KBKDF pipeline mode                    |
| `TINY_CRYPTO_DES_CMAC_KDF_TDEA3_PIPELINE` | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | TDEA-KBKDF | Three-key TDEA-CMAC KBKDF pipeline mode                  |
| `TINY_CRYPTO_DES_ENABLE_ISO9797`          | OFF        | OFF        | OFF        | OFF        | ISO/IEC 9797-1 MAC algorithms 1 and 3                    |
| `TINY_CRYPTO_DES_REJECT_WEAK_KEYS`        | OFF        | OFF        | OFF        | OFF        | Reject weak DES keys and degenerate TDEA bundles         |

## Formats, compression and trust

| Option                                     | Default | micro  | mini   | desktop | Purpose                                                |
| ------------------------------------------ | ------- | ------ | ------ | ------- | ------------------------------------------------------ |
| `TINY_CRYPTO_ENABLE_TLV`                   | OFF     | OFF    | OFF    | ON      | Bounded TLV readers and tree traversal                 |
| `TINY_CRYPTO_TLV_ENABLE_BER`               | OFF     | OFF    | OFF    | ON      | ASN.1 BER, including indefinite lengths                |
| `TINY_CRYPTO_TLV_ENABLE_STREAM`            | OFF     | OFF    | OFF    | ON      | Incremental TLV reader                                 |
| `TINY_CRYPTO_ENABLE_DER`                   | OFF     | OFF    | OFF    | ON      | DER value readers, requires TLV                        |
| `TINY_CRYPTO_ENABLE_X509`                  | OFF     | OFF    | OFF    | ON      | X.509 certificate and public-key readers, requires DER |
| `TINY_CRYPTO_ENABLE_X509_PATH`             | OFF     | OFF    | OFF    | ON      | Path validation and trust stores                       |
| `TINY_CRYPTO_ENABLE_TRUST_ANCHOR_FORMAT`   | OFF     | OFF    | OFF    | ON      | RFC 5914 trust-anchor lists                            |
| `TINY_CRYPTO_TAF_ENABLE_CERTIFICATE`       | format  | format | format | format  | Certificate choice in RFC 5914 lists                   |
| `TINY_CRYPTO_TAF_ENABLE_TBS_CERTIFICATE`   | format  | format | format | format  | TBSCertificate choice in RFC 5914 lists                |
| `TINY_CRYPTO_TAF_ENABLE_TRUST_ANCHOR_INFO` | format  | format | format | format  | TrustAnchorInfo choice in RFC 5914 lists               |
| `TINY_CRYPTO_ENABLE_X509_REVOCATION`       | OFF     | OFF    | OFF    | ON      | CRL parsing and path revocation                        |
| `TINY_CRYPTO_ENABLE_X509_OCSP`             | OFF     | OFF    | OFF    | ON      | OCSP requests and responses, requires SHA-1            |
| `TINY_CRYPTO_ENABLE_KEY_CHALLENGE`         | OFF     | OFF    | OFF    | ON      | Public-key proof-of-possession challenges              |
| `TINY_CRYPTO_ENABLE_GZIP`                  | OFF     | OFF    | OFF    | ON      | Bounded GZIP decompression                             |
| `TINY_CRYPTO_ENABLE_CRC`                   | OFF     | OFF    | OFF    | ON      | CRC-32 and ISO/IEC 14443-3 CRC-16 checksums            |
| `TINY_CRYPTO_CRC_ENABLE_16`                | CRC     | CRC    | CRC    | CRC     | Public ISO/IEC 14443-3 CRC-16                          |
| `TINY_CRYPTO_CRC_ENABLE_32`                | CRC     | CRC    | CRC    | CRC     | Public CRC-32                                          |

Under `AUTO`, the three `TINY_CRYPTO_TAF_ENABLE_*` choices follow
`TINY_CRYPTO_ENABLE_TRUST_ANCHOR_FORMAT`. At least one choice must be on while the format is on.

## PIV, TWIC and credentials

| Option                                  | Default | micro | mini | desktop | Purpose                                           |
| --------------------------------------- | ------- | ----- | ---- | ------- | ------------------------------------------------- |
| `TINY_CRYPTO_ENABLE_APDU`               | OFF     | OFF   | OFF  | ON      | ISO/IEC 7816-4 APDU encoding and exchange         |
| `TINY_CRYPTO_ENABLE_PIV_COMMAND`        | OFF     | OFF   | OFF  | ON      | PIV card commands, requires APDU and TLV          |
| `TINY_CRYPTO_ENABLE_PIV_OIDS`           | OFF     | OFF   | OFF  | ON      | PIV identifier classification                     |
| `TINY_CRYPTO_ENABLE_CMS`                | OFF     | OFF   | OFF  | ON      | CMS parsing and signer verification, requires BER |
| `TINY_CRYPTO_ENABLE_CMS_VALIDATION`     | OFF     | OFF   | OFF  | ON      | CMS signer paths and revocation                   |
| `TINY_CRYPTO_ENABLE_LDS`                | OFF     | OFF   | OFF  | ON      | ICAO Doc 9303 LDS Security Object reader          |
| `TINY_CRYPTO_ENABLE_PIV_OBJECTS`        | OFF     | OFF   | OFF  | ON      | PIV object readers                                |
| `TINY_CRYPTO_ENABLE_CREDENTIAL`         | OFF     | OFF   | OFF  | ON      | Composed PIV credential validation                |
| `TINY_CRYPTO_ENABLE_PIV_CHUID`          | OFF     | OFF   | OFF  | ON      | PIV CHUID reader                                  |
| `TINY_CRYPTO_ENABLE_PIV_CVC`            | OFF     | OFF   | OFF  | ON      | PIV secure-messaging CVC reader                   |
| `TINY_CRYPTO_ENABLE_EAC_CVC`            | OFF     | OFF   | OFF  | ON      | BSI TR-03110 EAC CVC reader                       |
| `TINY_CRYPTO_ENABLE_PIV_SM`             | OFF     | OFF   | OFF  | ON      | Client-side PIV secure messaging                  |
| `TINY_CRYPTO_ENABLE_PIV_SM_APDU`        | OFF     | OFF   | OFF  | ON      | PIV SM framing, requires PIV command, SM and CVC  |
| `TINY_CRYPTO_ENABLE_PIV_VCI`            | OFF     | OFF   | OFF  | ON      | PIV VCI, requires SM framing and PIV objects      |
| `TINY_CRYPTO_ENABLE_PIV_CATALOG`        | OFF     | OFF   | OFF  | ON      | PIV catalogs and card inventory                   |
| `TINY_CRYPTO_ENABLE_PIV_KEY_PROOF`      | OFF     | OFF   | OFF  | ON      | PIV card key proofs                               |
| `TINY_CRYPTO_ENABLE_PIV_CARD_CHECK`     | OFF     | OFF   | OFF  | ON      | Composed PIV card check report                    |
| `TINY_CRYPTO_PIV_SM_ENABLE_CS2`         | ON      | ON    | ON   | ON      | Cipher suite 2 (P-256, AES-128)                   |
| `TINY_CRYPTO_PIV_SM_ENABLE_CS7`         | ON      | ON    | ON   | ON      | Cipher suite 7 (P-384, AES-256)                   |
| `TINY_CRYPTO_ENABLE_FASCN`              | OFF     | OFF   | OFF  | ON      | FASC-N readers and writers                        |
| `TINY_CRYPTO_ENABLE_TWIC`               | OFF     | OFF   | OFF  | ON      | TWIC Legacy and NEXGEN cards in the PIV modules   |
| `TINY_CRYPTO_ENABLE_TWIC_UUID`          | OFF     | OFF   | OFF  | ON      | TWIC NEXGEN UUID helpers                          |
| `TINY_CRYPTO_ENABLE_TWIC_CCL`           | OFF     | OFF   | OFF  | ON      | TWIC canceled card list reader                    |
| `TINY_CRYPTO_ENABLE_TWIC_TPK`           | OFF     | OFF   | OFF  | ON      | TWIC privacy-key container reader                 |
| `TINY_CRYPTO_ENABLE_TWIC_OBJECT_CRYPTO` | OFF     | OFF   | OFF  | ON      | TWIC private-object encryption                    |
| `TINY_CRYPTO_ENABLE_AAMVA`              | OFF     | OFF   | OFF  | ON      | ANSI AAMVA payload readers                        |
| `TINY_CRYPTO_AVR_PROGMEM`               | ON      | ON    | ON   | ON      | Keep constant tables in AVR flash                 |

## Value options

| Option                                                 | Values                                                                                                                                                                                                                                                             | Default         |
| ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------- |
| `TINY_CRYPTO_RESOURCE_PROFILE`                         | empty, `micro`, `mini`, `desktop`                                                                                                                                                                                                                                  | empty           |
| `TINY_CRYPTO_TARGET`                                   | empty, `full`, `piv`, `twic`, `desfire`, `mrtd`                                                                                                                                                                                                                    | empty           |
| `TINY_CRYPTO_AES_KEY_BITS`                             | `128`, `192`, `256`                                                                                                                                                                                                                                                | `128`           |
| `TINY_CRYPTO_AES_DYNAMIC_WIDTHS`                       | `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`                                                                                                                                                                                                | `128-192-256`   |
| `TINY_CRYPTO_AES_SBOX_MODE`                            | `constant-time`, `runtime`, `fast`, `packed`, `runtime-words`                                                                                                                                                                                                      | `constant-time` |
| `TINY_CRYPTO_DES_SBOX_MODE`                            | `constant-time`, `fast`                                                                                                                                                                                                                                            | `constant-time` |
| `TINY_CRYPTO_AES_GCM_SEAL_WIDTHS`                      | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_BLOCK_ENCRYPT_WIDTHS`                 | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `none`          |
| `TINY_CRYPTO_AES_BLOCK_DECRYPT_WIDTHS`                 | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `none`          |
| `TINY_CRYPTO_AES_CBC_ENCRYPT_WIDTHS`                   | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `none`          |
| `TINY_CRYPTO_AES_CBC_DECRYPT_WIDTHS`                   | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `none`          |
| `TINY_CRYPTO_AES_CTR_WIDTHS`                           | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `none`          |
| `TINY_CRYPTO_AES_OFB_WIDTHS`                           | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `none`          |
| `TINY_CRYPTO_AES_GCM_OPEN_WIDTHS`                      | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_CCM_SEAL_WIDTHS`                      | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_DRBG_CTR_NO_DF_WIDTHS`                | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_DRBG_CTR_DF_WIDTHS`                   | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_CCM_OPEN_WIDTHS`                      | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_EAX_SEAL_WIDTHS`                      | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_EAX_OPEN_WIDTHS`                      | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_EAX_PRIME_SEAL_WIDTHS`                | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_EAX_PRIME_OPEN_WIDTHS`                | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_SIV_SEAL_WIDTHS`                      | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_SIV_OPEN_WIDTHS`                      | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_GCM_GHASH_MODE`                       | `profile`, `auto`, `bitwise`, `wide`, `fast-table`, `hardware`                                                                                                                                                                                                     | `profile`       |
| `TINY_CRYPTO_AES_KW_WRAP_WIDTHS`                       | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_KW_UNWRAP_WIDTHS`                     | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_KWP_WRAP_WIDTHS`                      | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_DES_ISO9797_ALG1_TDEA2_GENERATE_PADDINGS` | `off`, `aligned`, `method1`, `aligned-method1`, `method2`, `aligned-method2`, `method1-method2`, `all`                                                                                                                                                             | `all`           |
| `TINY_CRYPTO_DES_ISO9797_ALG1_TDEA2_VERIFY_PADDINGS`   | `off`, `aligned`, `method1`, `aligned-method1`, `method2`, `aligned-method2`, `method1-method2`, `all`                                                                                                                                                             | `all`           |
| `TINY_CRYPTO_DES_ISO9797_ALG1_TDEA3_GENERATE_PADDINGS` | `off`, `aligned`, `method1`, `aligned-method1`, `method2`, `aligned-method2`, `method1-method2`, `all`                                                                                                                                                             | `all`           |
| `TINY_CRYPTO_DES_ISO9797_ALG1_TDEA3_VERIFY_PADDINGS`   | `off`, `aligned`, `method1`, `aligned-method1`, `method2`, `aligned-method2`, `method1-method2`, `all`                                                                                                                                                             | `all`           |
| `TINY_CRYPTO_DES_ISO9797_ALG3_TDEA2_GENERATE_PADDINGS` | `off`, `aligned`, `method1`, `aligned-method1`, `method2`, `aligned-method2`, `method1-method2`, `all`                                                                                                                                                             | `all`           |
| `TINY_CRYPTO_DES_ISO9797_ALG3_TDEA2_VERIFY_PADDINGS`   | `off`, `aligned`, `method1`, `aligned-method1`, `method2`, `aligned-method2`, `method1-method2`, `all`                                                                                                                                                             | `all`           |
| `TINY_CRYPTO_DES_ISO9797_ALG3_TDEA3_GENERATE_PADDINGS` | `off`, `aligned`, `method1`, `aligned-method1`, `method2`, `aligned-method2`, `method1-method2`, `all`                                                                                                                                                             | `all`           |
| `TINY_CRYPTO_DES_ISO9797_ALG3_TDEA3_VERIFY_PADDINGS`   | `off`, `aligned`, `method1`, `aligned-method1`, `method2`, `aligned-method2`, `method1-method2`, `all`                                                                                                                                                             | `all`           |
| `TINY_CRYPTO_DES_BINDING_BLOCK_ENCRYPT_WIDTHS`         | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_BLOCK_DECRYPT_WIDTHS`         | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CBC_ENCRYPT_WIDTHS`           | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CBC_DECRYPT_WIDTHS`           | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CBC_ENCRYPT_INVERSE_WIDTHS`   | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CBC_DECRYPT_INVERSE_WIDTHS`   | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CTR_WIDTHS`                   | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_OFB_WIDTHS`                   | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CFB1_ENCRYPT_WIDTHS`          | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CFB1_DECRYPT_WIDTHS`          | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CFB8_ENCRYPT_WIDTHS`          | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CFB8_DECRYPT_WIDTHS`          | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CFB64_ENCRYPT_WIDTHS`         | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_DES_BINDING_CFB64_DECRYPT_WIDTHS`         | `none`, `des`, `tdea2`, `des-tdea2`, `tdea3`, `des-tdea3`, `tdea2-tdea3`, `des-tdea2-tdea3`                                                                                                                                                                        | `none`          |
| `TINY_CRYPTO_AES_CMAC_GENERATE_WIDTHS`                 | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_CMAC_VERIFY_WIDTHS`                   | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_CMAC_KDF_COUNTER_WIDTHS`              | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_CMAC_KDF_FEEDBACK_WIDTHS`             | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_CMAC_KDF_PIPELINE_WIDTHS`             | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_AES_KWP_UNWRAP_WIDTHS`                    | `none`, `128`, `192`, `128-192`, `256`, `128-256`, `192-256`, `128-192-256`, `configured`                                                                                                                                                                          | `configured`    |
| `TINY_CRYPTO_RSA_GENERATE_BITS`                        | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_RAW_PUBLIC_BITS`                      | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_RAW_PRIVATE_BITS`                     | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VALIDATE_KEY_BITS`                    | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VALIDATE_CRT_BITS`                    | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_DERIVE_CRT_BITS`                      | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_ENCODE_V15_SHA1_BITS`                 | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_SHA1_BITS`                 | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_PREPARED_SHA1_BITS`        | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_ENCODE_V15_SHA224_BITS`               | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_SHA224_BITS`               | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_PREPARED_SHA224_BITS`      | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_ENCODE_V15_SHA256_BITS`               | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_SHA256_BITS`               | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_PREPARED_SHA256_BITS`      | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_ENCODE_V15_SHA384_BITS`               | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_SHA384_BITS`               | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_PREPARED_SHA384_BITS`      | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_ENCODE_V15_SHA512_BITS`               | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_SHA512_BITS`               | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_VERIFY_V15_PREPARED_SHA512_BITS`      | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_FULL_SHA1_BITS`              | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_FULL_SHA224_BITS`            | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_FULL_SHA256_BITS`            | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_FULL_SHA384_BITS`            | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_FULL_SHA512_BITS`            | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_CRT_SHA1_BITS`               | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_CRT_SHA224_BITS`             | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_CRT_SHA256_BITS`             | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_CRT_SHA384_BITS`             | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_SIGN_V15_CRT_SHA512_BITS`             | `none`, `r1024`, `r2048`, `r1024-r2048`, `r3072`, `r1024-r3072`, `r2048-r3072`, `r1024-r2048-r3072`, `r4096`, `r1024-r4096`, `r2048-r4096`, `r1024-r2048-r4096`, `r3072-r4096`, `r1024-r3072-r4096`, `r2048-r3072-r4096`, `r1024-r2048-r3072-r4096`, `all-enabled` | `all-enabled`   |
| `TINY_CRYPTO_RSA_WORD_MODE`                            | `auto`, `wide`                                                                                                                                                                                                                                                     | `auto`          |
| `TINY_CRYPTO_EC_WORD_MODE`                             | `auto`, `wide`                                                                                                                                                                                                                                                     | `auto`          |
| `TINY_CRYPTO_MP_MONTGOMERY_MODE`                       | `separated`, `integrated`                                                                                                                                                                                                                                          | `separated`     |
| `TINY_CRYPTO_RSA_POWER_MODE`                           | `binary`, `window`                                                                                                                                                                                                                                                 | `binary`        |
| `TINY_CRYPTO_EC_PUBLIC_CURVES`                         | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_VALIDATE_CURVES`                       | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_ECDH_CURVES`                           | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_VERIFY_CURVES`                         | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_SIGN_RANDOM_CURVES`                    | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_SIGN_RFC6979_CURVES`                   | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_RFC6979_SHA1_CURVES`                   | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_RFC6979_SHA224_CURVES`                 | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_RFC6979_SHA256_CURVES`                 | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_RFC6979_SHA384_CURVES`                 | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_RFC6979_SHA512_CURVES`                 | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_GENERATE_CURVES`                       | `none`, `p192`, `p256`, `p192-p256`, `p384`, `p192-p384`, `p256-p384`, `p192-p256-p384`, `all-enabled`                                                                                                                                                             | `all-enabled`   |
| `TINY_CRYPTO_EC_VERIFY_MODE`                           | `sequential`, `shamir`                                                                                                                                                                                                                                             | `sequential`    |
| `TINY_CRYPTO_KMAC_KECCAK_MODE`                         | `compact`, `table`                                                                                                                                                                                                                                                 | `compact`       |

`TINY_CRYPTO_AES_KEY_BITS` fixes the key size of the `aes.h` API, including the AES-CMAC keys that
KBKDF uses and the key wrap KEK. `TINY_CRYPTO_AES_ENABLE_DYNAMIC` adds per-context 128, 192 and
256-bit keys and KEKs. `TINY_CRYPTO_AES_DYNAMIC_WIDTHS` takes a hyphen-separated list of widths in
ascending order, such as `128-192`. The default is `128-192-256`. The largest width sets the
expanded-key storage size. `TINY_CRYPTO_AES_DYNAMIC_CBC` and `TINY_CRYPTO_AES_DYNAMIC_CMAC` follow
the dynamic key switch by default and can be disabled individually.

The AES S-box modes trade timing protection for speed. `constant-time` computes the S-box
algebraically. `runtime` builds it in RAM and reads it with a masked scan. `fast` uses direct table
lookups and has no cache-timing protection. `packed` computes the S-box algebraically for four
bytes at once in one 32-bit word, which suits cores with wide registers and costs flash.
`runtime-words` builds the same RAM table as `runtime` and scans it one word at a time. DES follows
the same convention: its `constant-time` mode computes all eight S-boxes algebraically and reduces
flash use, while `fast` uses the eight combined S-box/permutation tables.

`TINY_CRYPTO_KMAC_KECCAK_MODE=table` keeps the Keccak round constants and lane offsets in read-only
tables, which costs flash and shortens every permutation. `compact` derives them in each round.

The limb and Montgomery modes suit hosts with wide multipliers. `wide` selects 64-bit limbs with a
128-bit intermediate product and needs a compiler that provides `unsigned __int128`; it changes
`TC_RSA_word` or `TC_EC_word`, so consumers must share the setting. `integrated` merges each
Montgomery multiplication with its reduction into one pass over the operands, at the cost of a
larger routine. `TINY_CRYPTO_RSA_POWER_MODE=window` raises to the private exponent with 4-bit
windows over a masked table of sixteen powers kept in the caller's workspace, which grows by
sixteen limb arrays. `TINY_CRYPTO_EC_VERIFY_MODE=shamir` verifies ECDSA signatures with one joint
double-and-add over both public scalars and adds three field slots to the EC workspace. The
defaults keep the portable forms that the microcontroller profiles expect.

Set `TINY_CRYPTO_AES_GCM_SEAL_WIDTHS` and `TINY_CRYPTO_AES_GCM_OPEN_WIDTHS` to choose
key widths for encryption and authenticated decryption independently. `configured` uses
`TINY_CRYPTO_AES_KEY_BITS`. Set either direction to `none` to omit its API. With both
directions selected, the GCM context holds a schedule for the largest selected width.

The `SEAL_WIDTHS` and `OPEN_WIDTHS` options for CCM, EAX, EAX-prime, and SIV
choose packet encryption and authenticated decryption widths independently. `configured`
uses `TINY_CRYPTO_AES_KEY_BITS`. Each operation's stack reserves a key schedule
for its largest enabled width. SIV counts the width of each AES key, so
selecting `128` takes a 32-byte compound key.

Cargo sets `TINY_CRYPTO_AES_BINDING_BLOCK` and `TINY_CRYPTO_AES_BINDING_IV_MODES`
with the corresponding width settings when building Rust bindings. C callers use
the regular ECB, CBC, CTR and OFB switches.

Set `TINY_CRYPTO_AES_CMAC_GENERATE_WIDTHS` and `TINY_CRYPTO_AES_CMAC_VERIFY_WIDTHS`
independently. `configured` uses `TINY_CRYPTO_AES_KEY_BITS`, and `none` omits the
direction's public API. The three `TINY_CRYPTO_AES_CMAC_KDF_*_WIDTHS` options select
AES widths independently for counter, feedback, and double-pipeline KBKDF. They follow
`TINY_CRYPTO_AES_KEY_BITS` by default. The nine `TINY_CRYPTO_DES_CMAC_KDF_*` switches
select the DES and TDEA widths for each mode.

The `TINY_CRYPTO_DES_BINDING_*_WIDTHS` settings select block, CBC, CTR, OFB, and CFB
operations for the Rust binding. The C DES mode options continue to select the public C
cipher-mode API.

ISO 9797 uses separate `TINY_CRYPTO_DES_ISO9797_*_PADDINGS` options for each
algorithm, key width, and operation. With `TINY_CRYPTO_DES_ENABLE_ISO9797` on,
the default is `all`. Set an unused combination to `off`.
`aligned` selects the unpadded operation for nonempty block-aligned messages.

Set `TINY_CRYPTO_AES_KW_WRAP_WIDTHS`, `TINY_CRYPTO_AES_KW_UNWRAP_WIDTHS`,
`TINY_CRYPTO_AES_KWP_WRAP_WIDTHS`, and `TINY_CRYPTO_AES_KWP_UNWRAP_WIDTHS` independently.
`configured` follows `TINY_CRYPTO_AES_DYNAMIC_WIDTHS` in a dynamic build and
`TINY_CRYPTO_AES_KEY_BITS` otherwise. `none` omits the operation.

`TINY_CRYPTO_AES_GCM_GHASH_MODE=profile` selects `auto` for the default and mini builds, `bitwise`
for micro and `wide` for desktop. `fast-table` uses key-dependent table lookups and adds 256 bytes
to each GCM context. `TINY_CRYPTO_AES_TINY=ON`, the micro default, rejects `fast-table` at
configuration time. `hardware` needs a platform GHASH hook, declared in `aes.h`.

## Build and test options

| Option                         | Default                              | Purpose                                      |
| ------------------------------ | ------------------------------------ | -------------------------------------------- |
| `TINY_CRYPTO_BUILD_TESTS`      | ON at top level, OFF as a subproject | Host tests                                   |
| `TINY_CRYPTO_BUILD_BENCHMARKS` | ON at top level, OFF as a subproject | Host benchmarks for the selected profile     |
| `TINY_CRYPTO_BUILD_FUZZERS`    | OFF                                  | libFuzzer targets, Clang only                |
| `TINY_CRYPTO_SANITIZE`         | empty                                | Test sanitizers, such as `address,undefined` |
| `TINY_CRYPTO_TEST_FULL`        | OFF                                  | Run the checked-in CAVP corpora              |
| `TINY_CRYPTO_TEST_NULL_GUARD`  | OFF                                  | Repeat C test calls with NULL arguments      |
| `TINY_CRYPTO_TEST_OPENSSL`     | OFF                                  | OpenSSL 3 cross-checks                       |
| `TINY_CRYPTO_TEST_PIV_CARD`    | OFF                                  | PIV card hardware tests over PC/SC           |

[Running the tests](testing.md#test-options) lists the corpus and fixture options.
