<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Changelog

## Unreleased

### Added

- `TINY_CRYPTO_ENABLE_CRC` builds `TC_CRC32_update` and `TC_CRC16_update`, the CRC-32 and
  ISO/IEC 14443-3 CRC-16 checksums over a caller-owned register. GZIP decoding shares the
  CRC-32 implementation.
- `TC_AES_CMAC_set_iv` and `TC_DES_CMAC_set_iv` load a caller-supplied chaining value into a
  streaming CMAC context for protocols that chain tags across frames.
- `TC_DES_CBC_encrypt_inverse` and `TC_DES_CBC_decrypt_inverse` run CBC with the block
  primitive swapped, as some card protocols require.
- `TINY_CRYPTO_ENABLE_AN10922` builds `TC_AN10922_diversify`, AN10922 key diversification over
  AES-128 CMAC and TDEA CMAC.
- `TINY_CRYPTO_RSA_WORD_MODE` and `TINY_CRYPTO_EC_WORD_MODE` select 64-bit limbs with a 128-bit
  intermediate product on compilers that provide `unsigned __int128`. The 8-bit and 32-bit limbs
  remain the default for every resource profile.
- `TINY_CRYPTO_MP_MONTGOMERY_MODE` selects a Montgomery multiplication that reduces in the same
  pass over the operands. The separated multiply and reduction remains the default.
- `TINY_CRYPTO_RSA_POWER_MODE` selects 4-bit window exponentiation for the private RSA operations
  over a masked table in the caller's workspace, which grows by sixteen limb arrays. The binary
  ladder remains the default.
- `TINY_CRYPTO_EC_VERIFY_MODE` selects one joint double-and-add for ECDSA verification, which adds
  three field slots to `TC_EC_workspace`. Two sequential multiplications remain the default.
- `TINY_CRYPTO_AES_SBOX_MODE` gains `packed`, the algebraic S-box over four bytes in one 32-bit
  word, and `runtime-words`, the RAM table scanned one word at a time. Constant-time remains the
  default.
- `TINY_CRYPTO_KMAC_KECCAK_MODE` selects read-only tables for the Keccak round constants and lane
  offsets. The computed schedule remains the default.

### Changed

- The `desfire` application target adds AES ECB, AES-CMAC, DES-CMAC, AN10922 and CRC, so an
  application needs no MAC or checksum code of its own.
- `TC_AES_dynamic_key` records whether it holds a key, so storage that was never keyed is
  rejected, the CMAC contexts keep one subkey, and `TC_EC_workspace` holds fewer field slots.
  Rebuild consumers, because this changes the dynamic key, CMAC context, GCM context and EC
  workspace layouts.
- The AVR resource budgets in `tests/budgets/avr.json` are measured and enforced with avr-gcc 16,
  and `tools/measure_avr_resources.py --check` rejects another major version unless
  `--allow-compiler-mismatch` is passed. `--write-budgets` re-derives the ceilings from a
  measurement. The benchmark report finds the Pico SDK at `build-tools/pico-sdk` and the Arm
  compiler in the PlatformIO package without `PICO_SDK_PATH` or `PICO_TOOLCHAIN_PATH`.

### Fixed

- The DES CBC, CTR and OFB functions clear the context after a block cipher failure, as the
  AES functions do and the block cipher mode contract states.
- RSA private key validation reads the half-width fields and checks the factor widths in time
  that depends only on the key size.
- The DES round function and block cipher wipe their key-dependent intermediates before
  returning.
- Deterministic ECDSA signing runs the argument and work budget checks before deriving the
  nonce, so a rejected call leaves the workspace, signature and budget unchanged.
- DES weak-key and equal-component bundle checks run every comparison the key length selects
  and combine the results without branching.
- The Montgomery constant R² is computed with a doubling count that depends only on the
  modulus width, so a private RSA operation no longer branches on the top bit of a prime.
- The Miller-Rabin witness check masks bit zero at the limb width, so a 64-bit-limb build no
  longer resamples a witness whose low limb has only bits above 31 set.

## 2.1.0

### Added

- `TINY_CRYPTO_DES_SBOX_MODE` selects the constant-time algebraic DES S-box implementation or
  the faster combined lookup tables. Constant-time is the default for every resource profile.
- `TC_X509_PATH_PURPOSE_TARGET_ONLY` applies the requested extended key usage purpose to the
  target certificate while continuing to parse and validate issuer extended key usages.

### Changed

- Fast DES builds use pre-expanded round keys to reduce round processing. Rebuild consumers
  with the same S-box configuration as the library because this setting affects DES context
  layout.

### Fixed

- Reject CRL source entries containing unparsed trailing fields.
- Apply the delegated OCSP signing purpose to the responder certificate without requiring
  that purpose on its issuing CA certificates.
- Check ECDSA curve sizes against temporary buffer capacity before processing external
  randomness.
- Generate null-argument probes for public API calls inside workflow test functions.

## 2.0.0

2.0 changes public interfaces across the library. See [migrating to 2.0](docs/migration-2.0.md).

### Added

- SP 800-90A Hash_DRBG, HMAC_DRBG and CTR_DRBG.
- AES-KW and AES-KWP.
- KMAC256, HKDF and SSKDF.
- ISO/IEC 9797-1 MAC algorithms 1 and 3.
- Raw RSA operations and RSA-4096.
- RFC 6979 deterministic ECDSA signing, with a separate external-random interface.
- The card and credential layer: ISO/IEC 7816-4 APDU handling, PIV commands, secure messaging,
  VCI, object readers, the catalog and inventory, key proofs, card inspection, OCSP, CRLs,
  trust-anchor controls, CMS validation and credential policy.
- C++ wrappers for the cryptographic operations, TLV, APDU, PIV commands, secure messaging,
  the inventory and card checks.
- `TINY_CRYPTO_TARGET` application targets: `full` builds every algorithm and format, `piv`
  builds SP 800-73-5 with the SP 800-78-5 algorithms, `twic` adds the TWIC Legacy and NEXGEN
  support, and `desfire` builds the MIFARE DESFire primitives used by dfc-core. See
  [application targets](docs/targets.md).
- `TINY_CRYPTO_ENABLE_TWIC` selects TWIC card support in the PIV modules. The TWIC rules live
  in the `twic_*` sources, so a PIV build compiles no TWIC code.
- `TINY_CRYPTO_TEST_NULL_GUARD` repeats every public C call in the tests with each pointer
  argument set to NULL under the sanitizers.

### Changed

- Byte inputs use `TC_bytes` and outputs `TC_buffer`. Operation statuses share `TC_result`.
- Workspaces, cleanup, overlap and failure behavior follow common conventions. Spans and
  written regions follow one storage rule, which also rejects ranges that wrap the address
  space.
- Short authentication tags use explicit `_short_tag` entry points. HMAC and KMAC tags meet
  the RFC 2104 and SP 800-185 length floors, with short tags down to 32 bits (SP 800-107
  Rev. 1).
- Stateful contexts clear keyed state after a failed initialization or finalization.
- Private RSA operations check the complete work budget before processing secret values.
- RSA-1024, P-192 and the TDEA-CMAC KBKDF PRF are build options that the predefined targets
  select.
- Authenticated revocation from OCSP or a CRL takes precedence over a good result.
- `TC_PIV_CMS_BIOMETRIC_LEGACY` is now `TC_PIV_CMS_BIOMETRIC_FIPS201_1`, and the
  `twic_authenticate` option `--legacy-biometric-signature` is now
  `--fips201-1-biometric-signature`.
- `TC_CHUID_PROFILE_LEGACY_KEY_MAP` is now `TC_CHUID_PROFILE_PIV_SP800_73_4`. The PIV CHUID
  profile applies the SP 800-73-5 fields and UUID versions.
- The APDU channel rejects answers longer than Ne (ISO/IEC 7816-4 section 5.1), and
  ISO/IEC 7816-4 TLV length fields above five bytes are INVALID.
- A failed SELECT or a reselection keeps the selected application and its security state
  (SP 800-73-5 Part 2 section 3.1.1).

### Removed

- `TC_ZEROIZE` and `TC_STRICT`. Argument checks and secret wiping are unconditional.
- The 1.x CMake option names. `retired_options` in `cmake/features.json` maps each to its
  replacement.
- The `piv-acu` and `piv-pd` targets. Use `piv` or `twic`.

## 1.0.1

- Adds embedded PIV/TWIC validation, PKI support, and target benchmarks.

## 1.0.0

- Initial release.
