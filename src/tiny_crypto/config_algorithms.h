/*
 * SPDX-FileCopyrightText: Mistial Dev
 * SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/* Algorithm selection, digest interfaces and HMAC.
 * Configuration: docs/configuration.md. Contracts: docs/api.md. */
#ifndef TINY_CRYPTO_CONFIG_RESOLVING
#include "config.h"
#else

/* Algorithm selection. Disabled translation units can be omitted entirely by
 * CMake, while these values also gate the umbrella headers. */
#ifndef TC_ENABLE_AES
#define TC_ENABLE_AES TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
/** Deprecated: TDEA is disallowed for new encryption and kept for legacy processing (NIST SP
 * 800-131A Rev. 2 section 2). */
#ifndef TC_ENABLE_DES
#define TC_ENABLE_DES TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
/** Deprecated: SHA-1 is disallowed for signature generation and legacy for verification (NIST SP
 * 800-131A Rev. 2 section 9). */
#ifndef TC_ENABLE_SHA1
#define TC_ENABLE_SHA1 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_SHA224
#define TC_ENABLE_SHA224 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_SHA256
#define TC_ENABLE_SHA256 TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_ENABLE_SHA384
#define TC_ENABLE_SHA384 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_SHA512
#define TC_ENABLE_SHA512 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
/** Deprecated: SHA-1 is disallowed for signature generation and legacy for verification (NIST SP
 * 800-131A Rev. 2 section 9). */
#ifndef TC_SHA1_PUBLIC
#define TC_SHA1_PUBLIC TC_ENABLE_SHA1
#endif
/** Deprecated: SHA-1 is disallowed for signature generation and legacy for verification (NIST SP
 * 800-131A Rev. 2 section 9). */
#ifndef TC_SHA1_PUBLIC_ONESHOT
#define TC_SHA1_PUBLIC_ONESHOT TC_SHA1_PUBLIC
#endif
/** Deprecated: SHA-1 is disallowed for signature generation and legacy for verification (NIST SP
 * 800-131A Rev. 2 section 9). */
#ifndef TC_SHA1_PUBLIC_STREAM
#define TC_SHA1_PUBLIC_STREAM TC_SHA1_PUBLIC
#endif
#if (TC_SHA1_PUBLIC || TC_SHA1_PUBLIC_ONESHOT || TC_SHA1_PUBLIC_STREAM) && !TC_ENABLE_SHA1
#error "Public SHA-1 requires its engine"
#endif
#ifndef TC_SHA224_PUBLIC
#define TC_SHA224_PUBLIC TC_ENABLE_SHA224
#endif
#ifndef TC_SHA224_PUBLIC_ONESHOT
#define TC_SHA224_PUBLIC_ONESHOT TC_SHA224_PUBLIC
#endif
#ifndef TC_SHA224_PUBLIC_STREAM
#define TC_SHA224_PUBLIC_STREAM TC_SHA224_PUBLIC
#endif
#if (TC_SHA224_PUBLIC || TC_SHA224_PUBLIC_ONESHOT || TC_SHA224_PUBLIC_STREAM) && !TC_ENABLE_SHA224
#error "Public SHA-224 requires its engine"
#endif
#ifndef TC_SHA256_PUBLIC
#define TC_SHA256_PUBLIC TC_ENABLE_SHA256
#endif
#ifndef TC_SHA256_PUBLIC_ONESHOT
#define TC_SHA256_PUBLIC_ONESHOT TC_SHA256_PUBLIC
#endif
#ifndef TC_SHA256_HARDWARE_DIGEST
#define TC_SHA256_HARDWARE_DIGEST TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_SHA256_HARDWARE_DIGEST != 0 && TC_SHA256_HARDWARE_DIGEST != 1
#error "TC_SHA256_HARDWARE_DIGEST must be 0 or 1"
#endif
#if TC_SHA256_HARDWARE_DIGEST && !TC_ENABLE_SHA256
#error "TC_SHA256_HARDWARE_DIGEST requires SHA-256"
#endif
#ifndef TC_SHA256_PUBLIC_STREAM
#define TC_SHA256_PUBLIC_STREAM TC_SHA256_PUBLIC
#endif
#if (TC_SHA256_PUBLIC || TC_SHA256_PUBLIC_ONESHOT || TC_SHA256_PUBLIC_STREAM) && !TC_ENABLE_SHA256
#error "Public SHA-256 requires its engine"
#endif
#ifndef TC_SHA384_PUBLIC
#define TC_SHA384_PUBLIC TC_ENABLE_SHA384
#endif
#ifndef TC_SHA384_PUBLIC_ONESHOT
#define TC_SHA384_PUBLIC_ONESHOT TC_SHA384_PUBLIC
#endif
#ifndef TC_SHA384_PUBLIC_STREAM
#define TC_SHA384_PUBLIC_STREAM TC_SHA384_PUBLIC
#endif
#if (TC_SHA384_PUBLIC || TC_SHA384_PUBLIC_ONESHOT || TC_SHA384_PUBLIC_STREAM) && !TC_ENABLE_SHA384
#error "Public SHA-384 requires its engine"
#endif
#ifndef TC_SHA512_PUBLIC
#define TC_SHA512_PUBLIC TC_ENABLE_SHA512
#endif
#ifndef TC_SHA512_PUBLIC_ONESHOT
#define TC_SHA512_PUBLIC_ONESHOT TC_SHA512_PUBLIC
#endif
#ifndef TC_SHA512_HARDWARE_DIGEST
#define TC_SHA512_HARDWARE_DIGEST TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_SHA512_HARDWARE_DIGEST != 0 && TC_SHA512_HARDWARE_DIGEST != 1
#error "TC_SHA512_HARDWARE_DIGEST must be 0 or 1"
#endif
#if TC_SHA512_HARDWARE_DIGEST && !TC_ENABLE_SHA512
#error "TC_SHA512_HARDWARE_DIGEST requires SHA-512"
#endif
#ifndef TC_SHA512_PUBLIC_STREAM
#define TC_SHA512_PUBLIC_STREAM TC_SHA512_PUBLIC
#endif
#if (TC_SHA512_PUBLIC || TC_SHA512_PUBLIC_ONESHOT || TC_SHA512_PUBLIC_STREAM) && !TC_ENABLE_SHA512
#error "Public SHA-512 requires its engine"
#endif
#ifndef TC_ENABLE_HMAC
#define TC_ENABLE_HMAC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
/* The aggregate setting supplies the default for each generation form. */
#ifndef TC_HMAC_SHA1_GENERATE
#define TC_HMAC_SHA1_GENERATE TC_ENABLE_SHA1
#endif
#ifndef TC_HMAC_SHA1_GENERATE_ONESHOT
#define TC_HMAC_SHA1_GENERATE_ONESHOT TC_HMAC_SHA1_GENERATE
#endif
#ifndef TC_HMAC_SHA1_GENERATE_STREAM
#define TC_HMAC_SHA1_GENERATE_STREAM TC_HMAC_SHA1_GENERATE
#endif
#ifndef TC_HMAC_SHA1_VERIFY
#define TC_HMAC_SHA1_VERIFY TC_ENABLE_SHA1
#endif
#ifndef TC_HMAC_SHA224_GENERATE
#define TC_HMAC_SHA224_GENERATE TC_ENABLE_SHA224
#endif
#ifndef TC_HMAC_SHA224_GENERATE_ONESHOT
#define TC_HMAC_SHA224_GENERATE_ONESHOT TC_HMAC_SHA224_GENERATE
#endif
#ifndef TC_HMAC_SHA224_GENERATE_STREAM
#define TC_HMAC_SHA224_GENERATE_STREAM TC_HMAC_SHA224_GENERATE
#endif
#ifndef TC_HMAC_SHA224_VERIFY
#define TC_HMAC_SHA224_VERIFY TC_ENABLE_SHA224
#endif
#ifndef TC_HMAC_SHA256_GENERATE
#define TC_HMAC_SHA256_GENERATE TC_ENABLE_SHA256
#endif
#ifndef TC_HMAC_SHA256_GENERATE_ONESHOT
#define TC_HMAC_SHA256_GENERATE_ONESHOT TC_HMAC_SHA256_GENERATE
#endif
#ifndef TC_HMAC_SHA256_GENERATE_STREAM
#define TC_HMAC_SHA256_GENERATE_STREAM TC_HMAC_SHA256_GENERATE
#endif
#ifndef TC_HMAC_SHA256_VERIFY
#define TC_HMAC_SHA256_VERIFY TC_ENABLE_SHA256
#endif
#ifndef TC_HMAC_SHA384_GENERATE
#define TC_HMAC_SHA384_GENERATE TC_ENABLE_SHA384
#endif
#ifndef TC_HMAC_SHA384_GENERATE_ONESHOT
#define TC_HMAC_SHA384_GENERATE_ONESHOT TC_HMAC_SHA384_GENERATE
#endif
#ifndef TC_HMAC_SHA384_GENERATE_STREAM
#define TC_HMAC_SHA384_GENERATE_STREAM TC_HMAC_SHA384_GENERATE
#endif
#ifndef TC_HMAC_SHA384_VERIFY
#define TC_HMAC_SHA384_VERIFY TC_ENABLE_SHA384
#endif
#ifndef TC_HMAC_SHA512_GENERATE
#define TC_HMAC_SHA512_GENERATE TC_ENABLE_SHA512
#endif
#ifndef TC_HMAC_SHA256_HARDWARE_DIGEST
#define TC_HMAC_SHA256_HARDWARE_DIGEST TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_HMAC_SHA256_HARDWARE_DIGEST != 0 && TC_HMAC_SHA256_HARDWARE_DIGEST != 1
#error "TC_HMAC_SHA256_HARDWARE_DIGEST must be 0 or 1"
#endif
#if TC_HMAC_SHA256_HARDWARE_DIGEST && (!TC_ENABLE_HMAC || !TC_ENABLE_SHA256)
#error "TC_HMAC_SHA256_HARDWARE_DIGEST requires HMAC-SHA-256"
#endif
#ifndef TC_HMAC_SHA512_HARDWARE_DIGEST
#define TC_HMAC_SHA512_HARDWARE_DIGEST TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_HMAC_SHA512_HARDWARE_DIGEST != 0 && TC_HMAC_SHA512_HARDWARE_DIGEST != 1
#error "TC_HMAC_SHA512_HARDWARE_DIGEST must be 0 or 1"
#endif
#if TC_HMAC_SHA512_HARDWARE_DIGEST && (!TC_ENABLE_HMAC || !TC_ENABLE_SHA512)
#error "TC_HMAC_SHA512_HARDWARE_DIGEST requires HMAC-SHA-512"
#endif
#ifndef TC_HMAC_SHA512_GENERATE_ONESHOT
#define TC_HMAC_SHA512_GENERATE_ONESHOT TC_HMAC_SHA512_GENERATE
#endif
#ifndef TC_HMAC_SHA512_GENERATE_STREAM
#define TC_HMAC_SHA512_GENERATE_STREAM TC_HMAC_SHA512_GENERATE
#endif
#ifndef TC_HMAC_SHA512_VERIFY
#define TC_HMAC_SHA512_VERIFY TC_ENABLE_SHA512
#endif
/* Public operations can be selected independently of shared HMAC consumers. */
#define TC_HMAC_CAN_GENERATE_ONESHOT(hash)                                                         \
  (TC_ENABLE_HMAC && TC_ENABLE_##hash && TC_HMAC_##hash##_GENERATE_ONESHOT)
#define TC_HMAC_CAN_GENERATE_STREAM(hash)                                                          \
  (TC_ENABLE_HMAC && TC_ENABLE_##hash && TC_HMAC_##hash##_GENERATE_STREAM)
#define TC_HMAC_CAN_GENERATE(hash)                                                                 \
  (TC_HMAC_CAN_GENERATE_ONESHOT(hash) || TC_HMAC_CAN_GENERATE_STREAM(hash))
#define TC_HMAC_CAN_VERIFY(hash) (TC_ENABLE_HMAC && TC_ENABLE_##hash && TC_HMAC_##hash##_VERIFY)
#ifndef TC_ENABLE_KMAC256
#define TC_ENABLE_KMAC256 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_KMAC256_GENERATE
#define TC_KMAC256_GENERATE TC_ENABLE_KMAC256
#endif
#ifndef TC_KMAC256_GENERATE_ONESHOT
#define TC_KMAC256_GENERATE_ONESHOT TC_KMAC256_GENERATE
#endif
#ifndef TC_KMAC256_GENERATE_STREAM
#define TC_KMAC256_GENERATE_STREAM TC_KMAC256_GENERATE
#endif
#ifndef TC_KMAC256_VERIFY
#define TC_KMAC256_VERIFY TC_ENABLE_KMAC256
#endif
#define TC_KMAC256_CAN_GENERATE_ONESHOT (TC_ENABLE_KMAC256 && TC_KMAC256_GENERATE_ONESHOT)
#define TC_KMAC256_CAN_GENERATE_STREAM (TC_ENABLE_KMAC256 && TC_KMAC256_GENERATE_STREAM)
#define TC_KMAC256_CAN_GENERATE (TC_KMAC256_CAN_GENERATE_ONESHOT || TC_KMAC256_CAN_GENERATE_STREAM)
#define TC_KMAC256_CAN_VERIFY (TC_ENABLE_KMAC256 && TC_KMAC256_VERIFY)
#if TC_ENABLE_KMAC256 && !(TC_KMAC256_CAN_GENERATE || TC_KMAC256_CAN_VERIFY)
#error "KMAC256 requires generation or verification"
#endif
/* EdDSA signature verification (RFC 8032, FIPS 186-5 section 7). Both curves
 * are off in every resource profile and application target. */
#ifndef TC_ENABLE_ED25519
#define TC_ENABLE_ED25519 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_ED448
#define TC_ENABLE_ED448 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_ED25519 != 0 && TC_ENABLE_ED25519 != 1
#error "TC_ENABLE_ED25519 must be 0 or 1"
#endif
#if TC_ENABLE_ED448 != 0 && TC_ENABLE_ED448 != 1
#error "TC_ENABLE_ED448 must be 0 or 1"
#endif
#if TC_ENABLE_ED25519 && !TC_ENABLE_SHA512
#error "Ed25519 requires TC_ENABLE_SHA512"
#endif
/* ML-DSA signature verification (FIPS 204). The full target turns it on. The
 * three parameter sets follow TC_ENABLE_ML_DSA unless set one by one. */
#ifndef TC_ENABLE_ML_DSA
#define TC_ENABLE_ML_DSA TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_MLDSA_ENABLE_44
#define TC_MLDSA_ENABLE_44 TC_ENABLE_ML_DSA
#endif
#ifndef TC_MLDSA_ENABLE_65
#define TC_MLDSA_ENABLE_65 TC_ENABLE_ML_DSA
#endif
#ifndef TC_MLDSA_ENABLE_87
#define TC_MLDSA_ENABLE_87 TC_ENABLE_ML_DSA
#endif
#if TC_ENABLE_ML_DSA != 0 && TC_ENABLE_ML_DSA != 1
#error "TC_ENABLE_ML_DSA must be 0 or 1"
#endif
#if TC_MLDSA_ENABLE_44 != 0 && TC_MLDSA_ENABLE_44 != 1
#error "TC_MLDSA_ENABLE_44 must be 0 or 1"
#endif
#if TC_MLDSA_ENABLE_65 != 0 && TC_MLDSA_ENABLE_65 != 1
#error "TC_MLDSA_ENABLE_65 must be 0 or 1"
#endif
#if TC_MLDSA_ENABLE_87 != 0 && TC_MLDSA_ENABLE_87 != 1
#error "TC_MLDSA_ENABLE_87 must be 0 or 1"
#endif
#if TC_ENABLE_ML_DSA && !(TC_MLDSA_ENABLE_44 || TC_MLDSA_ENABLE_65 || TC_MLDSA_ENABLE_87)
#error "ML-DSA requires a parameter set"
#endif
/* Schemes that sign the message itself, and the SHAKE256 content digest that
 * CMS signers of Ed448 and ML-DSA keys name. */
#define TC_HAS_MESSAGE_SIGNATURES (TC_ENABLE_ED25519 || TC_ENABLE_ED448 || TC_ENABLE_ML_DSA)
#define TC_HAS_SHAKE256_DIGEST (TC_ENABLE_ED448 || TC_ENABLE_ML_DSA)
/* Keccak-f[1600] round schedule:
 *   TC_KMAC_KECCAK_MODE_COMPACT - LFSR round constants and computed rho and
 *     pi offsets (default)
 *   TC_KMAC_KECCAK_MODE_TABLE - round constants and offsets in read-only tables
 */
#define TC_KMAC_KECCAK_MODE_COMPACT 1
#define TC_KMAC_KECCAK_MODE_TABLE 2
#ifndef TC_KMAC_KECCAK_MODE
#define TC_KMAC_KECCAK_MODE TC_KMAC_KECCAK_MODE_COMPACT
#endif
#if TC_ENABLE_AES != 0 && TC_ENABLE_AES != 1
#error "TC_ENABLE_AES must be 0 or 1"
#endif
#if TC_ENABLE_DES != 0 && TC_ENABLE_DES != 1
#error "TC_ENABLE_DES must be 0 or 1"
#endif
#if TC_ENABLE_SHA1 != 0 && TC_ENABLE_SHA1 != 1
#error "TC_ENABLE_SHA1 must be 0 or 1"
#endif
#if TC_ENABLE_SHA224 != 0 && TC_ENABLE_SHA224 != 1
#error "TC_ENABLE_SHA224 must be 0 or 1"
#endif
#if TC_ENABLE_SHA256 != 0 && TC_ENABLE_SHA256 != 1
#error "TC_ENABLE_SHA256 must be 0 or 1"
#endif
#if TC_ENABLE_SHA384 != 0 && TC_ENABLE_SHA384 != 1
#error "TC_ENABLE_SHA384 must be 0 or 1"
#endif
#if TC_ENABLE_SHA512 != 0 && TC_ENABLE_SHA512 != 1
#error "TC_ENABLE_SHA512 must be 0 or 1"
#endif
#if TC_ENABLE_HMAC != 0 && TC_ENABLE_HMAC != 1
#error "TC_ENABLE_HMAC must be 0 or 1"
#endif
#if TC_ENABLE_KMAC256 != 0 && TC_ENABLE_KMAC256 != 1
#error "TC_ENABLE_KMAC256 must be 0 or 1"
#endif
#if TC_KMAC_KECCAK_MODE != TC_KMAC_KECCAK_MODE_COMPACT &&                                          \
    TC_KMAC_KECCAK_MODE != TC_KMAC_KECCAK_MODE_TABLE
#error "TC_KMAC_KECCAK_MODE must be TC_KMAC_KECCAK_MODE_COMPACT or TC_KMAC_KECCAK_MODE_TABLE"
#endif
#if TC_ENABLE_HMAC && !(TC_ENABLE_SHA1 || TC_ENABLE_SHA224 || TC_ENABLE_SHA256 ||                  \
                        TC_ENABLE_SHA384 || TC_ENABLE_SHA512)
#error "HMAC requires an enabled SHA algorithm"
#endif
#define TC_HMAC_MISSING_SHA(bits)                                                                  \
  (!TC_ENABLE_SHA##bits && (TC_HMAC_SHA##bits##_GENERATE_ONESHOT ||                                \
                            TC_HMAC_SHA##bits##_GENERATE_STREAM || TC_HMAC_SHA##bits##_VERIFY))
#if TC_ENABLE_HMAC &&                                                                              \
    (TC_HMAC_MISSING_SHA(1) || TC_HMAC_MISSING_SHA(224) || TC_HMAC_MISSING_SHA(256) ||             \
     TC_HMAC_MISSING_SHA(384) || TC_HMAC_MISSING_SHA(512))
#error "Selected HMAC operations require their matching SHA algorithm"
#endif
#undef TC_HMAC_MISSING_SHA

#endif
