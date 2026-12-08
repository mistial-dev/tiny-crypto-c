/*
 * SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/* Build configuration. Each TC_* macro selects an algorithm, mode or
 * implementation, with defaults from the resource profile in
 * resource_profile.h. The checks at the end stop the build with an #error
 * for a value outside its range or a missing dependency.
 * Configuration: cmake/features.json registers each feature macro here. Its
 * CMake option is TINY_CRYPTO_ followed by the macro name without TC_.
 * Contracts: docs/api.md. Options: docs/configuration.md. */
#ifndef TINY_CRYPTO_CONFIG_H_
#define TINY_CRYPTO_CONFIG_H_
/* An installed library records its configuration here, so installed headers
 * match the archive without -D definitions. The quoted form selects the file
 * beside this header. A second include at the end of this header checks
 * consumer definitions against the recorded values. */
#include "build_config.h"
#include <tiny_crypto/resource_profile.h>

/* Algorithm selection. Disabled translation units can be omitted entirely by
 * CMake, while these values also gate the umbrella headers. */
#ifndef TC_ENABLE_AES
#define TC_ENABLE_AES TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_ENABLE_DES
#define TC_ENABLE_DES TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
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
#ifndef TC_SHA1_PUBLIC
#define TC_SHA1_PUBLIC TC_ENABLE_SHA1
#endif
#ifndef TC_SHA1_PUBLIC_ONESHOT
#define TC_SHA1_PUBLIC_ONESHOT TC_SHA1_PUBLIC
#endif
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
/* TLV framing is independent of the cryptographic algorithms. DER adds typed
 * value checks; BER and incremental entry points are optional. Parser bounds
 * checks are always on. */
#ifndef TC_ENABLE_TLV
#define TC_ENABLE_TLV TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_DER
#define TC_ENABLE_DER TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
/* Individual DER interfaces. Typed object readers retain their private
 * dependencies. */
#define TC_DER_OP_INTEGER (1UL << 0)
#define TC_DER_OP_POSITIVE_INTEGER (1UL << 1)
#define TC_DER_OP_INTEGER_CONTENTS (1UL << 2)
#define TC_DER_OP_UINT32 (1UL << 3)
#define TC_DER_OP_UINT32_CONTENTS (1UL << 4)
#define TC_DER_OP_BIT_STRING (1UL << 5)
#define TC_DER_OP_OID (1UL << 6)
#define TC_DER_OP_OID_CONTENTS (1UL << 7)
#define TC_DER_OP_BOOLEAN (1UL << 8)
#define TC_DER_OP_NULL (1UL << 9)
#define TC_DER_OP_SEQUENCE (1UL << 10)
#define TC_DER_OP_SET (1UL << 11)
#define TC_DER_OP_ALGORITHM_IDENTIFIER (1UL << 12)
#define TC_DER_OP_SUBJECT_PUBLIC_KEY (1UL << 13)
#define TC_DER_OP_PRIVATE_KEY_INFO (1UL << 14)
#define TC_DER_OP_RSA_PUBLIC (1UL << 15)
#define TC_DER_OP_RSA_PRIVATE (1UL << 16)
#define TC_DER_OP_ECDSA_SIGNATURE (1UL << 17)
#define TC_DER_OP_RSA_KEY_READ (1UL << 18)
#define TC_DER_OP_RSA_KEY_SIGNATURE_CHECK (1UL << 19)
#define TC_DER_OP_ALL ((1UL << 20) - 1)
#ifndef TC_DER_OPERATIONS
#define TC_DER_OPERATIONS TC_DER_OP_ALL
#endif
#if (TC_DER_OPERATIONS & ~TC_DER_OP_ALL) ||                                                        \
    (!TC_ENABLE_DER && TC_DER_OPERATIONS && TC_DER_OPERATIONS != TC_DER_OP_ALL)
#error "Invalid DER operation selection or DER support is disabled"
#endif
#ifndef TC_ENABLE_EAC_CVC
#define TC_ENABLE_EAC_CVC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_EAC_CVC != 0 && TC_ENABLE_EAC_CVC != 1
#error "TC_ENABLE_EAC_CVC must be 0 or 1"
#endif
#ifndef TC_ENABLE_EAC_CVC_READ
#define TC_ENABLE_EAC_CVC_READ TC_ENABLE_EAC_CVC
#endif
#ifndef TC_ENABLE_EAC_CVC_PUBLIC_KEY
#define TC_ENABLE_EAC_CVC_PUBLIC_KEY TC_ENABLE_EAC_CVC
#endif
#ifndef TC_ENABLE_EAC_CVC_EXTENSIONS
#define TC_ENABLE_EAC_CVC_EXTENSIONS TC_ENABLE_EAC_CVC
#endif
#ifndef TC_ENABLE_EAC_CVC_CHECK_ENCODING
#define TC_ENABLE_EAC_CVC_CHECK_ENCODING TC_ENABLE_EAC_CVC
#endif
#if (TC_ENABLE_EAC_CVC_READ != 0 && TC_ENABLE_EAC_CVC_READ != 1) ||                                \
    (TC_ENABLE_EAC_CVC_PUBLIC_KEY != 0 && TC_ENABLE_EAC_CVC_PUBLIC_KEY != 1) ||                    \
    (TC_ENABLE_EAC_CVC_EXTENSIONS != 0 && TC_ENABLE_EAC_CVC_EXTENSIONS != 1) ||                    \
    (TC_ENABLE_EAC_CVC_CHECK_ENCODING != 0 && TC_ENABLE_EAC_CVC_CHECK_ENCODING != 1)
#error "EAC CVC operation switches must be 0 or 1"
#endif
#define TC_EAC_CVC_NEEDS_PARSING                                                                   \
  (TC_ENABLE_EAC_CVC_READ || TC_ENABLE_EAC_CVC_PUBLIC_KEY || TC_ENABLE_EAC_CVC_EXTENSIONS)
#if TC_EAC_CVC_NEEDS_PARSING && !TC_ENABLE_DER
#error "EAC CVC parsing requires TC_ENABLE_DER"
#endif
#ifndef TC_ENABLE_PIV_CVC
#define TC_ENABLE_PIV_CVC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_PIV_CVC != 0 && TC_ENABLE_PIV_CVC != 1
#error "TC_ENABLE_PIV_CVC must be 0 or 1"
#endif
#if TC_ENABLE_PIV_CVC && !TC_ENABLE_DER
#error "PIV CVC parsing requires DER"
#endif
#ifndef TC_ENABLE_PIV_CVC_VERIFY_P256
#define TC_ENABLE_PIV_CVC_VERIFY_P256 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_PIV_CVC_VERIFY_P384
#define TC_ENABLE_PIV_CVC_VERIFY_P384 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_PIV_CVC_VERIFY_INTERMEDIATE
#define TC_ENABLE_PIV_CVC_VERIFY_INTERMEDIATE TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if (TC_ENABLE_PIV_CVC_VERIFY_P256 != 0 && TC_ENABLE_PIV_CVC_VERIFY_P256 != 1) ||                  \
    (TC_ENABLE_PIV_CVC_VERIFY_P384 != 0 && TC_ENABLE_PIV_CVC_VERIFY_P384 != 1) ||                  \
    (TC_ENABLE_PIV_CVC_VERIFY_INTERMEDIATE != 0 && TC_ENABLE_PIV_CVC_VERIFY_INTERMEDIATE != 1)
#error "PIV CVC verification switches must be 0 or 1"
#endif
#define TC_PIV_CVC_VERIFY_BUNDLE (TC_ENABLE_PIV_CVC && TC_ENABLE_X509)
#define TC_PIV_CVC_VERIFY_STANDALONE                                                               \
  (TC_ENABLE_PIV_CVC_VERIFY_P256 || TC_ENABLE_PIV_CVC_VERIFY_P384)
#define TC_PIV_CVC_NEEDS_VERIFY (TC_PIV_CVC_VERIFY_BUNDLE || TC_PIV_CVC_VERIFY_STANDALONE)
#define TC_PIV_CVC_VERIFY_HAS_P256                                                                 \
  (TC_PIV_CVC_VERIFY_STANDALONE ? TC_ENABLE_PIV_CVC_VERIFY_P256 : TC_PIV_CVC_VERIFY_BUNDLE)
#define TC_PIV_CVC_VERIFY_HAS_P384                                                                 \
  (TC_PIV_CVC_VERIFY_STANDALONE ? TC_ENABLE_PIV_CVC_VERIFY_P384 : TC_PIV_CVC_VERIFY_BUNDLE)
#define TC_PIV_CVC_NEEDS_READ (TC_ENABLE_PIV_CVC || TC_PIV_CVC_NEEDS_VERIFY)
#define TC_PIV_CVC_NEEDS_INTERMEDIATE                                                              \
  (TC_ENABLE_PIV_CVC_VERIFY_INTERMEDIATE ||                                                        \
   (!TC_PIV_CVC_VERIFY_STANDALONE && TC_PIV_CVC_VERIFY_BUNDLE && TC_ENABLE_SHA1))
#ifndef TC_ENABLE_X509
#define TC_ENABLE_X509 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_X509 != 0 && TC_ENABLE_X509 != 1
#error "TC_ENABLE_X509 must be 0 or 1"
#endif
#if TC_ENABLE_X509 && !TC_ENABLE_DER
#error "X.509 parsing requires DER"
#endif
#ifndef TC_ENABLE_X509_CERTIFICATE
#define TC_ENABLE_X509_CERTIFICATE TC_ENABLE_X509
#endif
#if TC_ENABLE_X509_CERTIFICATE != 0 && TC_ENABLE_X509_CERTIFICATE != 1
#error "TC_ENABLE_X509_CERTIFICATE must be 0 or 1"
#endif
#if TC_ENABLE_X509_CERTIFICATE && !TC_ENABLE_DER
#error "X.509 certificate parsing requires DER"
#endif
#if TC_PIV_CVC_VERIFY_STANDALONE && (!TC_ENABLE_X509_CERTIFICATE || !TC_ENABLE_TLV)
#error "PIV CVC verification requires the X.509 certificate reader and TLV"
#endif
#if TC_ENABLE_PIV_CVC_VERIFY_INTERMEDIATE && (!TC_PIV_CVC_NEEDS_VERIFY || !TC_ENABLE_SHA1)
#error "PIV CVC intermediate verification requires a CVC verifier and SHA-1"
#endif
#ifndef TC_X509_EXPOSE_CERTIFICATE_READ
#define TC_X509_EXPOSE_CERTIFICATE_READ TC_ENABLE_X509_CERTIFICATE
#endif
#if (TC_X509_EXPOSE_CERTIFICATE_READ != 0 && TC_X509_EXPOSE_CERTIFICATE_READ != 1) ||              \
    (TC_X509_EXPOSE_CERTIFICATE_READ && !TC_ENABLE_X509_CERTIFICATE)
#error "Public X.509 certificate parsing requires the certificate reader"
#endif
#ifndef TC_ENABLE_TRUST_ANCHOR_FORMAT
#define TC_ENABLE_TRUST_ANCHOR_FORMAT TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_X509_ANCHOR_CONVERSION
#define TC_ENABLE_X509_ANCHOR_CONVERSION TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_X509_STORE_SNAPSHOT
#define TC_ENABLE_X509_STORE_SNAPSHOT TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_X509_STORE_SNAPSHOT != 0 && TC_ENABLE_X509_STORE_SNAPSHOT != 1
#error "X.509 snapshot store switch must be 0 or 1"
#endif
#define TC_X509_NEEDS_STORE_SNAPSHOT (TC_ENABLE_X509_PATH || TC_ENABLE_X509_STORE_SNAPSHOT)
#ifndef TC_ENABLE_X509_PATH_VALIDATE
#define TC_ENABLE_X509_PATH_VALIDATE TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_X509_PATH_VALIDATE != 0 && TC_ENABLE_X509_PATH_VALIDATE != 1
#error "TC_ENABLE_X509_PATH_VALIDATE must be 0 or 1"
#endif
#if TC_ENABLE_X509_PATH_VALIDATE && !TC_ENABLE_DER
#error "Standalone X.509 path validation requires DER"
#endif
#ifndef TC_ENABLE_X509_PATH_DISCOVER
#define TC_ENABLE_X509_PATH_DISCOVER TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_X509_PATH_DISCOVER != 0 && TC_ENABLE_X509_PATH_DISCOVER != 1
#error "TC_ENABLE_X509_PATH_DISCOVER must be 0 or 1"
#endif
#if TC_ENABLE_X509_PATH_DISCOVER && !TC_ENABLE_DER
#error "Standalone X.509 path discovery requires DER"
#endif
#ifndef TC_ENABLE_X509_PATH_DISCOVER_SOURCE
#define TC_ENABLE_X509_PATH_DISCOVER_SOURCE TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_X509_PATH_DISCOVER_SOURCE != 0 && TC_ENABLE_X509_PATH_DISCOVER_SOURCE != 1
#error "TC_ENABLE_X509_PATH_DISCOVER_SOURCE must be 0 or 1"
#endif
#if TC_ENABLE_X509_PATH_DISCOVER_SOURCE && !TC_ENABLE_DER
#error "X.509 path discovery from callbacks requires DER"
#endif
#ifndef TC_ENABLE_X509_OCSP_VERIFY
#define TC_ENABLE_X509_OCSP_VERIFY TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE
#define TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_CMS_SIGNER_PATH
#define TC_ENABLE_CMS_SIGNER_PATH TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_CMS_VALIDATION
#define TC_ENABLE_CMS_VALIDATION TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_CMS_SIGNER_PATH != 0 && TC_ENABLE_CMS_SIGNER_PATH != 1
#error "CMS signer path switch must be 0 or 1"
#endif
#if TC_ENABLE_CMS_SIGNER_PATH && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "CMS signer path requires DER and TLV"
#endif
#ifndef TC_ENABLE_CMS_SIGNED_DATA_PATH
#define TC_ENABLE_CMS_SIGNED_DATA_PATH TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_CMS_SIGNED_DATA_PATH != 0 && TC_ENABLE_CMS_SIGNED_DATA_PATH != 1
#error "CMS SignedData path switch must be 0 or 1"
#endif
#if TC_ENABLE_CMS_SIGNED_DATA_PATH && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "CMS SignedData path requires DER and TLV"
#endif
#define TC_CMS_HAS_STANDALONE_SIGNER_PATH                                                          \
  (TC_ENABLE_CMS_SIGNER_PATH || TC_ENABLE_CMS_SIGNED_DATA_PATH)
#define TC_CMS_NEEDS_SIGNER_PATH (TC_ENABLE_CMS_VALIDATION || TC_CMS_HAS_STANDALONE_SIGNER_PATH)
#define TC_X509_EXPOSE_PATH_SEARCH                                                                 \
  (TC_ENABLE_X509_PATH || TC_ENABLE_X509_PATH_DISCOVER || TC_ENABLE_X509_PATH_DISCOVER_SOURCE)
#define TC_X509_NEEDS_PATH_SEARCH (TC_X509_EXPOSE_PATH_SEARCH || TC_CMS_HAS_STANDALONE_SIGNER_PATH)
#define TC_X509_EXPOSE_ARRAY_SOURCE (TC_ENABLE_X509_PATH_DISCOVER || TC_X509_NEEDS_STORE_SNAPSHOT)
#define TC_X509_NEEDS_ARRAY_SOURCE                                                                 \
  (TC_X509_EXPOSE_ARRAY_SOURCE || TC_ENABLE_X509_OCSP_VERIFY || TC_CMS_HAS_STANDALONE_SIGNER_PATH)
#define TC_X509_NEEDS_PATH                                                                         \
  (TC_X509_NEEDS_PATH_SEARCH || TC_ENABLE_X509_PATH_VALIDATE || TC_ENABLE_X509_OCSP_VERIFY)
#define TC_X509_NEEDS_PATH_WORKSPACE                                                               \
  (TC_X509_NEEDS_PATH || TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE)
#if TC_ENABLE_X509_ANCHOR_CONVERSION != 0 && TC_ENABLE_X509_ANCHOR_CONVERSION != 1
#error "TC_ENABLE_X509_ANCHOR_CONVERSION must be 0 or 1"
#endif
#if (TC_ENABLE_TRUST_ANCHOR_FORMAT || TC_ENABLE_X509_ANCHOR_CONVERSION) && !TC_ENABLE_DER
#error "X.509 trust anchor parsing and conversion require DER"
#endif
#define TC_X509_NEEDS_ANCHOR_CONTROLS                                                              \
  (TC_X509_NEEDS_PATH || TC_ENABLE_TRUST_ANCHOR_FORMAT || TC_ENABLE_X509_ANCHOR_CONVERSION)
#define TC_X509_NEEDS_CERTIFICATE                                                                  \
  (TC_ENABLE_X509 || TC_ENABLE_X509_CERTIFICATE || TC_ENABLE_TRUST_ANCHOR_FORMAT ||                \
   TC_ENABLE_X509_ANCHOR_CONVERSION || TC_X509_NEEDS_PATH ||                                       \
   TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE || TC_ENABLE_PIV_CERTIFICATE_IDENTITY)

#ifndef TC_ENABLE_X509_NAMES
#define TC_ENABLE_X509_NAMES TC_ENABLE_X509
#endif
#if TC_ENABLE_X509_NAMES != 0 && TC_ENABLE_X509_NAMES != 1
#error "TC_ENABLE_X509_NAMES must be 0 or 1"
#endif
#if TC_ENABLE_X509_NAMES && !TC_ENABLE_DER
#error "X.509 name processing requires DER"
#endif
#define TC_X509_NAME_OP_DISTINGUISHED_READ (1u << 0)
#define TC_X509_NAME_OP_GENERAL_READ (1u << 1)
#define TC_X509_NAME_OP_GENERAL_CONTENTS_READ (1u << 2)
#define TC_X509_NAME_OP_SUBTREE_READ (1u << 3)
#define TC_X509_NAME_OP_EQUAL (1u << 4)
#define TC_X509_NAME_OP_WITHIN (1u << 5)
#define TC_X509_NAME_OP_GENERAL_WITHIN (1u << 6)
#define TC_X509_NAME_OP_CONSTRAINTS_CHECK (1u << 7)
#define TC_X509_NAME_OP_ALL 255u
#ifndef TC_X509_NAME_OPERATIONS
#define TC_X509_NAME_OPERATIONS TC_X509_NAME_OP_ALL
#endif
#if TC_X509_NAME_OPERATIONS < 0 || TC_X509_NAME_OPERATIONS > TC_X509_NAME_OP_ALL
#error "Invalid X.509 name operation mask"
#endif
#define TC_X509_NAME_SELECTED(op)                                                                  \
  (TC_ENABLE_X509 || (TC_ENABLE_X509_NAMES && (TC_X509_NAME_OPERATIONS & TC_X509_NAME_OP_##op)))
#define TC_X509_NEEDS_GENERAL_READER                                                               \
  (TC_X509_NEEDS_CERTIFICATE || TC_X509_NEEDS_CRL_EXTENSIONS ||                                    \
   TC_X509_NAME_SELECTED(GENERAL_READ) || TC_X509_NAME_SELECTED(GENERAL_CONTENTS_READ) ||          \
   TC_X509_NAME_SELECTED(SUBTREE_READ) || TC_X509_NAME_SELECTED(CONSTRAINTS_CHECK))
#define TC_X509_NAME_NEEDS_MATCH                                                                   \
  (TC_X509_NAME_SELECTED(GENERAL_WITHIN) || TC_X509_NAME_SELECTED(CONSTRAINTS_CHECK) ||            \
   TC_X509_NEEDS_PATH)
#define TC_X509_NAME_NEEDS_COMPARE                                                                 \
  (TC_X509_NAME_SELECTED(EQUAL) || TC_X509_NAME_SELECTED(WITHIN) || TC_X509_NAME_NEEDS_MATCH ||    \
   TC_X509_NEEDS_CRL_PREPARE || TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE)

#ifndef TC_ENABLE_X509_PUBLIC_KEY
#define TC_ENABLE_X509_PUBLIC_KEY TC_ENABLE_X509
#endif
#if TC_ENABLE_X509_PUBLIC_KEY != 0 && TC_ENABLE_X509_PUBLIC_KEY != 1
#error "TC_ENABLE_X509_PUBLIC_KEY must be 0 or 1"
#endif
#if TC_ENABLE_X509_PUBLIC_KEY && !TC_ENABLE_DER
#error "X.509 public-key parsing requires DER"
#endif
#define TC_X509_KEY_TYPE_RSA (1u << 0)
#define TC_X509_KEY_TYPE_RSA_PSS (1u << 1)
#define TC_X509_KEY_TYPE_EC (1u << 2)
#define TC_X509_KEY_TYPE_DSA (1u << 3)
#define TC_X509_KEY_TYPE_ED25519 (1u << 4)
#define TC_X509_KEY_TYPE_ED448 (1u << 5)
#define TC_X509_KEY_TYPE_X25519 (1u << 6)
#define TC_X509_KEY_TYPE_X448 (1u << 7)
#define TC_X509_KEY_TYPE_UNKNOWN (1u << 8)
#define TC_X509_KEY_TYPE_ALL 511u
#ifndef TC_X509_PUBLIC_KEY_TYPES
#define TC_X509_PUBLIC_KEY_TYPES TC_X509_KEY_TYPE_ALL
#endif
#if TC_X509_PUBLIC_KEY_TYPES < 0 || TC_X509_PUBLIC_KEY_TYPES > TC_X509_KEY_TYPE_ALL
#error "Invalid X.509 public-key type mask"
#endif
#define TC_X509_KEY_NEEDED(type)                                                                   \
  (TC_X509_NEEDS_CERTIFICATE ||                                                                    \
   (TC_ENABLE_X509_PUBLIC_KEY && (TC_X509_PUBLIC_KEY_TYPES & TC_X509_KEY_TYPE_##type)))
#ifndef TC_ENABLE_X509_EXTENSIONS
#define TC_ENABLE_X509_EXTENSIONS TC_ENABLE_X509
#endif
#if TC_ENABLE_X509_EXTENSIONS != 0 && TC_ENABLE_X509_EXTENSIONS != 1
#error "TC_ENABLE_X509_EXTENSIONS must be 0 or 1"
#endif
#if TC_ENABLE_X509_EXTENSIONS && !TC_ENABLE_DER
#error "X.509 extension parsing requires DER"
#endif
#define TC_X509_EXT_OP_SUBJECT_KEY_ID (1u << 0)
#define TC_X509_EXT_OP_AUTHORITY_KEY_ID (1u << 1)
#define TC_X509_EXT_OP_ITERATE (1u << 2)
#define TC_X509_EXT_OP_NAME_CONSTRAINTS (1u << 3)
#define TC_X509_EXT_OP_POLICY_MAPPINGS (1u << 4)
#define TC_X509_EXT_OP_POLICIES (1u << 5)
#define TC_X509_EXT_OP_POLICY_QUALIFIERS (1u << 6)
#define TC_X509_EXT_OP_BASIC_CONSTRAINTS (1u << 7)
#define TC_X509_EXT_OP_KEY_USAGE (1u << 8)
#define TC_X509_EXT_OP_EXTENDED_KEY_USAGE (1u << 9)
#define TC_X509_EXT_OP_POLICY_CONSTRAINTS (1u << 10)
#define TC_X509_EXT_OP_ALL 2047u
#ifndef TC_X509_EXTENSION_OPERATIONS
#define TC_X509_EXTENSION_OPERATIONS TC_X509_EXT_OP_ALL
#endif
#if TC_X509_EXTENSION_OPERATIONS < 0 || TC_X509_EXTENSION_OPERATIONS > TC_X509_EXT_OP_ALL
#error "Invalid X.509 extension operation mask"
#endif
#define TC_X509_EXT_SELECTED(op)                                                                   \
  (TC_ENABLE_X509_EXTENSIONS && (TC_X509_EXTENSION_OPERATIONS & TC_X509_EXT_OP_##op))

#ifndef TC_ENABLE_X509_SIGNATURE
#define TC_ENABLE_X509_SIGNATURE TC_ENABLE_X509
#endif
#if TC_ENABLE_X509_SIGNATURE != 0 && TC_ENABLE_X509_SIGNATURE != 1
#error "TC_ENABLE_X509_SIGNATURE must be 0 or 1"
#endif
#define TC_X509_SIG_OP_CERTIFICATE (1u << 0)
#define TC_X509_SIG_OP_MESSAGE (1u << 1)
#define TC_X509_SIG_OP_DIGEST (1u << 2)
#define TC_X509_SIG_OP_ALL 7u
#ifndef TC_X509_SIGNATURE_OPERATIONS
#define TC_X509_SIGNATURE_OPERATIONS TC_X509_SIG_OP_ALL
#endif
#if TC_X509_SIGNATURE_OPERATIONS < 0 || TC_X509_SIGNATURE_OPERATIONS > TC_X509_SIG_OP_ALL
#error "Invalid X.509 signature operation mask"
#endif
#define TC_X509_SIG_SELECTED(op)                                                                   \
  (TC_ENABLE_X509_SIGNATURE && (TC_X509_SIGNATURE_OPERATIONS & TC_X509_SIG_OP_##op))

#ifndef TC_ENABLE_X509_NATIVE_PROVIDER
#define TC_ENABLE_X509_NATIVE_PROVIDER TC_ENABLE_X509
#endif
#if TC_ENABLE_X509_NATIVE_PROVIDER != 0 && TC_ENABLE_X509_NATIVE_PROVIDER != 1
#error "TC_ENABLE_X509_NATIVE_PROVIDER must be 0 or 1"
#endif
#if TC_ENABLE_X509_NATIVE_PROVIDER && !TC_ENABLE_DER
#error "X.509 native signature verification requires DER"
#endif
#define TC_X509_NATIVE_OP_MESSAGE (1u << 0)
#define TC_X509_NATIVE_OP_DIGEST (1u << 1)
#define TC_X509_NATIVE_OP_ALL 3u
#ifndef TC_X509_NATIVE_OPERATIONS
#define TC_X509_NATIVE_OPERATIONS TC_X509_NATIVE_OP_ALL
#endif
#if TC_X509_NATIVE_OPERATIONS < 0 || TC_X509_NATIVE_OPERATIONS > TC_X509_NATIVE_OP_ALL
#error "Invalid X.509 native provider operation mask"
#endif
#define TC_X509_NATIVE_SELECTED(op)                                                                \
  (TC_ENABLE_X509_NATIVE_PROVIDER && (TC_X509_NATIVE_OPERATIONS & TC_X509_NATIVE_OP_##op))
#define TC_X509_NATIVE_RSA_PSS                                                                     \
  (TC_ENABLE_X509_NATIVE_PROVIDER && TC_X509_NATIVE_OPERATIONS &&                                  \
   (TC_RSA_ENABLE_USE || TC_RSA_PSS_VERIFY_MASK))

#ifndef TC_ENABLE_X509_TIME
#define TC_ENABLE_X509_TIME TC_ENABLE_X509
#endif
#if TC_ENABLE_X509_TIME != 0 && TC_ENABLE_X509_TIME != 1
#error "TC_ENABLE_X509_TIME must be 0 or 1"
#endif
#define TC_X509_TIME_OP_CHECK (1u << 0)
#define TC_X509_TIME_OP_COMPARE (1u << 1)
#define TC_X509_TIME_OP_UNIX (1u << 2)
#define TC_X509_TIME_OP_VALID_AT (1u << 3)
#define TC_X509_TIME_OP_ALL 15u
#ifndef TC_X509_TIME_OPERATIONS
#define TC_X509_TIME_OPERATIONS TC_X509_TIME_OP_ALL
#endif
#if TC_X509_TIME_OPERATIONS < 0 || TC_X509_TIME_OPERATIONS > TC_X509_TIME_OP_ALL
#error "Invalid X.509 calendar operation mask"
#endif
#define TC_X509_TIME_SELECTED(op)                                                                  \
  (TC_ENABLE_X509_TIME && (TC_X509_TIME_OPERATIONS & TC_X509_TIME_OP_##op))

#ifndef TC_ENABLE_KEY_CHALLENGE
#define TC_ENABLE_KEY_CHALLENGE TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_KEY_CHALLENGE != 0 && TC_ENABLE_KEY_CHALLENGE != 1
#error "TC_ENABLE_KEY_CHALLENGE must be 0 or 1"
#endif
#ifndef TC_KEY_CHALLENGE_ENABLE_ECDSA
#define TC_KEY_CHALLENGE_ENABLE_ECDSA TC_ENABLE_KEY_CHALLENGE
#endif
#ifndef TC_KEY_CHALLENGE_ENABLE_RSA_V15
#define TC_KEY_CHALLENGE_ENABLE_RSA_V15 TC_ENABLE_KEY_CHALLENGE
#endif
#ifndef TC_KEY_CHALLENGE_ENABLE_RSA_PSS
#define TC_KEY_CHALLENGE_ENABLE_RSA_PSS TC_ENABLE_KEY_CHALLENGE
#endif
#if (TC_KEY_CHALLENGE_ENABLE_ECDSA != 0 && TC_KEY_CHALLENGE_ENABLE_ECDSA != 1) ||                  \
    (TC_KEY_CHALLENGE_ENABLE_RSA_V15 != 0 && TC_KEY_CHALLENGE_ENABLE_RSA_V15 != 1) ||              \
    (TC_KEY_CHALLENGE_ENABLE_RSA_PSS != 0 && TC_KEY_CHALLENGE_ENABLE_RSA_PSS != 1)
#error "Key challenge scheme switches must be 0 or 1"
#endif
#define TC_KEY_CHALLENGE_RSA_V15_WIDTHS                                                            \
  (TC_KEY_CHALLENGE_ENABLE_RSA_V15 ? TC_RSA_ENCODE_V15_MASK : 0)
#define TC_KEY_CHALLENGE_RSA_PSS_WIDTHS                                                            \
  (TC_KEY_CHALLENGE_ENABLE_RSA_PSS ? TC_RSA_PSS_ENCODE_MASK : 0)
#define TC_KEY_CHALLENGE_RSA_WIDTHS                                                                \
  (TC_KEY_CHALLENGE_RSA_V15_WIDTHS | TC_KEY_CHALLENGE_RSA_PSS_WIDTHS)
#ifndef TC_ENABLE_GZIP
#define TC_ENABLE_GZIP TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_PIV_ENABLE_CERTIFICATE_GZIP
#define TC_PIV_ENABLE_CERTIFICATE_GZIP TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#define TC_GZIP_NEEDS_DECODER (TC_ENABLE_GZIP || TC_PIV_ENABLE_CERTIFICATE_GZIP)
#if TC_ENABLE_GZIP != 0 && TC_ENABLE_GZIP != 1
#error "TC_ENABLE_GZIP must be 0 or 1"
#endif
#ifndef TC_ENABLE_CRC
#define TC_ENABLE_CRC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_CRC != 0 && TC_ENABLE_CRC != 1
#error "TC_ENABLE_CRC must be 0 or 1"
#endif
#ifndef TC_ENABLE_MD5
#define TC_ENABLE_MD5 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_MD5_PUBLIC_ONESHOT
#define TC_MD5_PUBLIC_ONESHOT TC_ENABLE_MD5
#endif
#ifndef TC_MD5_PUBLIC_STREAM
#define TC_MD5_PUBLIC_STREAM TC_ENABLE_MD5
#endif
#if (TC_MD5_PUBLIC_ONESHOT || TC_MD5_PUBLIC_STREAM) && !TC_ENABLE_MD5
#error "Public MD5 requires its engine"
#endif
#if TC_ENABLE_MD5 != 0 && TC_ENABLE_MD5 != 1
#error "TC_ENABLE_MD5 must be 0 or 1"
#endif
#ifndef TC_ENABLE_TWIC_CCL
#define TC_ENABLE_TWIC_CCL TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_TWIC_CCL != 0 && TC_ENABLE_TWIC_CCL != 1
#error "TC_ENABLE_TWIC_CCL must be 0 or 1"
#endif

/* CCL row parsing, streaming import, lookup, and snapshot publication. */
#define TC_CCL_OP_ROW (1u << 0)
#define TC_CCL_OP_STREAM (1u << 1)
#define TC_CCL_OP_CSV_LOOKUP (1u << 2)
#define TC_CCL_OP_INDEX_SOURCE (1u << 3)
#define TC_CCL_OP_INDEX_MEMORY (1u << 4)
#define TC_CCL_OP_FRESHNESS (1u << 5)
#define TC_CCL_OP_SNAPSHOT (1u << 6)
#define TC_CCL_OP_ALL 127u
#ifndef TC_TWIC_CCL_OPERATIONS
#define TC_TWIC_CCL_OPERATIONS TC_CCL_OP_ALL
#endif
#if (TC_TWIC_CCL_OPERATIONS < 0 || TC_TWIC_CCL_OPERATIONS > TC_CCL_OP_ALL)
#error "Invalid TWIC canceled card list operation mask"
#endif
#define TC_CCL_SELECTED(op) (TC_ENABLE_TWIC_CCL && (TC_TWIC_CCL_OPERATIONS & TC_CCL_OP_##op))
#define TC_CCL_NEEDS_STREAM (TC_CCL_SELECTED(STREAM) || TC_CCL_SELECTED(CSV_LOOKUP))
#define TC_CCL_NEEDS_ROW (TC_CCL_SELECTED(ROW) || TC_CCL_NEEDS_STREAM)
#define TC_CCL_NEEDS_MEMORY (TC_CCL_SELECTED(INDEX_MEMORY) || TC_CCL_SELECTED(SNAPSHOT))
#define TC_CCL_HAS_INDEX (TC_CCL_SELECTED(INDEX_SOURCE) || TC_CCL_SELECTED(INDEX_MEMORY))
#define TC_CCL_NEEDS_INDEX (TC_CCL_HAS_INDEX || TC_CCL_SELECTED(SNAPSHOT))

/* TWIC Legacy and NEXGEN card support in the PIV modules (TWIC Part 2 v5):
 * the TWIC application, its card profiles and their object, key and
 * credential rules. */
#ifndef TC_ENABLE_TWIC
#define TC_ENABLE_TWIC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_TWIC != 0 && TC_ENABLE_TWIC != 1
#error "TC_ENABLE_TWIC must be 0 or 1"
#endif

/* Standalone credential formats can be selected without certificate parsing. */
#ifndef TC_ENABLE_AAMVA
#define TC_ENABLE_AAMVA TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_FASCN
#define TC_ENABLE_FASCN TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_TWIC_UUID
#define TC_ENABLE_TWIC_UUID TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_TWIC_TPK
#define TC_ENABLE_TWIC_TPK TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if (TC_ENABLE_AAMVA != 0 && TC_ENABLE_AAMVA != 1) ||                                              \
    (TC_ENABLE_FASCN != 0 && TC_ENABLE_FASCN != 1) ||                                              \
    (TC_ENABLE_TWIC_UUID != 0 && TC_ENABLE_TWIC_UUID != 1) ||                                      \
    (TC_ENABLE_TWIC_TPK != 0 && TC_ENABLE_TWIC_TPK != 1)
#error "Standalone credential format switches must be 0 or 1"
#endif
/* Formats retain any private readers needed by typed credential parsers. */
#define TC_FORMAT_OP_AAMVA_SUBFILE (1u << 0)
#define TC_FORMAT_OP_AAMVA_FIELD (1u << 1)
#define TC_FORMAT_OP_FASCN_READ (1u << 2)
#define TC_FORMAT_OP_FASCN_WRITE (1u << 3)
#define TC_FORMAT_OP_TWIC_UUID_READ (1u << 4)
#define TC_FORMAT_OP_TWIC_UUID_WRITE (1u << 5)
#define TC_FORMAT_OP_TWIC_UUID_MATCH (1u << 6)
#define TC_FORMAT_OP_TWIC_TPK_CARD (1u << 7)
#define TC_FORMAT_OP_TWIC_TPK_BARCODE (1u << 8)
#define TC_FORMAT_OP_TWIC_TPK_CONTENTS (1u << 9)
#define TC_FORMAT_OP_ALL_ENABLED (1u << 10)
#ifndef TC_CREDENTIAL_FORMAT_OPERATIONS
#define TC_CREDENTIAL_FORMAT_OPERATIONS TC_FORMAT_OP_ALL_ENABLED
#endif
#define TC_FORMAT_SELECTED(op)                                                                     \
  (TC_CREDENTIAL_FORMAT_OPERATIONS == TC_FORMAT_OP_ALL_ENABLED ||                                  \
   (TC_CREDENTIAL_FORMAT_OPERATIONS & TC_FORMAT_OP_##op))
#if !TC_ENABLE_AAMVA &&                                                                            \
    (TC_CREDENTIAL_FORMAT_OPERATIONS & (TC_FORMAT_OP_AAMVA_SUBFILE | TC_FORMAT_OP_AAMVA_FIELD))
#error "Selected AAMVA operations require TC_ENABLE_AAMVA"
#endif
#if !TC_ENABLE_FASCN &&                                                                            \
    (TC_CREDENTIAL_FORMAT_OPERATIONS & (TC_FORMAT_OP_FASCN_READ | TC_FORMAT_OP_FASCN_WRITE))
#error "Selected FASCN operations require TC_ENABLE_FASCN"
#endif
#if !TC_ENABLE_TWIC_UUID &&                                                                        \
    (TC_CREDENTIAL_FORMAT_OPERATIONS &                                                             \
     (TC_FORMAT_OP_TWIC_UUID_READ | TC_FORMAT_OP_TWIC_UUID_WRITE | TC_FORMAT_OP_TWIC_UUID_MATCH))
#error "Selected TWIC-UUID operations require TC_ENABLE_TWIC_UUID"
#endif
#if !TC_ENABLE_TWIC_TPK && (TC_CREDENTIAL_FORMAT_OPERATIONS &                                      \
                            (TC_FORMAT_OP_TWIC_TPK_CARD | TC_FORMAT_OP_TWIC_TPK_BARCODE |          \
                             TC_FORMAT_OP_TWIC_TPK_CONTENTS))
#error "Selected TWIC-TPK operations require TC_ENABLE_TWIC_TPK"
#endif
#if TC_CREDENTIAL_FORMAT_OPERATIONS < 0 ||                                                         \
    TC_CREDENTIAL_FORMAT_OPERATIONS > TC_FORMAT_OP_ALL_ENABLED
#error "Invalid credential format operation selection"
#endif
#if TC_ENABLE_TWIC_TPK && !TC_ENABLE_TLV
#error "TWIC TPK parsing requires TLV support"
#endif

#ifndef TC_ENABLE_PIV_CHUID
#define TC_ENABLE_PIV_CHUID TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_PIV_CHUID_ENABLE_PIV
#define TC_PIV_CHUID_ENABLE_PIV TC_ENABLE_PIV_CHUID
#endif
#ifndef TC_PIV_CHUID_ENABLE_PIV_LEGACY
#define TC_PIV_CHUID_ENABLE_PIV_LEGACY TC_ENABLE_PIV_CHUID
#endif
#ifndef TC_PIV_CHUID_ENABLE_TWIC_SIGNED
#define TC_PIV_CHUID_ENABLE_TWIC_SIGNED TC_ENABLE_TWIC
#endif
#ifndef TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED
#define TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED TC_ENABLE_TWIC
#endif
#if TC_ENABLE_PIV_CHUID != 0 && TC_ENABLE_PIV_CHUID != 1
#error "TC_ENABLE_PIV_CHUID must be 0 or 1"
#endif
#if (TC_PIV_CHUID_ENABLE_PIV != 0 && TC_PIV_CHUID_ENABLE_PIV != 1) ||                              \
    (TC_PIV_CHUID_ENABLE_PIV_LEGACY != 0 && TC_PIV_CHUID_ENABLE_PIV_LEGACY != 1) ||                \
    (TC_PIV_CHUID_ENABLE_TWIC_SIGNED != 0 && TC_PIV_CHUID_ENABLE_TWIC_SIGNED != 1) ||              \
    (TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED != 0 && TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED != 1)
#error "CHUID profile switches must be 0 or 1"
#endif
#if TC_ENABLE_PIV_CHUID && !TC_ENABLE_TLV
#error "CHUID parsing requires TLV"
#endif
#if TC_ENABLE_PIV_CHUID && !(TC_PIV_CHUID_ENABLE_PIV || TC_PIV_CHUID_ENABLE_PIV_LEGACY ||          \
                             TC_PIV_CHUID_ENABLE_TWIC_SIGNED || TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED)
#error "CHUID parsing requires at least one profile"
#endif
#ifndef TC_TLV_ENABLE_BER
#define TC_TLV_ENABLE_BER TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_TLV_ENABLE_STREAM
#define TC_TLV_ENABLE_STREAM TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if (TC_ENABLE_TLV != 0 && TC_ENABLE_TLV != 1) || (TC_ENABLE_DER != 0 && TC_ENABLE_DER != 1) ||    \
    (TC_TLV_ENABLE_BER != 0 && TC_TLV_ENABLE_BER != 1) ||                                          \
    (TC_TLV_ENABLE_STREAM != 0 && TC_TLV_ENABLE_STREAM != 1)
#error "TLV feature switches must be 0 or 1"
#endif
#if !TC_ENABLE_TLV && (TC_ENABLE_DER || TC_TLV_ENABLE_BER || TC_TLV_ENABLE_STREAM)
#error "DER, BER, and incremental parsing require TC_ENABLE_TLV"
#endif
/* The five low bits correspond to TC_TLV_profile. Bit 5 follows the legacy
 * profile switches. Operation masks do not restrict typed internal readers. */
#define TC_TLV_PROFILES_ALL_ENABLED 32
#ifndef TC_TLV_HEADER_PROFILES
#define TC_TLV_HEADER_PROFILES TC_TLV_PROFILES_ALL_ENABLED
#endif
#ifndef TC_TLV_READ_PROFILES
#define TC_TLV_READ_PROFILES TC_TLV_PROFILES_ALL_ENABLED
#endif
#ifndef TC_TLV_CURSOR_PROFILES
#define TC_TLV_CURSOR_PROFILES TC_TLV_PROFILES_ALL_ENABLED
#endif
#ifndef TC_TLV_TREE_PROFILES
#define TC_TLV_TREE_PROFILES TC_TLV_PROFILES_ALL_ENABLED
#endif
#ifndef TC_TLV_WALK_PROFILES
#define TC_TLV_WALK_PROFILES TC_TLV_PROFILES_ALL_ENABLED
#endif
#ifndef TC_TLV_STREAM_PROFILES
#define TC_TLV_STREAM_PROFILES TC_TLV_PROFILES_ALL_ENABLED
#endif
#ifndef TC_TLV_ENCODE_PROFILES
#define TC_TLV_ENCODE_PROFILES 0
#endif
#define TC_TLV_CHECK_PROFILES(mask, enabled)                                                       \
  ((mask) == TC_TLV_PROFILES_ALL_ENABLED ||                                                        \
   ((mask) >= 0 && (mask) < TC_TLV_PROFILES_ALL_ENABLED && (!(mask) || (enabled)) &&               \
    (!((mask) & 4) || TC_TLV_ENABLE_BER)))
#if !TC_TLV_CHECK_PROFILES(TC_TLV_HEADER_PROFILES, TC_ENABLE_TLV) ||                               \
    !TC_TLV_CHECK_PROFILES(TC_TLV_READ_PROFILES, TC_ENABLE_TLV) ||                                 \
    !TC_TLV_CHECK_PROFILES(TC_TLV_CURSOR_PROFILES, TC_ENABLE_TLV) ||                               \
    !TC_TLV_CHECK_PROFILES(TC_TLV_TREE_PROFILES, TC_ENABLE_TLV) ||                                 \
    !TC_TLV_CHECK_PROFILES(TC_TLV_WALK_PROFILES, TC_ENABLE_TLV) ||                                 \
    !TC_TLV_CHECK_PROFILES(TC_TLV_STREAM_PROFILES, TC_TLV_ENABLE_STREAM) ||                        \
    !TC_TLV_CHECK_PROFILES(TC_TLV_ENCODE_PROFILES, TC_ENABLE_TLV)
#error "Invalid TLV operation profiles or a required TLV, BER, or stream switch is disabled"
#endif
#undef TC_TLV_CHECK_PROFILES
/* ISO/IEC 7816-4 command and response APDUs with a bounded exchange channel.
 * The codec depends on no other module. */
#ifndef TC_ENABLE_APDU
#define TC_ENABLE_APDU TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_APDU != 0 && TC_ENABLE_APDU != 1
#error "TC_ENABLE_APDU must be 0 or 1"
#endif
#ifndef TC_APDU_ENABLE_COMMAND
#define TC_APDU_ENABLE_COMMAND TC_ENABLE_APDU
#endif
#ifndef TC_APDU_ENABLE_RESPONSE
#define TC_APDU_ENABLE_RESPONSE TC_ENABLE_APDU
#endif
#ifndef TC_APDU_ENABLE_STATUS
#define TC_APDU_ENABLE_STATUS TC_ENABLE_APDU
#endif
#ifndef TC_APDU_ENABLE_CHANNEL
#define TC_APDU_ENABLE_CHANNEL TC_ENABLE_APDU
#endif
#if (TC_APDU_ENABLE_COMMAND != 0 && TC_APDU_ENABLE_COMMAND != 1) ||                                \
    (TC_APDU_ENABLE_COMMAND && !TC_ENABLE_APDU)
#error "TC_APDU_ENABLE_COMMAND must be 0 or 1 and requires TC_ENABLE_APDU when enabled"
#endif
#if (TC_APDU_ENABLE_RESPONSE != 0 && TC_APDU_ENABLE_RESPONSE != 1) ||                              \
    (TC_APDU_ENABLE_RESPONSE && !TC_ENABLE_APDU)
#error "TC_APDU_ENABLE_RESPONSE must be 0 or 1 and requires TC_ENABLE_APDU when enabled"
#endif
#if (TC_APDU_ENABLE_STATUS != 0 && TC_APDU_ENABLE_STATUS != 1) ||                                  \
    (TC_APDU_ENABLE_STATUS && !TC_ENABLE_APDU)
#error "TC_APDU_ENABLE_STATUS must be 0 or 1 and requires TC_ENABLE_APDU when enabled"
#endif
#if (TC_APDU_ENABLE_CHANNEL != 0 && TC_APDU_ENABLE_CHANNEL != 1) ||                                \
    (TC_APDU_ENABLE_CHANNEL && !TC_ENABLE_APDU)
#error "TC_APDU_ENABLE_CHANNEL must be 0 or 1 and requires TC_ENABLE_APDU when enabled"
#endif
/* PIV and TWIC card commands (SELECT, GET DATA, VERIFY) over the APDU
 * channel. */
#ifndef TC_ENABLE_PIV_COMMAND
#define TC_ENABLE_PIV_COMMAND TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_PIV_COMMAND != 0 && TC_ENABLE_PIV_COMMAND != 1
#error "TC_ENABLE_PIV_COMMAND must be 0 or 1"
#endif
#if TC_ENABLE_PIV_COMMAND && (!TC_ENABLE_APDU || !TC_ENABLE_TLV)
#error "PIV card commands require the APDU and TLV engines"
#endif

#define TC_PIV_CMD_OP_LINK_STATE (1u << 0)
#define TC_PIV_CMD_OP_PIV_APPLICATION (1u << 1)
#define TC_PIV_CMD_OP_TWIC_APPLICATION (1u << 2)
#define TC_PIV_CMD_OP_PIV_SELECT (1u << 3)
#define TC_PIV_CMD_OP_TWIC_SELECT (1u << 4)
#define TC_PIV_CMD_OP_PIV_GET_DATA (1u << 5)
#define TC_PIV_CMD_OP_TWIC_GET_DATA (1u << 6)
#define TC_PIV_CMD_OP_VERIFY_STATUS (1u << 7)
#define TC_PIV_CMD_OP_PIN_VERIFY (1u << 8)
#define TC_PIV_CMD_OP_PIV_STATUS (1u << 9)
#define TC_PIV_CMD_OP_TWIC_STATUS (1u << 10)
#define TC_PIV_CMD_OP_ALL_ENABLED (1u << 11)
#ifndef TC_PIV_COMMAND_OPERATIONS
#define TC_PIV_COMMAND_OPERATIONS TC_PIV_CMD_OP_ALL_ENABLED
#endif
#define TC_PIV_COMMAND_SELECTED(op)                                                                \
  (TC_PIV_COMMAND_OPERATIONS == TC_PIV_CMD_OP_ALL_ENABLED ||                                       \
   (TC_PIV_COMMAND_OPERATIONS & TC_PIV_CMD_OP_##op))
#if TC_PIV_COMMAND_OPERATIONS < 0 || TC_PIV_COMMAND_OPERATIONS > TC_PIV_CMD_OP_ALL_ENABLED ||      \
    (TC_PIV_COMMAND_OPERATIONS && TC_PIV_COMMAND_OPERATIONS != TC_PIV_CMD_OP_ALL_ENABLED &&        \
     !TC_ENABLE_PIV_COMMAND)
#error "Invalid PIV command selection or PIV command support is disabled"
#endif
#if !TC_ENABLE_TWIC &&                                                                             \
    (TC_PIV_COMMAND_OPERATIONS & (TC_PIV_CMD_OP_TWIC_APPLICATION | TC_PIV_CMD_OP_TWIC_SELECT |     \
                                  TC_PIV_CMD_OP_TWIC_GET_DATA | TC_PIV_CMD_OP_TWIC_STATUS))
#error "Selected TWIC command operations require TC_ENABLE_TWIC"
#endif
#define TC_PIV_COMMAND_NEEDS_LINK                                                                  \
  (TC_ENABLE_PIV_COMMAND &&                                                                        \
   (TC_PIV_COMMAND_SELECTED(LINK_STATE) || TC_PIV_COMMAND_SELECTED(PIV_SELECT) ||                  \
    TC_PIV_COMMAND_SELECTED(TWIC_SELECT) || TC_PIV_COMMAND_SELECTED(PIV_GET_DATA) ||               \
    TC_PIV_COMMAND_SELECTED(TWIC_GET_DATA) || TC_PIV_COMMAND_SELECTED(VERIFY_STATUS) ||            \
    TC_PIV_COMMAND_SELECTED(PIN_VERIFY) || TC_ENABLE_PIV_SM_APDU || TC_PIV_NEEDS_INVENTORY ||      \
    TC_ENABLE_PIV_VCI || TC_PIV_NEEDS_KEY_PROOF || TC_ENABLE_PIV_CARD_CHECK))

/* Certificate processing layers. TC_ENABLE_X509 covers borrowed certificate
 * views; path, revocation, CMS, CMS validation, and credential composition are
 * opt-in. */
#ifndef TC_ENABLE_PIV_OIDS
#define TC_ENABLE_PIV_OIDS TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_X509_PATH
#define TC_ENABLE_X509_PATH TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_TAF_ENABLE_CERTIFICATE
#define TC_TAF_ENABLE_CERTIFICATE TC_ENABLE_TRUST_ANCHOR_FORMAT
#endif
#ifndef TC_TAF_ENABLE_TBS_CERTIFICATE
#define TC_TAF_ENABLE_TBS_CERTIFICATE TC_ENABLE_TRUST_ANCHOR_FORMAT
#endif
#ifndef TC_TAF_ENABLE_TRUST_ANCHOR_INFO
#define TC_TAF_ENABLE_TRUST_ANCHOR_INFO TC_ENABLE_TRUST_ANCHOR_FORMAT
#endif
#if (TC_ENABLE_TRUST_ANCHOR_FORMAT != 0 && TC_ENABLE_TRUST_ANCHOR_FORMAT != 1) ||                  \
    (TC_TAF_ENABLE_CERTIFICATE != 0 && TC_TAF_ENABLE_CERTIFICATE != 1) ||                          \
    (TC_TAF_ENABLE_TBS_CERTIFICATE != 0 && TC_TAF_ENABLE_TBS_CERTIFICATE != 1) ||                  \
    (TC_TAF_ENABLE_TRUST_ANCHOR_INFO != 0 && TC_TAF_ENABLE_TRUST_ANCHOR_INFO != 1)
#error "Trust-anchor format switches must be 0 or 1"
#endif
#if TC_ENABLE_TRUST_ANCHOR_FORMAT && !TC_TAF_ENABLE_CERTIFICATE &&                                 \
    !TC_TAF_ENABLE_TBS_CERTIFICATE && !TC_TAF_ENABLE_TRUST_ANCHOR_INFO
#error "Trust-anchor format requires at least one choice"
#endif
#if !TC_ENABLE_TRUST_ANCHOR_FORMAT &&                                                              \
    (TC_TAF_ENABLE_CERTIFICATE || TC_TAF_ENABLE_TBS_CERTIFICATE ||                                 \
     TC_TAF_ENABLE_TRUST_ANCHOR_INFO)
#error "Trust-anchor choices require trust-anchor format"
#endif
#ifndef TC_ENABLE_X509_REVOCATION
#define TC_ENABLE_X509_REVOCATION TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_X509_CRL_RESOLVE
#define TC_ENABLE_X509_CRL_RESOLVE TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_X509_CRL_RESOLVE != 0 && TC_ENABLE_X509_CRL_RESOLVE != 1
#error "TC_ENABLE_X509_CRL_RESOLVE must be 0 or 1"
#endif
#define TC_X509_NEEDS_CRL_RESOLVE (TC_ENABLE_X509_CRL_RESOLVE || TC_ENABLE_X509_REVOCATION)
#ifndef TC_ENABLE_X509_REVOCATION_COVERAGE
#define TC_ENABLE_X509_REVOCATION_COVERAGE TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_X509_REVOCATION_COVERAGE != 0 && TC_ENABLE_X509_REVOCATION_COVERAGE != 1
#error "TC_ENABLE_X509_REVOCATION_COVERAGE must be 0 or 1"
#endif
#if TC_ENABLE_X509_REVOCATION_COVERAGE && !TC_X509_NEEDS_CRL_RESOLVE
#error "X.509 revocation coverage requires CRL resolution"
#endif
#ifndef TC_ENABLE_X509_CRL_PREPARE_MEMORY
#define TC_ENABLE_X509_CRL_PREPARE_MEMORY TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_X509_CRL_PREPARE_MEMORY != 0 && TC_ENABLE_X509_CRL_PREPARE_MEMORY != 1
#error "TC_ENABLE_X509_CRL_PREPARE_MEMORY must be 0 or 1"
#endif
#if TC_ENABLE_X509_CRL_PREPARE_MEMORY && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "Memory-backed CRL preparation requires DER and TLV"
#endif
#ifndef TC_ENABLE_X509_CRL_PREPARE_SOURCE
#define TC_ENABLE_X509_CRL_PREPARE_SOURCE TC_ENABLE_X509_REVOCATION
#endif
#if TC_ENABLE_X509_CRL_PREPARE_SOURCE != 0 && TC_ENABLE_X509_CRL_PREPARE_SOURCE != 1
#error "TC_ENABLE_X509_CRL_PREPARE_SOURCE must be 0 or 1"
#endif
#if TC_ENABLE_X509_CRL_PREPARE_SOURCE && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "Source CRL preparation requires DER and TLV"
#endif
#define TC_X509_NEEDS_CRL_PREPARE                                                                  \
  (TC_ENABLE_X509_CRL_PREPARE_MEMORY || TC_ENABLE_X509_CRL_PREPARE_SOURCE)
#define TC_X509_NEEDS_CRL_ENTRIES (TC_X509_NEEDS_CRL_PREPARE || TC_X509_NEEDS_CRL_RESOLVE)
#ifndef TC_ENABLE_X509_CRL_VERIFY_PREPARED
#define TC_ENABLE_X509_CRL_VERIFY_PREPARED TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_X509_CRL_VERIFY_PREPARED != 0 && TC_ENABLE_X509_CRL_VERIFY_PREPARED != 1
#error "TC_ENABLE_X509_CRL_VERIFY_PREPARED must be 0 or 1"
#endif
#if TC_ENABLE_X509_CRL_VERIFY_PREPARED && !TC_X509_NEEDS_CRL_PREPARE
#error "Prepared CRL signature verification requires CRL preparation"
#endif
#define TC_CRL_PREPARE_ALL_ENABLED 32u
#ifndef TC_X509_CRL_PREPARE_HASH_ALGORITHMS
#define TC_X509_CRL_PREPARE_HASH_ALGORITHMS TC_CRL_PREPARE_ALL_ENABLED
#endif
#ifndef TC_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS
#define TC_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS TC_CRL_PREPARE_ALL_ENABLED
#endif
#define TC_CRL_PREPARE_HASH_PROVIDERS                                                              \
  (TC_ENABLE_SHA1 | (TC_ENABLE_SHA224 << 1) | (TC_ENABLE_SHA256 << 2) | (TC_ENABLE_SHA384 << 3) |  \
   (TC_ENABLE_SHA512 << 4))
#if TC_X509_CRL_PREPARE_HASH_ALGORITHMS != 0 &&                                                    \
    TC_X509_CRL_PREPARE_HASH_ALGORITHMS != TC_CRL_PREPARE_ALL_ENABLED &&                           \
    (!TC_ENABLE_X509_CRL_PREPARE_MEMORY ||                                                         \
     (TC_X509_CRL_PREPARE_HASH_ALGORITHMS & TC_CRL_PREPARE_HASH_PROVIDERS) !=                      \
         TC_X509_CRL_PREPARE_HASH_ALGORITHMS)
#error "Memory CRL preparation requires its selected hash providers"
#endif
#if TC_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS != 0 &&                                             \
    TC_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS != TC_CRL_PREPARE_ALL_ENABLED &&                    \
    (!TC_ENABLE_X509_CRL_PREPARE_SOURCE ||                                                         \
     (TC_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS & TC_CRL_PREPARE_HASH_PROVIDERS) !=               \
         TC_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS)
#error "Source CRL preparation requires its selected hash providers"
#endif
#undef TC_CRL_PREPARE_HASH_PROVIDERS
#ifndef TC_ENABLE_X509_CRL_READ
#define TC_ENABLE_X509_CRL_READ TC_ENABLE_X509_REVOCATION
#endif
#if TC_ENABLE_X509_CRL_READ != 0 && TC_ENABLE_X509_CRL_READ != 1
#error "TC_ENABLE_X509_CRL_READ must be 0 or 1"
#endif
#if TC_ENABLE_X509_CRL_READ && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "CRL parsing requires DER and TLV"
#endif
#ifndef TC_ENABLE_X509_CRL_INDEX
#define TC_ENABLE_X509_CRL_INDEX TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_X509_CRL_INDEX != 0 && TC_ENABLE_X509_CRL_INDEX != 1
#error "TC_ENABLE_X509_CRL_INDEX must be 0 or 1"
#endif
#if TC_ENABLE_X509_CRL_INDEX && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "X.509 CRL indexing requires DER and TLV"
#endif
#define TC_X509_NEEDS_CRL_INDEX (TC_ENABLE_X509_CRL_INDEX || TC_ENABLE_X509_REVOCATION)
#if TC_ENABLE_X509_CRL_RESOLVE && (!TC_X509_NEEDS_CRL_INDEX || !TC_X509_NEEDS_PATH_SEARCH)
#error "Standalone CRL resolution requires CRL indexing and X.509 path discovery"
#endif
#define TC_X509_NEEDS_CRL_READ                                                                     \
  (TC_ENABLE_X509_CRL_READ || TC_X509_NEEDS_CRL_PREPARE || TC_X509_NEEDS_CRL_INDEX)
#ifndef TC_ENABLE_X509_CRL_EXTENSIONS
#define TC_ENABLE_X509_CRL_EXTENSIONS TC_ENABLE_X509_REVOCATION
#endif
#if TC_ENABLE_X509_CRL_EXTENSIONS != 0 && TC_ENABLE_X509_CRL_EXTENSIONS != 1
#error "TC_ENABLE_X509_CRL_EXTENSIONS must be 0 or 1"
#endif
#if TC_ENABLE_X509_CRL_EXTENSIONS && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "CRL extension parsing requires DER and TLV"
#endif
#define TC_X509_NEEDS_CRL_EXTENSIONS                                                               \
  (TC_ENABLE_X509_CRL_EXTENSIONS || TC_X509_NEEDS_CRL_PREPARE || TC_X509_NEEDS_CRL_INDEX)
#ifndef TC_ENABLE_X509_OCSP
#define TC_ENABLE_X509_OCSP TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_X509_OCSP_READ
#define TC_ENABLE_X509_OCSP_READ TC_ENABLE_X509_OCSP
#endif
#ifndef TC_ENABLE_X509_OCSP_REQUEST
#define TC_ENABLE_X509_OCSP_REQUEST TC_ENABLE_X509_OCSP
#endif
#if TC_ENABLE_X509_OCSP_READ != 0 && TC_ENABLE_X509_OCSP_READ != 1
#error "TC_ENABLE_X509_OCSP_READ must be 0 or 1"
#endif
#if TC_ENABLE_X509_OCSP_REQUEST != 0 && TC_ENABLE_X509_OCSP_REQUEST != 1
#error "TC_ENABLE_X509_OCSP_REQUEST must be 0 or 1"
#endif
#if (TC_ENABLE_X509_OCSP_VERIFY != 0 && TC_ENABLE_X509_OCSP_VERIFY != 1) ||                        \
    (TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE != 0 &&                                          \
     TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE != 1)
#error "OCSP verify and certificate request switches must be 0 or 1"
#endif
#define TC_X509_NEEDS_OCSP_VERIFY (TC_ENABLE_X509_OCSP || TC_ENABLE_X509_OCSP_VERIFY)
#define TC_X509_NEEDS_OCSP_REQUEST_ENCODE                                                          \
  (TC_ENABLE_X509_OCSP || TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE)
#define TC_OCSP_REQUEST_HASH_SHA1 1u
#define TC_OCSP_REQUEST_HASH_SHA256 4u
#define TC_OCSP_REQUEST_HASH_ALL_ENABLED 32u
#ifndef TC_X509_OCSP_REQUEST_HASH_ALGORITHMS
#define TC_X509_OCSP_REQUEST_HASH_ALGORITHMS TC_OCSP_REQUEST_HASH_ALL_ENABLED
#endif
#if TC_X509_OCSP_REQUEST_HASH_ALGORITHMS != 0 &&                                                   \
    TC_X509_OCSP_REQUEST_HASH_ALGORITHMS != TC_OCSP_REQUEST_HASH_ALL_ENABLED
#define TC_OCSP_REQUEST_HASH_PROVIDERS                                                             \
  ((TC_ENABLE_SHA1 ? TC_OCSP_REQUEST_HASH_SHA1 : 0u) |                                             \
   (TC_ENABLE_SHA256 ? TC_OCSP_REQUEST_HASH_SHA256 : 0u))
#if !TC_X509_NEEDS_OCSP_REQUEST_ENCODE ||                                                          \
    (TC_X509_OCSP_REQUEST_HASH_ALGORITHMS & ~TC_OCSP_REQUEST_HASH_PROVIDERS)
#error                                                                                             \
    "OCSP request hash selection requires the certificate request encoder and its selected hash providers"
#endif
#undef TC_OCSP_REQUEST_HASH_PROVIDERS
#endif
#if TC_ENABLE_X509_OCSP_READ && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "OCSP response parsing requires DER and TLV"
#endif
#if (TC_ENABLE_X509_OCSP_VERIFY || TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE) &&                \
    (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "OCSP verification and certificate request encoding require DER and TLV"
#endif
#define TC_X509_NEEDS_OCSP_PARSE (TC_X509_NEEDS_OCSP_VERIFY || TC_ENABLE_X509_OCSP_READ)
#ifndef TC_ENABLE_CMS
#define TC_ENABLE_CMS TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_CMS_SIGNED_DATA_DER
#define TC_ENABLE_CMS_SIGNED_DATA_DER TC_ENABLE_CMS
#endif
#ifndef TC_ENABLE_CMS_SIGNED_DATA_BER
#define TC_ENABLE_CMS_SIGNED_DATA_BER TC_ENABLE_CMS
#endif
#ifndef TC_ENABLE_CMS_SIGNERS_DER
#define TC_ENABLE_CMS_SIGNERS_DER TC_ENABLE_CMS
#endif
#ifndef TC_ENABLE_CMS_SIGNERS_BER
#define TC_ENABLE_CMS_SIGNERS_BER TC_ENABLE_CMS
#endif
#ifndef TC_ENABLE_CMS_SIGNER_VERIFY_DIGEST
#define TC_ENABLE_CMS_SIGNER_VERIFY_DIGEST TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_CMS_SIGNER_VERIFY_CONTENT
#define TC_ENABLE_CMS_SIGNER_VERIFY_CONTENT TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if (TC_ENABLE_CMS_SIGNER_VERIFY_DIGEST != 0 && TC_ENABLE_CMS_SIGNER_VERIFY_DIGEST != 1) ||        \
    (TC_ENABLE_CMS_SIGNER_VERIFY_CONTENT != 0 && TC_ENABLE_CMS_SIGNER_VERIFY_CONTENT != 1)
#error "CMS signer verification switches must be 0 or 1"
#endif
#define TC_CMS_NEEDS_VERIFY_DIGEST (TC_ENABLE_CMS || TC_ENABLE_CMS_SIGNER_VERIFY_DIGEST)
#define TC_CMS_NEEDS_VERIFY_CONTENT (TC_ENABLE_CMS || TC_ENABLE_CMS_SIGNER_VERIFY_CONTENT)
#define TC_CMS_NEEDS_CHECKED_SIGNER                                                                \
  (TC_CMS_NEEDS_VERIFY_DIGEST || TC_CMS_NEEDS_VERIFY_CONTENT || TC_ENABLE_CMS_SIGNER_PATH)
#define TC_CMS_NEEDS_VERIFY                                                                        \
  (TC_CMS_NEEDS_VERIFY_DIGEST || TC_CMS_NEEDS_VERIFY_CONTENT || TC_CMS_NEEDS_SIGNER_PATH)
#define TC_CMS_VERIFY_ALL_HASHES 32u
#ifndef TC_CMS_VERIFY_DIGEST_HASH_ALGORITHMS
#define TC_CMS_VERIFY_DIGEST_HASH_ALGORITHMS TC_CMS_VERIFY_ALL_HASHES
#endif
#ifndef TC_CMS_VERIFY_CONTENT_HASH_ALGORITHMS
#define TC_CMS_VERIFY_CONTENT_HASH_ALGORITHMS TC_CMS_VERIFY_ALL_HASHES
#endif
#ifndef TC_CMS_SIGNER_PATH_HASH_ALGORITHMS
#define TC_CMS_SIGNER_PATH_HASH_ALGORITHMS TC_CMS_VERIFY_ALL_HASHES
#endif
#ifndef TC_CMS_SIGNED_DATA_PATH_HASH_ALGORITHMS
#define TC_CMS_SIGNED_DATA_PATH_HASH_ALGORITHMS TC_CMS_VERIFY_ALL_HASHES
#endif
#define TC_CMS_VERIFY_HASH_PROVIDERS                                                               \
  ((TC_ENABLE_SHA1 * 1u) | (TC_ENABLE_SHA224 * 2u) | (TC_ENABLE_SHA256 * 4u) |                     \
   (TC_ENABLE_SHA384 * 8u) | (TC_ENABLE_SHA512 * 16u))
#if (TC_CMS_VERIFY_DIGEST_HASH_ALGORITHMS != TC_CMS_VERIFY_ALL_HASHES &&                           \
     (TC_CMS_VERIFY_DIGEST_HASH_ALGORITHMS & ~TC_CMS_VERIFY_HASH_PROVIDERS)) ||                    \
    (TC_CMS_VERIFY_CONTENT_HASH_ALGORITHMS != TC_CMS_VERIFY_ALL_HASHES &&                          \
     (TC_CMS_VERIFY_CONTENT_HASH_ALGORITHMS & ~TC_CMS_VERIFY_HASH_PROVIDERS)) ||                   \
    (TC_CMS_SIGNER_PATH_HASH_ALGORITHMS != TC_CMS_VERIFY_ALL_HASHES &&                             \
     (TC_CMS_SIGNER_PATH_HASH_ALGORITHMS & ~TC_CMS_VERIFY_HASH_PROVIDERS)) ||                      \
    (TC_CMS_SIGNED_DATA_PATH_HASH_ALGORITHMS != TC_CMS_VERIFY_ALL_HASHES &&                        \
     (TC_CMS_SIGNED_DATA_PATH_HASH_ALGORITHMS & ~TC_CMS_VERIFY_HASH_PROVIDERS))
#error "CMS verification hash selection requires the selected hash providers"
#endif
#undef TC_CMS_VERIFY_HASH_PROVIDERS
#define TC_CMS_HAS_STANDALONE_VERIFY                                                               \
  (TC_ENABLE_CMS_SIGNER_VERIFY_DIGEST || TC_ENABLE_CMS_SIGNER_VERIFY_CONTENT ||                    \
   TC_CMS_HAS_STANDALONE_SIGNER_PATH)
#ifndef TC_ENABLE_CMS_ATTRIBUTES_DER
#define TC_ENABLE_CMS_ATTRIBUTES_DER TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_CMS_ATTRIBUTES_BER
#define TC_ENABLE_CMS_ATTRIBUTES_BER TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if (TC_ENABLE_CMS_ATTRIBUTES_DER != 0 && TC_ENABLE_CMS_ATTRIBUTES_DER != 1) ||                    \
    (TC_ENABLE_CMS_ATTRIBUTES_BER != 0 && TC_ENABLE_CMS_ATTRIBUTES_BER != 1)
#error "CMS signed-attribute reader switches must be 0 or 1"
#endif
#if (TC_ENABLE_CMS_SIGNED_DATA_DER != 0 && TC_ENABLE_CMS_SIGNED_DATA_DER != 1) ||                  \
    (TC_ENABLE_CMS_SIGNED_DATA_BER != 0 && TC_ENABLE_CMS_SIGNED_DATA_BER != 1)
#error "CMS SignedData reader switches must be 0 or 1"
#endif
#if (TC_ENABLE_CMS_SIGNERS_DER != 0 && TC_ENABLE_CMS_SIGNERS_DER != 1) ||                          \
    (TC_ENABLE_CMS_SIGNERS_BER != 0 && TC_ENABLE_CMS_SIGNERS_BER != 1)
#error "CMS SignerInfo reader switches must be 0 or 1"
#endif
#define TC_CMS_EXPOSE_SIGNED_DATA                                                                  \
  (TC_ENABLE_CMS || TC_ENABLE_CMS_SIGNED_DATA_DER || TC_ENABLE_CMS_SIGNED_DATA_BER)
#ifndef TC_PIV_ENABLE_CMS_CHUID
#define TC_PIV_ENABLE_CMS_CHUID TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_ENABLE_CMS_SECURITY
#define TC_PIV_ENABLE_CMS_SECURITY TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_ENABLE_CMS_BIOMETRIC
#define TC_PIV_ENABLE_CMS_BIOMETRIC TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_CMS_TWIC_OIDS
#define TC_PIV_CMS_TWIC_OIDS TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if (TC_PIV_ENABLE_CMS_CHUID != 0 && TC_PIV_ENABLE_CMS_CHUID != 1) ||                              \
    (TC_PIV_ENABLE_CMS_BIOMETRIC != 0 && TC_PIV_ENABLE_CMS_BIOMETRIC != 1) ||                      \
    (TC_PIV_ENABLE_CMS_SECURITY != 0 && TC_PIV_ENABLE_CMS_SECURITY != 1) ||                        \
    (TC_PIV_CMS_TWIC_OIDS != 0 && TC_PIV_CMS_TWIC_OIDS != 1)
#error "PIV CMS profile switches must be 0 or 1"
#endif
#define TC_PIV_HAS_STANDALONE_CMS                                                                  \
  (TC_PIV_ENABLE_CMS_CHUID || TC_PIV_ENABLE_CMS_SECURITY || TC_PIV_ENABLE_CMS_BIOMETRIC)
#if TC_PIV_HAS_STANDALONE_CMS && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "PIV CMS envelope readers require DER and TLV"
#endif
#define TC_PIV_NEEDS_CMS (TC_ENABLE_PIV_OBJECTS || TC_PIV_HAS_STANDALONE_CMS)
#define TC_PIV_CMS_NEEDS_TWIC_OIDS (TC_PIV_NEEDS_CMS && (TC_ENABLE_TWIC || TC_PIV_CMS_TWIC_OIDS))
#define TC_CMS_NEEDS_SIGNED_DATA                                                                   \
  (TC_CMS_EXPOSE_SIGNED_DATA || TC_ENABLE_CMS_SIGNED_DATA_PATH || TC_PIV_HAS_STANDALONE_CMS)
#define TC_CMS_EXPOSE_SIGNERS                                                                      \
  (TC_ENABLE_CMS || TC_ENABLE_CMS_SIGNERS_DER || TC_ENABLE_CMS_SIGNERS_BER)
#define TC_CMS_NEEDS_SIGNERS                                                                       \
  (TC_CMS_NEEDS_SIGNED_DATA || TC_CMS_EXPOSE_SIGNERS || TC_CMS_NEEDS_VERIFY)
#define TC_CMS_HAS_STANDALONE_ATTRIBUTES                                                           \
  (TC_ENABLE_CMS_ATTRIBUTES_DER || TC_ENABLE_CMS_ATTRIBUTES_BER)
#define TC_CMS_EXPOSE_ATTRIBUTES (TC_ENABLE_CMS || TC_CMS_HAS_STANDALONE_ATTRIBUTES)
#define TC_CMS_NEEDS_ATTRIBUTES                                                                    \
  (TC_CMS_EXPOSE_ATTRIBUTES || TC_CMS_NEEDS_VERIFY || TC_PIV_HAS_STANDALONE_CMS)
#define TC_CMS_HAS_TWIC_ATTRIBUTE_OIDS                                                             \
  (TC_ENABLE_TWIC || TC_CMS_HAS_STANDALONE_ATTRIBUTES || TC_CMS_HAS_STANDALONE_VERIFY ||           \
   TC_PIV_CMS_NEEDS_TWIC_OIDS)
#define TC_CMS_NEEDS_TWIC_ATTRIBUTE_OIDS                                                           \
  ((TC_ENABLE_TWIC && TC_ENABLE_PIV_OIDS) || TC_CMS_HAS_STANDALONE_ATTRIBUTES ||                   \
   TC_CMS_HAS_STANDALONE_VERIFY || TC_PIV_CMS_NEEDS_TWIC_OIDS)
#define TC_CMS_NEEDS_READERS (TC_CMS_NEEDS_SIGNERS || TC_CMS_NEEDS_ATTRIBUTES)
#define TC_X509_NEEDS_TREE_NAME                                                                    \
  (TC_ENABLE_X509 || TC_CMS_NEEDS_READERS || TC_X509_NEEDS_CRL_READ || TC_X509_NEEDS_CRL_EXTENSIONS)
#if TC_CMS_NEEDS_READERS && !TC_ENABLE_DER
#error "CMS parsing requires DER helpers"
#endif
#if (TC_ENABLE_CMS_SIGNED_DATA_BER || TC_ENABLE_CMS_SIGNERS_BER ||                                 \
     TC_ENABLE_CMS_ATTRIBUTES_BER) &&                                                              \
    !TC_TLV_ENABLE_BER
#error "The BER CMS readers require BER parsing"
#endif
#ifndef TC_ENABLE_LDS
#define TC_ENABLE_LDS TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_PIV_OBJECTS
#define TC_ENABLE_PIV_OBJECTS TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_PIV_CERTIFICATE_IDENTITY
#define TC_ENABLE_PIV_CERTIFICATE_IDENTITY TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_TWIC_CERTIFICATE_IDENTITY
#define TC_ENABLE_TWIC_CERTIFICATE_IDENTITY TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if (TC_ENABLE_PIV_CERTIFICATE_IDENTITY != 0 && TC_ENABLE_PIV_CERTIFICATE_IDENTITY != 1) ||        \
    (TC_ENABLE_TWIC_CERTIFICATE_IDENTITY != 0 && TC_ENABLE_TWIC_CERTIFICATE_IDENTITY != 1)
#error "PIV and TWIC certificate identity switches must be 0 or 1"
#endif
#if TC_ENABLE_PIV_CERTIFICATE_IDENTITY &&                                                          \
    (!TC_ENABLE_DER || !TC_ENABLE_TLV || !TC_ENABLE_FASCN || !TC_ENABLE_PIV_OIDS)
#error "PIV certificate identity checks require DER, TLV, FASC-N and PIV OIDs"
#endif
#if TC_ENABLE_TWIC_CERTIFICATE_IDENTITY &&                                                         \
    (!TC_ENABLE_PIV_CERTIFICATE_IDENTITY || !TC_ENABLE_TWIC_UUID)
#error "TWIC certificate identity checks require PIV certificate identity and TWIC UUIDs"
#endif
#define TC_PIV_NEEDS_CARD_IDENTIFIERS (TC_ENABLE_PIV_OBJECTS || TC_ENABLE_PIV_CERTIFICATE_IDENTITY)
#define TC_PIV_NEEDS_TWIC_IDENTIFIERS                                                              \
  ((TC_ENABLE_TWIC && TC_ENABLE_PIV_OBJECTS) || TC_ENABLE_TWIC_CERTIFICATE_IDENTITY)
#define TC_PIV_NEEDS_CERTIFICATE_IDENTITY                                                          \
  (TC_ENABLE_PIV_CARD_CHECK || TC_ENABLE_PIV_CERTIFICATE_IDENTITY)
#ifndef TC_PIV_ENABLE_CCC
#define TC_PIV_ENABLE_CCC TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_KEY_HISTORY
#define TC_PIV_ENABLE_KEY_HISTORY TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_BIT_GROUP
#define TC_PIV_ENABLE_BIT_GROUP TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_PAIRING_CODE
#define TC_PIV_ENABLE_PAIRING_CODE TC_ENABLE_PIV_OBJECTS
#endif
#if (TC_PIV_ENABLE_CCC != 0 && TC_PIV_ENABLE_CCC != 1) ||                                          \
    (TC_PIV_ENABLE_KEY_HISTORY != 0 && TC_PIV_ENABLE_KEY_HISTORY != 1) ||                          \
    (TC_PIV_ENABLE_BIT_GROUP != 0 && TC_PIV_ENABLE_BIT_GROUP != 1) ||                              \
    (TC_PIV_ENABLE_PAIRING_CODE != 0 && TC_PIV_ENABLE_PAIRING_CODE != 1)
#error "PIV card object reader switches must be 0 or 1"
#endif
#define TC_PIV_NEEDS_OBJECT_CONTAINER                                                              \
  (TC_PIV_ENABLE_CCC || TC_PIV_ENABLE_KEY_HISTORY || TC_PIV_ENABLE_PAIRING_CODE)
#define TC_PIV_NEEDS_BIT_GROUP (TC_PIV_ENABLE_BIT_GROUP || TC_ENABLE_PIV_CARD_CHECK)
#define TC_PIV_NEEDS_CARD_OBJECTS (TC_PIV_NEEDS_OBJECT_CONTAINER || TC_PIV_NEEDS_BIT_GROUP)
#if !TC_ENABLE_TLV && (TC_PIV_NEEDS_OBJECT_CONTAINER || TC_PIV_ENABLE_BIT_GROUP)
#error "PIV card object readers require TC_ENABLE_TLV"
#endif
#ifndef TC_PIV_ENABLE_DISCOVERY
#define TC_PIV_ENABLE_DISCOVERY TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_TWIC_DISCOVERY
#define TC_PIV_ENABLE_TWIC_DISCOVERY TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_ENABLE_DISCOVERY_PIN_REFERENCE
#define TC_PIV_ENABLE_DISCOVERY_PIN_REFERENCE TC_ENABLE_PIV_OBJECTS
#endif
#if (TC_PIV_ENABLE_DISCOVERY != 0 && TC_PIV_ENABLE_DISCOVERY != 1) ||                              \
    (TC_PIV_ENABLE_TWIC_DISCOVERY != 0 && TC_PIV_ENABLE_TWIC_DISCOVERY != 1) ||                    \
    (TC_PIV_ENABLE_DISCOVERY_PIN_REFERENCE != 0 && TC_PIV_ENABLE_DISCOVERY_PIN_REFERENCE != 1)
#error "Discovery Object switches must be 0 or 1"
#endif
#define TC_PIV_EXPOSE_DISCOVERY (TC_PIV_ENABLE_DISCOVERY || TC_PIV_ENABLE_TWIC_DISCOVERY)
#define TC_PIV_NEEDS_DISCOVERY_PIV                                                                 \
  (TC_PIV_ENABLE_DISCOVERY || TC_ENABLE_PIV_VCI || TC_ENABLE_PIV_CARD_CHECK)
#define TC_PIV_NEEDS_DISCOVERY_TWIC                                                                \
  (TC_PIV_ENABLE_TWIC_DISCOVERY || (TC_ENABLE_PIV_OBJECTS && TC_ENABLE_TWIC))
#define TC_PIV_NEEDS_DISCOVERY_READ (TC_PIV_NEEDS_DISCOVERY_PIV || TC_PIV_NEEDS_DISCOVERY_TWIC)
#if TC_PIV_EXPOSE_DISCOVERY && !TC_ENABLE_TLV
#error "Discovery Object parsing requires TLV"
#endif
#ifndef TC_PIV_ENABLE_CERTIFICATE_READ
#define TC_PIV_ENABLE_CERTIFICATE_READ TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_CERTIFICATE_DECODE
#define TC_PIV_ENABLE_CERTIFICATE_DECODE TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_CERTIFICATE_SLOT
#define TC_PIV_ENABLE_CERTIFICATE_SLOT TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_CERTIFICATE_SM_SIGNER
#define TC_PIV_ENABLE_CERTIFICATE_SM_SIGNER TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_CERTIFICATE_TWIC
#define TC_PIV_ENABLE_CERTIFICATE_TWIC TC_ENABLE_TWIC
#endif
#if (TC_PIV_ENABLE_CERTIFICATE_READ != 0 && TC_PIV_ENABLE_CERTIFICATE_READ != 1) ||                \
    (TC_PIV_ENABLE_CERTIFICATE_DECODE != 0 && TC_PIV_ENABLE_CERTIFICATE_DECODE != 1) ||            \
    (TC_PIV_ENABLE_CERTIFICATE_SLOT != 0 && TC_PIV_ENABLE_CERTIFICATE_SLOT != 1) ||                \
    (TC_PIV_ENABLE_CERTIFICATE_SM_SIGNER != 0 && TC_PIV_ENABLE_CERTIFICATE_SM_SIGNER != 1) ||      \
    (TC_PIV_ENABLE_CERTIFICATE_TWIC != 0 && TC_PIV_ENABLE_CERTIFICATE_TWIC != 1) ||                \
    (TC_PIV_ENABLE_CERTIFICATE_GZIP != 0 && TC_PIV_ENABLE_CERTIFICATE_GZIP != 1)
#error "PIV certificate container switches must be 0 or 1"
#endif
#define TC_PIV_EXPOSE_CERTIFICATE_DECODE (TC_PIV_ENABLE_CERTIFICATE_DECODE && TC_GZIP_NEEDS_DECODER)
#define TC_PIV_NEEDS_CERTIFICATE_DECODE                                                            \
  (TC_PIV_EXPOSE_CERTIFICATE_DECODE || TC_ENABLE_PIV_CARD_CHECK)
#define TC_PIV_NEEDS_CERTIFICATE_READ                                                              \
  (TC_PIV_ENABLE_CERTIFICATE_READ || TC_PIV_NEEDS_CERTIFICATE_DECODE)
#if (TC_PIV_ENABLE_CERTIFICATE_READ || TC_PIV_EXPOSE_CERTIFICATE_DECODE) && !TC_ENABLE_TLV
#error "PIV certificate containers require TLV"
#endif
#if (TC_PIV_ENABLE_CERTIFICATE_READ || TC_PIV_EXPOSE_CERTIFICATE_DECODE) &&                        \
    !(TC_PIV_ENABLE_CERTIFICATE_SLOT || TC_PIV_ENABLE_CERTIFICATE_SM_SIGNER ||                     \
      TC_PIV_ENABLE_CERTIFICATE_TWIC)
#error "PIV certificate containers require at least one profile"
#endif
#if TC_PIV_ENABLE_CERTIFICATE_GZIP && !TC_PIV_ENABLE_CERTIFICATE_DECODE
#error "Private certificate GZIP support requires certificate decoding"
#endif
#ifndef TC_PIV_ENABLE_PRINTED
#define TC_PIV_ENABLE_PRINTED TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_TWIC_PRINTED
#define TC_PIV_ENABLE_TWIC_PRINTED TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_ENABLE_FINGERPRINT
#define TC_PIV_ENABLE_FINGERPRINT TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_FACE
#define TC_PIV_ENABLE_FACE TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_TWIC_FACE
#define TC_PIV_ENABLE_TWIC_FACE TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if (TC_PIV_ENABLE_PRINTED != 0 && TC_PIV_ENABLE_PRINTED != 1) ||                                  \
    (TC_PIV_ENABLE_TWIC_PRINTED != 0 && TC_PIV_ENABLE_TWIC_PRINTED != 1) ||                        \
    (TC_PIV_ENABLE_FINGERPRINT != 0 && TC_PIV_ENABLE_FINGERPRINT != 1) ||                          \
    (TC_PIV_ENABLE_FACE != 0 && TC_PIV_ENABLE_FACE != 1) ||                                        \
    (TC_PIV_ENABLE_TWIC_FACE != 0 && TC_PIV_ENABLE_TWIC_FACE != 1)
#error "PIV printed and biometric reader switches must be 0 or 1"
#endif
#define TC_PIV_EXPOSE_PRINTED (TC_PIV_ENABLE_PRINTED || TC_PIV_ENABLE_TWIC_PRINTED)
#define TC_PIV_NEEDS_PRINTED (TC_PIV_EXPOSE_PRINTED || TC_ENABLE_PIV_CARD_CHECK)
#define TC_PIV_NEEDS_TWIC_PRINTED                                                                  \
  (TC_PIV_NEEDS_PRINTED &&                                                                         \
   (TC_PIV_ENABLE_TWIC_PRINTED || (TC_ENABLE_TWIC && TC_ENABLE_PIV_OBJECTS)))
#define TC_PIV_NEEDS_FINGERPRINT (TC_PIV_ENABLE_FINGERPRINT || TC_ENABLE_CREDENTIAL)
#define TC_PIV_EXPOSE_FACE (TC_PIV_ENABLE_FACE || TC_PIV_ENABLE_TWIC_FACE)
#define TC_PIV_NEEDS_FACE (TC_PIV_EXPOSE_FACE || TC_ENABLE_CREDENTIAL)
#define TC_PIV_NEEDS_TWIC_FACE                                                                     \
  (TC_PIV_NEEDS_FACE && (TC_PIV_ENABLE_TWIC_FACE || (TC_ENABLE_TWIC && TC_ENABLE_PIV_OBJECTS)))
#if TC_PIV_EXPOSE_PRINTED && !TC_ENABLE_TLV
#error "Printed Information requires TLV"
#endif
#ifndef TC_PIV_ENABLE_SECURITY
#define TC_PIV_ENABLE_SECURITY TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_CBEFF_READ
#define TC_PIV_ENABLE_CBEFF_READ TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_CBEFF_METADATA
#define TC_PIV_ENABLE_CBEFF_METADATA TC_ENABLE_PIV_OBJECTS
#endif
#ifndef TC_PIV_ENABLE_CBEFF_FORMAT
#define TC_PIV_ENABLE_CBEFF_FORMAT TC_ENABLE_PIV_OBJECTS
#endif
#if (TC_PIV_ENABLE_SECURITY != 0 && TC_PIV_ENABLE_SECURITY != 1) ||                                \
    (TC_PIV_ENABLE_CBEFF_READ != 0 && TC_PIV_ENABLE_CBEFF_READ != 1) ||                            \
    (TC_PIV_ENABLE_CBEFF_METADATA != 0 && TC_PIV_ENABLE_CBEFF_METADATA != 1) ||                    \
    (TC_PIV_ENABLE_CBEFF_FORMAT != 0 && TC_PIV_ENABLE_CBEFF_FORMAT != 1)
#error "PIV Security Object and CBEFF switches must be 0 or 1"
#endif
#define TC_PIV_NEEDS_SECURITY                                                                      \
  (TC_PIV_ENABLE_SECURITY || TC_ENABLE_CREDENTIAL || TC_ENABLE_PIV_CARD_CHECK)
#define TC_PIV_NEEDS_CBEFF_READ (TC_PIV_ENABLE_CBEFF_READ || TC_PIV_NEEDS_CBEFF_METADATA)
#define TC_PIV_NEEDS_CBEFF_METADATA (TC_PIV_ENABLE_CBEFF_METADATA || TC_ENABLE_CREDENTIAL)
#define TC_PIV_NEEDS_CBEFF_FORMAT (TC_PIV_ENABLE_CBEFF_FORMAT || TC_ENABLE_CREDENTIAL)
#if TC_PIV_ENABLE_SECURITY && !TC_ENABLE_TLV
#error "PIV Security Object parsing requires TLV"
#endif
#ifndef TC_ENABLE_CREDENTIAL
#define TC_ENABLE_CREDENTIAL TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION
#define TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_ENABLE_TWIC_CVC_SIGNER_AUTHENTICATION
#define TC_ENABLE_TWIC_CVC_SIGNER_AUTHENTICATION TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if (TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION != 0 &&                                               \
     TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION != 1) ||                                              \
    (TC_ENABLE_TWIC_CVC_SIGNER_AUTHENTICATION != 0 &&                                              \
     TC_ENABLE_TWIC_CVC_SIGNER_AUTHENTICATION != 1)
#error "CVC signer authentication switches must be 0 or 1"
#endif
#if TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION &&                                                     \
    (!TC_PIV_CVC_NEEDS_VERIFY || !TC_ENABLE_X509_REVOCATION_COVERAGE)
#error "CVC signer authentication requires CVC verification and X.509 trust support"
#endif
#if TC_ENABLE_TWIC_CVC_SIGNER_AUTHENTICATION && !TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION
#error "TWIC signer authentication requires CVC signer authentication"
#endif
#define TC_PIV_HAS_TWIC_SIGNER_OIDS                                                                \
  (TC_ENABLE_TWIC || TC_ENABLE_TWIC_CERTIFICATE_IDENTITY ||                                        \
   TC_ENABLE_TWIC_CVC_SIGNER_AUTHENTICATION)
#ifndef TC_ENABLE_PIV_CHUID_AUTHENTICATION
#define TC_ENABLE_PIV_CHUID_AUTHENTICATION TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_PIV_CHUID_AUTHENTICATION != 0 && TC_ENABLE_PIV_CHUID_AUTHENTICATION != 1
#error "TC_ENABLE_PIV_CHUID_AUTHENTICATION must be 0 or 1"
#endif
#if TC_ENABLE_PIV_CHUID_AUTHENTICATION &&                                                          \
    (!TC_ENABLE_PIV_CHUID || !TC_PIV_ENABLE_CMS_CHUID || !TC_ENABLE_PIV_CERTIFICATE_IDENTITY ||    \
     !TC_ENABLE_CMS_SIGNED_DATA_PATH || !TC_ENABLE_X509_REVOCATION_COVERAGE)
#error "CHUID authentication requires a CHUID reader, card profile and CMS trust support"
#endif
#if TC_ENABLE_PIV_CHUID_AUTHENTICATION &&                                                          \
    !(TC_PIV_CHUID_ENABLE_PIV || TC_PIV_CHUID_ENABLE_PIV_LEGACY ||                                 \
      (TC_PIV_CHUID_ENABLE_TWIC_SIGNED && TC_PIV_NEEDS_TWIC_IDENTIFIERS &&                         \
       TC_PIV_CMS_NEEDS_TWIC_OIDS))
#error "CHUID authentication requires a viable signed PIV or TWIC route"
#endif
#ifndef TC_PIV_ENABLE_BIOMETRIC_EMBEDDED_SIGNER
#define TC_PIV_ENABLE_BIOMETRIC_EMBEDDED_SIGNER TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_PIV_ENABLE_BIOMETRIC_EMBEDDED_SIGNER != 0 && TC_PIV_ENABLE_BIOMETRIC_EMBEDDED_SIGNER != 1
#error "TC_PIV_ENABLE_BIOMETRIC_EMBEDDED_SIGNER must be 0 or 1"
#endif
#if TC_PIV_ENABLE_BIOMETRIC_EMBEDDED_SIGNER &&                                                     \
    (!TC_ENABLE_PIV_CHUID_AUTHENTICATION || !TC_PIV_ENABLE_CMS_BIOMETRIC)
#error "Embedded biometric signer verification requires CHUID authentication and biometric CMS"
#endif
#if (TC_ENABLE_PIV_OIDS != 0 && TC_ENABLE_PIV_OIDS != 1) ||                                        \
    (TC_ENABLE_X509_PATH != 0 && TC_ENABLE_X509_PATH != 1) ||                                      \
    (TC_ENABLE_X509_REVOCATION != 0 && TC_ENABLE_X509_REVOCATION != 1) ||                          \
    (TC_ENABLE_X509_OCSP != 0 && TC_ENABLE_X509_OCSP != 1) ||                                      \
    (TC_ENABLE_CMS != 0 && TC_ENABLE_CMS != 1) ||                                                  \
    (TC_ENABLE_CMS_VALIDATION != 0 && TC_ENABLE_CMS_VALIDATION != 1) ||                            \
    (TC_ENABLE_LDS != 0 && TC_ENABLE_LDS != 1) ||                                                  \
    (TC_ENABLE_PIV_OBJECTS != 0 && TC_ENABLE_PIV_OBJECTS != 1) ||                                  \
    (TC_ENABLE_CREDENTIAL != 0 && TC_ENABLE_CREDENTIAL != 1)
#error "Certificate layer switches must be 0 or 1"
#endif
#if TC_ENABLE_X509_PATH && !TC_ENABLE_X509
#error "X.509 path validation requires the X.509 reader"
#endif
#if TC_ENABLE_X509_REVOCATION && !TC_ENABLE_X509_PATH
#error "X.509 revocation requires path validation"
#endif
#if TC_ENABLE_X509_OCSP && !TC_ENABLE_X509_PATH
#error "X.509 OCSP requires path validation"
#endif
/* A byKey ResponderID is a SHA-1 key hash (RFC 6960 4.2.1). */
#if TC_X509_NEEDS_OCSP_VERIFY && !TC_ENABLE_SHA1
#error "X.509 OCSP response verification requires SHA-1"
#endif
#if TC_ENABLE_X509_OCSP_REQUEST_FROM_CERTIFICATE && !TC_ENABLE_SHA1 && !TC_ENABLE_SHA256
#error "OCSP request encoding from certificates requires SHA-1 or SHA-256"
#endif
#if TC_ENABLE_CMS && (!TC_ENABLE_X509 || !TC_TLV_ENABLE_BER || !TC_ENABLE_PIV_OIDS)
#error "CMS requires X.509, BER parsing, and PIV/TWIC identifier classification"
#endif
#if TC_ENABLE_CMS_VALIDATION && (!TC_ENABLE_CMS || !TC_ENABLE_X509_REVOCATION)
#error "CMS validation requires CMS and X.509 revocation support"
#endif
#define TC_LDS_OP_READ 1u
#define TC_LDS_OP_CONTENT 2u
#define TC_LDS_OP_HASH_FIND 4u
#define TC_LDS_OP_ALL (TC_LDS_OP_READ | TC_LDS_OP_CONTENT | TC_LDS_OP_HASH_FIND)
#ifndef TC_LDS_OPERATIONS
#define TC_LDS_OPERATIONS TC_LDS_OP_ALL
#endif
#ifndef TC_ENABLE_PIV_SECURITY_AUTHENTICATION
#define TC_ENABLE_PIV_SECURITY_AUTHENTICATION TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_PIV_SECURITY_AUTHENTICATION != 0 && TC_ENABLE_PIV_SECURITY_AUTHENTICATION != 1
#error "Security Object authentication switch must be 0 or 1"
#endif
#if TC_ENABLE_PIV_SECURITY_AUTHENTICATION && (!TC_ENABLE_DER || !TC_ENABLE_TLV)
#error "Security Object authentication requires DER and TLV"
#endif
#ifndef TC_PIV_SECURITY_DIGEST_HASH_ALGORITHMS
#define TC_PIV_SECURITY_DIGEST_HASH_ALGORITHMS 0u
#endif
#define TC_LDS_HASH_ALL_ENABLED 32u
#ifndef TC_LDS_HASH_CHECK_ALGORITHMS
#define TC_LDS_HASH_CHECK_ALGORITHMS TC_LDS_HASH_ALL_ENABLED
#endif
#if (TC_LDS_OPERATIONS & ~TC_LDS_OP_ALL) ||                                                        \
    (TC_LDS_OPERATIONS != 0 && TC_LDS_OPERATIONS != TC_LDS_OP_ALL &&                               \
     !(TC_ENABLE_LDS || TC_ENABLE_PIV_OBJECTS))
#error "Invalid LDS operation selection or LDS support is disabled"
#endif
#define TC_LDS_HASH_PROVIDERS                                                                      \
  (TC_ENABLE_SHA1 | (TC_ENABLE_SHA224 << 1) | (TC_ENABLE_SHA256 << 2) | (TC_ENABLE_SHA384 << 3) |  \
   (TC_ENABLE_SHA512 << 4))
#if TC_LDS_HASH_CHECK_ALGORITHMS != 0 &&                                                           \
    TC_LDS_HASH_CHECK_ALGORITHMS != TC_LDS_HASH_ALL_ENABLED &&                                     \
    ((TC_LDS_HASH_CHECK_ALGORITHMS & TC_LDS_HASH_PROVIDERS) != TC_LDS_HASH_CHECK_ALGORITHMS ||     \
     !(TC_ENABLE_LDS || TC_ENABLE_PIV_OBJECTS))
#error "LDS hash checks require LDS support and the selected digest algorithms"
#endif
#if TC_PIV_SECURITY_DIGEST_HASH_ALGORITHMS && !TC_ENABLE_PIV_SECURITY_AUTHENTICATION
#error "Mapped Security Object digests require Security Object authentication"
#endif
#if TC_PIV_SECURITY_DIGEST_HASH_ALGORITHMS != TC_LDS_HASH_ALL_ENABLED &&                           \
    (TC_PIV_SECURITY_DIGEST_HASH_ALGORITHMS & TC_LDS_HASH_PROVIDERS) !=                            \
        TC_PIV_SECURITY_DIGEST_HASH_ALGORITHMS
#error "Mapped Security Object digests require the selected hash providers"
#endif
#undef TC_LDS_HASH_PROVIDERS
#if TC_ENABLE_LDS && !TC_ENABLE_DER
#error "LDS security objects require DER parsing"
#endif
#if (TC_ENABLE_LDS || TC_ENABLE_PIV_OBJECTS) && (TC_LDS_OPERATIONS & TC_LDS_OP_CONTENT) &&         \
    !TC_TLV_ENABLE_BER
#error "LDS OCTET STRING content parsing requires BER"
#endif
#if TC_ENABLE_PIV_OBJECTS && (!TC_ENABLE_CMS || !TC_ENABLE_FASCN || !TC_ENABLE_PIV_OIDS)
#error "PIV object readers require CMS, FASC-N, and PIV identifiers"
#endif
#if TC_ENABLE_TWIC && TC_ENABLE_PIV_OBJECTS && !TC_ENABLE_TWIC_UUID
#error "TWIC card objects require the TWIC UUID helpers"
#endif
#if TC_ENABLE_CREDENTIAL &&                                                                        \
    (!TC_ENABLE_PIV_OBJECTS || !TC_ENABLE_PIV_CHUID || !TC_ENABLE_CMS_VALIDATION)
#error "Credential composition requires PIV objects, CHUID, and CMS validation"
#endif
/* SP 800-108r1 KBKDF over the enabled HMAC / CMAC PRFs (kdf.c). */
#ifndef TC_ENABLE_KDF
#define TC_ENABLE_KDF TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_KDF != 0 && TC_ENABLE_KDF != 1
#error "TC_ENABLE_KDF must be 0 or 1"
#endif
#ifndef TC_KBKDF_FIXED_INPUT_PUBLIC
#define TC_KBKDF_FIXED_INPUT_PUBLIC TC_ENABLE_KDF
#endif
#if TC_KBKDF_FIXED_INPUT_PUBLIC != 0 && TC_KBKDF_FIXED_INPUT_PUBLIC != 1
#error "TC_KBKDF_FIXED_INPUT_PUBLIC must be 0 or 1"
#endif
#ifndef TC_KBKDF_SHA1_COUNTER
#define TC_KBKDF_SHA1_COUNTER TC_ENABLE_SHA1
#endif
#ifndef TC_KBKDF_SHA1_FEEDBACK
#define TC_KBKDF_SHA1_FEEDBACK TC_ENABLE_SHA1
#endif
#ifndef TC_KBKDF_SHA1_PIPELINE
#define TC_KBKDF_SHA1_PIPELINE TC_ENABLE_SHA1
#endif
#ifndef TC_KBKDF_SHA224_COUNTER
#define TC_KBKDF_SHA224_COUNTER TC_ENABLE_SHA224
#endif
#ifndef TC_KBKDF_SHA224_FEEDBACK
#define TC_KBKDF_SHA224_FEEDBACK TC_ENABLE_SHA224
#endif
#ifndef TC_KBKDF_SHA224_PIPELINE
#define TC_KBKDF_SHA224_PIPELINE TC_ENABLE_SHA224
#endif
#ifndef TC_KBKDF_SHA256_COUNTER
#define TC_KBKDF_SHA256_COUNTER TC_ENABLE_SHA256
#endif
#ifndef TC_KBKDF_SHA256_FEEDBACK
#define TC_KBKDF_SHA256_FEEDBACK TC_ENABLE_SHA256
#endif
#ifndef TC_KBKDF_SHA256_PIPELINE
#define TC_KBKDF_SHA256_PIPELINE TC_ENABLE_SHA256
#endif
#ifndef TC_KBKDF_SHA384_COUNTER
#define TC_KBKDF_SHA384_COUNTER TC_ENABLE_SHA384
#endif
#ifndef TC_KBKDF_SHA384_FEEDBACK
#define TC_KBKDF_SHA384_FEEDBACK TC_ENABLE_SHA384
#endif
#ifndef TC_KBKDF_SHA384_PIPELINE
#define TC_KBKDF_SHA384_PIPELINE TC_ENABLE_SHA384
#endif
#ifndef TC_KBKDF_SHA512_COUNTER
#define TC_KBKDF_SHA512_COUNTER TC_ENABLE_SHA512
#endif
#ifndef TC_KBKDF_SHA512_FEEDBACK
#define TC_KBKDF_SHA512_FEEDBACK TC_ENABLE_SHA512
#endif
#ifndef TC_KBKDF_SHA512_PIPELINE
#define TC_KBKDF_SHA512_PIPELINE TC_ENABLE_SHA512
#endif
#define TC_KBKDF_HMAC_MODE(hash, mode)                                                             \
  (TC_ENABLE_KDF && TC_ENABLE_HMAC && TC_ENABLE_##hash && TC_KBKDF_##hash##_##mode)
#define TC_KBKDF_HMAC_HASH(hash)                                                                   \
  (TC_KBKDF_HMAC_MODE(hash, COUNTER) || TC_KBKDF_HMAC_MODE(hash, FEEDBACK) ||                      \
   TC_KBKDF_HMAC_MODE(hash, PIPELINE))
#define TC_KBKDF_HAVE_HMAC                                                                         \
  (TC_KBKDF_HMAC_HASH(SHA1) || TC_KBKDF_HMAC_HASH(SHA224) || TC_KBKDF_HMAC_HASH(SHA256) ||         \
   TC_KBKDF_HMAC_HASH(SHA384) || TC_KBKDF_HMAC_HASH(SHA512))
#define TC_KBKDF_HMAC_USES_MODE(mode)                                                              \
  (TC_KBKDF_HMAC_MODE(SHA1, mode) || TC_KBKDF_HMAC_MODE(SHA224, mode) ||                           \
   TC_KBKDF_HMAC_MODE(SHA256, mode) || TC_KBKDF_HMAC_MODE(SHA384, mode) ||                         \
   TC_KBKDF_HMAC_MODE(SHA512, mode))
/* RFC 5869 HKDF over the enabled HMAC-SHA algorithms. */
#ifndef TC_ENABLE_HKDF
#define TC_ENABLE_HKDF TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_HKDF_SHA1_EXTRACT
#define TC_HKDF_SHA1_EXTRACT TC_ENABLE_SHA1
#endif
#ifndef TC_HKDF_SHA1_EXPAND
#define TC_HKDF_SHA1_EXPAND TC_ENABLE_SHA1
#endif
#ifndef TC_HKDF_SHA1_DERIVE
#define TC_HKDF_SHA1_DERIVE TC_ENABLE_SHA1
#endif
#ifndef TC_HKDF_SHA224_EXTRACT
#define TC_HKDF_SHA224_EXTRACT TC_ENABLE_SHA224
#endif
#ifndef TC_HKDF_SHA224_EXPAND
#define TC_HKDF_SHA224_EXPAND TC_ENABLE_SHA224
#endif
#ifndef TC_HKDF_SHA224_DERIVE
#define TC_HKDF_SHA224_DERIVE TC_ENABLE_SHA224
#endif
#ifndef TC_HKDF_SHA256_EXTRACT
#define TC_HKDF_SHA256_EXTRACT TC_ENABLE_SHA256
#endif
#ifndef TC_HKDF_SHA256_EXPAND
#define TC_HKDF_SHA256_EXPAND TC_ENABLE_SHA256
#endif
#ifndef TC_HKDF_SHA256_DERIVE
#define TC_HKDF_SHA256_DERIVE TC_ENABLE_SHA256
#endif
#ifndef TC_HKDF_SHA384_EXTRACT
#define TC_HKDF_SHA384_EXTRACT TC_ENABLE_SHA384
#endif
#ifndef TC_HKDF_SHA384_EXPAND
#define TC_HKDF_SHA384_EXPAND TC_ENABLE_SHA384
#endif
#ifndef TC_HKDF_SHA384_DERIVE
#define TC_HKDF_SHA384_DERIVE TC_ENABLE_SHA384
#endif
#ifndef TC_HKDF_SHA512_EXTRACT
#define TC_HKDF_SHA512_EXTRACT TC_ENABLE_SHA512
#endif
#ifndef TC_HKDF_SHA512_EXPAND
#define TC_HKDF_SHA512_EXPAND TC_ENABLE_SHA512
#endif
#ifndef TC_HKDF_SHA512_DERIVE
#define TC_HKDF_SHA512_DERIVE TC_ENABLE_SHA512
#endif
#define TC_HKDF_CAN_EXTRACT(hash)                                                                  \
  (TC_ENABLE_HKDF && TC_ENABLE_HMAC && TC_ENABLE_##hash && TC_HKDF_##hash##_EXTRACT)
#define TC_HKDF_CAN_EXPAND(hash)                                                                   \
  (TC_ENABLE_HKDF && TC_ENABLE_HMAC && TC_ENABLE_##hash && TC_HKDF_##hash##_EXPAND)
#define TC_HKDF_CAN_DERIVE(hash)                                                                   \
  (TC_ENABLE_HKDF && TC_ENABLE_HMAC && TC_ENABLE_##hash && TC_HKDF_##hash##_DERIVE)
#define TC_HKDF_FOR_HASH(hash)                                                                     \
  (TC_HKDF_CAN_EXTRACT(hash) || TC_HKDF_CAN_EXPAND(hash) || TC_HKDF_CAN_DERIVE(hash))
#define TC_HKDF_HAS_EXTRACT                                                                        \
  ((TC_HKDF_CAN_EXTRACT(SHA1) || TC_HKDF_CAN_DERIVE(SHA1)) ||                                      \
   (TC_HKDF_CAN_EXTRACT(SHA224) || TC_HKDF_CAN_DERIVE(SHA224)) ||                                  \
   (TC_HKDF_CAN_EXTRACT(SHA256) || TC_HKDF_CAN_DERIVE(SHA256)) ||                                  \
   (TC_HKDF_CAN_EXTRACT(SHA384) || TC_HKDF_CAN_DERIVE(SHA384)) ||                                  \
   (TC_HKDF_CAN_EXTRACT(SHA512) || TC_HKDF_CAN_DERIVE(SHA512)))
#define TC_HKDF_HAS_EXPAND                                                                         \
  ((TC_HKDF_CAN_EXPAND(SHA1) || TC_HKDF_CAN_DERIVE(SHA1)) ||                                       \
   (TC_HKDF_CAN_EXPAND(SHA224) || TC_HKDF_CAN_DERIVE(SHA224)) ||                                   \
   (TC_HKDF_CAN_EXPAND(SHA256) || TC_HKDF_CAN_DERIVE(SHA256)) ||                                   \
   (TC_HKDF_CAN_EXPAND(SHA384) || TC_HKDF_CAN_DERIVE(SHA384)) ||                                   \
   (TC_HKDF_CAN_EXPAND(SHA512) || TC_HKDF_CAN_DERIVE(SHA512)))
#if TC_ENABLE_HKDF != 0 && TC_ENABLE_HKDF != 1
#error "TC_ENABLE_HKDF must be 0 or 1"
#endif
#if TC_ENABLE_HKDF &&                                                                              \
    (!TC_ENABLE_HMAC || !(TC_ENABLE_SHA1 || TC_ENABLE_SHA224 || TC_ENABLE_SHA256 ||                \
                          TC_ENABLE_SHA384 || TC_ENABLE_SHA512))
#error "HKDF requires HMAC and an enabled SHA algorithm"
#endif
#if TC_ENABLE_HKDF && !(TC_HKDF_HAS_EXTRACT || TC_HKDF_HAS_EXPAND)
#error "HKDF requires at least one enabled operation"
#endif
#ifndef TC_ENABLE_RSA
#define TC_ENABLE_RSA TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_RSA_ENABLE_KEYGEN
#define TC_RSA_ENABLE_KEYGEN TC_ENABLE_RSA
#endif
#ifndef TC_RSA_ENABLE_USE
#define TC_RSA_ENABLE_USE TC_ENABLE_RSA
#endif
#ifndef TC_RSA_SMALL
#define TC_RSA_SMALL TC_PROFILE_VALUE(0, 1, 0, 0)
#endif
#ifndef TC_RSA_ENABLE_1024
#define TC_RSA_ENABLE_1024 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_RSA_ENABLE_2048
#define TC_RSA_ENABLE_2048 TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_RSA_ENABLE_3072
#define TC_RSA_ENABLE_3072 TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_RSA_ENABLE_4096
#define TC_RSA_ENABLE_4096 TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#if (TC_ENABLE_RSA != 0 && TC_ENABLE_RSA != 1) || (TC_RSA_SMALL != 0 && TC_RSA_SMALL != 1) ||      \
    (TC_RSA_ENABLE_KEYGEN != 0 && TC_RSA_ENABLE_KEYGEN != 1) ||                                    \
    (TC_RSA_ENABLE_USE != 0 && TC_RSA_ENABLE_USE != 1) ||                                          \
    (TC_RSA_ENABLE_1024 != 0 && TC_RSA_ENABLE_1024 != 1) ||                                        \
    (TC_RSA_ENABLE_2048 != 0 && TC_RSA_ENABLE_2048 != 1) ||                                        \
    (TC_RSA_ENABLE_3072 != 0 && TC_RSA_ENABLE_3072 != 1) ||                                        \
    (TC_RSA_ENABLE_4096 != 0 && TC_RSA_ENABLE_4096 != 1)
#error "RSA options must be 0 or 1"
#endif
#if TC_ENABLE_RSA &&                                                                               \
    !(TC_RSA_ENABLE_1024 || TC_RSA_ENABLE_2048 || TC_RSA_ENABLE_3072 || TC_RSA_ENABLE_4096)
#error "RSA requires at least one enabled modulus size"
#endif
/* RSA modulus bits follow numeric order in operation masks. */
#define TC_RSA_ENABLED_WIDTHS                                                                      \
  (TC_RSA_ENABLE_1024 | (TC_RSA_ENABLE_2048 << 1) | (TC_RSA_ENABLE_3072 << 2) |                    \
   (TC_RSA_ENABLE_4096 << 3))
#ifndef TC_RSA_GENERATE_BITS
#define TC_RSA_GENERATE_BITS 16
#endif
#if TC_RSA_GENERATE_BITS < 0 || TC_RSA_GENERATE_BITS > 16
#error "TC_RSA_GENERATE_BITS must be a modulus mask or 16"
#endif
#define TC_RSA_WIDTH_SELECTION(mask) ((mask) == 16 ? TC_RSA_ENABLED_WIDTHS : (mask))
#if TC_ENABLE_RSA && TC_RSA_ENABLE_KEYGEN &&                                                       \
    (TC_RSA_WIDTH_SELECTION(TC_RSA_GENERATE_BITS) & ~TC_RSA_ENABLED_WIDTHS)
#error "TC_RSA_GENERATE_BITS selects a disabled modulus width"
#endif
#define TC_RSA_GENERATE_MASK                                                                       \
  (TC_ENABLE_RSA && TC_RSA_ENABLE_KEYGEN ? TC_RSA_WIDTH_SELECTION(TC_RSA_GENERATE_BITS) : 0)
#ifndef TC_RSA_RAW_PUBLIC_BITS
#define TC_RSA_RAW_PUBLIC_BITS 16
#endif
#if TC_RSA_RAW_PUBLIC_BITS < 0 || TC_RSA_RAW_PUBLIC_BITS > 16
#error "TC_RSA_RAW_PUBLIC_BITS must be a modulus mask or 16"
#endif
/* An explicit operation mask can enable just that operation outside the
 * full-use build. */
#define TC_RSA_USE_BITS(bits)                                                                      \
  (TC_ENABLE_RSA ? ((bits) == 16 && !TC_RSA_ENABLE_USE ? 0 : TC_RSA_WIDTH_SELECTION(bits)) : 0)
#define TC_RSA_RAW_PUBLIC_MASK TC_RSA_USE_BITS(TC_RSA_RAW_PUBLIC_BITS)
#if TC_RSA_RAW_PUBLIC_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "TC_RSA_RAW_PUBLIC_BITS selects a disabled modulus width"
#endif
#ifndef TC_RSA_ENCODE_V15_SHA1_BITS
#define TC_RSA_ENCODE_V15_SHA1_BITS 16
#endif
#ifndef TC_RSA_ENCODE_V15_SHA224_BITS
#define TC_RSA_ENCODE_V15_SHA224_BITS 16
#endif
#ifndef TC_RSA_ENCODE_V15_SHA256_BITS
#define TC_RSA_ENCODE_V15_SHA256_BITS 16
#endif
#ifndef TC_RSA_ENCODE_V15_SHA384_BITS
#define TC_RSA_ENCODE_V15_SHA384_BITS 16
#endif
#ifndef TC_RSA_ENCODE_V15_SHA512_BITS
#define TC_RSA_ENCODE_V15_SHA512_BITS 16
#endif
#if TC_RSA_ENCODE_V15_SHA1_BITS < 0 || TC_RSA_ENCODE_V15_SHA1_BITS > 16 ||                         \
    TC_RSA_ENCODE_V15_SHA224_BITS < 0 || TC_RSA_ENCODE_V15_SHA224_BITS > 16 ||                     \
    TC_RSA_ENCODE_V15_SHA256_BITS < 0 || TC_RSA_ENCODE_V15_SHA256_BITS > 16 ||                     \
    TC_RSA_ENCODE_V15_SHA384_BITS < 0 || TC_RSA_ENCODE_V15_SHA384_BITS > 16 ||                     \
    TC_RSA_ENCODE_V15_SHA512_BITS < 0 || TC_RSA_ENCODE_V15_SHA512_BITS > 16
#error "Invalid RSA v1.5 encoder modulus mask"
#endif
#define TC_RSA_ENCODE_V15_FOR(hash) TC_RSA_USE_BITS(TC_RSA_ENCODE_V15_##hash##_BITS)
#define TC_RSA_ENCODE_V15_MASK                                                                     \
  (TC_RSA_ENCODE_V15_FOR(SHA1) | TC_RSA_ENCODE_V15_FOR(SHA224) | TC_RSA_ENCODE_V15_FOR(SHA256) |   \
   TC_RSA_ENCODE_V15_FOR(SHA384) | TC_RSA_ENCODE_V15_FOR(SHA512))
#if TC_RSA_ENCODE_V15_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA v1.5 encoder selects a disabled modulus width"
#endif
/* Hash-pair bits are ordered by message hash, then MGF1 hash, from SHA-1
 * through SHA-512. The next bit selects every available pair in the full
 * RSA profile. Explicit masks can enable a narrow operation. */
#define TC_RSA_HASH_PAIR_ALL 33554432UL
#define TC_RSA_HASH_PAIRS_AVAILABLE                                                                \
  (0x1ffffffUL & ~((TC_ENABLE_SHA1 ? 0 : 0x010843fUL) | (TC_ENABLE_SHA224 ? 0 : 0x0210be2UL) |     \
                   (TC_ENABLE_SHA256 ? 0 : 0x0427c84UL) | (TC_ENABLE_SHA384 ? 0 : 0x08fa108UL) |   \
                   (TC_ENABLE_SHA512 ? 0 : 0x1f84210UL)))
#define TC_RSA_USE_HASH_PAIRS(pairs, width)                                                        \
  (TC_ENABLE_RSA ? ((pairs) == TC_RSA_HASH_PAIR_ALL                                                \
                        ? (TC_RSA_ENABLE_USE && (TC_RSA_ENABLED_WIDTHS & (width))                  \
                               ? TC_RSA_HASH_PAIRS_AVAILABLE                                       \
                               : 0)                                                                \
                        : (pairs))                                                                 \
                 : 0)
#define TC_RSA_HASH_PAIRS_FOR(operation, width, flag)                                              \
  TC_RSA_USE_HASH_PAIRS(TC_RSA_##operation##_##width##_PAIRS, flag)
#define TC_RSA_HASH_PAIR_WIDTHS(operation)                                                         \
  ((TC_RSA_HASH_PAIRS_FOR(operation, 1024, 1) ? 1 : 0) |                                           \
   (TC_RSA_HASH_PAIRS_FOR(operation, 2048, 2) ? 2 : 0) |                                           \
   (TC_RSA_HASH_PAIRS_FOR(operation, 3072, 4) ? 4 : 0) |                                           \
   (TC_RSA_HASH_PAIRS_FOR(operation, 4096, 8) ? 8 : 0))
#define TC_RSA_HASH_PAIRS_ALL_WIDTHS(operation)                                                    \
  (TC_RSA_HASH_PAIRS_FOR(operation, 1024, 1) | TC_RSA_HASH_PAIRS_FOR(operation, 2048, 2) |         \
   TC_RSA_HASH_PAIRS_FOR(operation, 3072, 4) | TC_RSA_HASH_PAIRS_FOR(operation, 4096, 8))

/* RSA-1024 has no room for the two SHA-512 digests and framing bytes.
 * Preserve the unrestricted profile's runtime parameter validation. */
#ifndef TC_RSA_OAEP_ENCRYPT_1024_PAIRS
#define TC_RSA_OAEP_ENCRYPT_1024_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_OAEP_ENCRYPT_2048_PAIRS
#define TC_RSA_OAEP_ENCRYPT_2048_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_OAEP_ENCRYPT_3072_PAIRS
#define TC_RSA_OAEP_ENCRYPT_3072_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_OAEP_ENCRYPT_4096_PAIRS
#define TC_RSA_OAEP_ENCRYPT_4096_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#if TC_RSA_OAEP_ENCRYPT_1024_PAIRS < 0 || TC_RSA_OAEP_ENCRYPT_1024_PAIRS > TC_RSA_HASH_PAIR_ALL || \
    TC_RSA_OAEP_ENCRYPT_2048_PAIRS < 0 || TC_RSA_OAEP_ENCRYPT_2048_PAIRS > TC_RSA_HASH_PAIR_ALL || \
    TC_RSA_OAEP_ENCRYPT_3072_PAIRS < 0 || TC_RSA_OAEP_ENCRYPT_3072_PAIRS > TC_RSA_HASH_PAIR_ALL || \
    TC_RSA_OAEP_ENCRYPT_4096_PAIRS < 0 || TC_RSA_OAEP_ENCRYPT_4096_PAIRS > TC_RSA_HASH_PAIR_ALL
#error "Invalid OAEP ENCRYPT hash-pair mask"
#endif
#define TC_RSA_OAEP_ENCRYPT_MASK TC_RSA_HASH_PAIR_WIDTHS(OAEP_ENCRYPT)
#if TC_RSA_OAEP_ENCRYPT_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA OAEP ENCRYPT selects a disabled modulus width"
#endif
#if TC_RSA_HASH_PAIRS_ALL_WIDTHS(OAEP_ENCRYPT) & ~TC_RSA_HASH_PAIRS_AVAILABLE
#error "RSA OAEP ENCRYPT selects a disabled hash"
#endif

#if TC_RSA_ENABLE_1024 && TC_RSA_OAEP_ENCRYPT_1024_PAIRS != TC_RSA_HASH_PAIR_ALL &&                \
    (TC_RSA_OAEP_ENCRYPT_1024_PAIRS & (31UL << 20))
#error "RSA-1024 OAEP requires a message digest shorter than SHA-512"
#endif

#ifndef TC_RSA_OAEP_DECRYPT_FULL_1024_PAIRS
#define TC_RSA_OAEP_DECRYPT_FULL_1024_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_OAEP_DECRYPT_FULL_2048_PAIRS
#define TC_RSA_OAEP_DECRYPT_FULL_2048_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_OAEP_DECRYPT_FULL_3072_PAIRS
#define TC_RSA_OAEP_DECRYPT_FULL_3072_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_OAEP_DECRYPT_FULL_4096_PAIRS
#define TC_RSA_OAEP_DECRYPT_FULL_4096_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#if TC_RSA_OAEP_DECRYPT_FULL_1024_PAIRS < 0 ||                                                     \
    TC_RSA_OAEP_DECRYPT_FULL_1024_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                  \
    TC_RSA_OAEP_DECRYPT_FULL_2048_PAIRS < 0 ||                                                     \
    TC_RSA_OAEP_DECRYPT_FULL_2048_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                  \
    TC_RSA_OAEP_DECRYPT_FULL_3072_PAIRS < 0 ||                                                     \
    TC_RSA_OAEP_DECRYPT_FULL_3072_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                  \
    TC_RSA_OAEP_DECRYPT_FULL_4096_PAIRS < 0 ||                                                     \
    TC_RSA_OAEP_DECRYPT_FULL_4096_PAIRS > TC_RSA_HASH_PAIR_ALL
#error "Invalid OAEP DECRYPT FULL hash-pair mask"
#endif
#define TC_RSA_OAEP_DECRYPT_FULL_MASK TC_RSA_HASH_PAIR_WIDTHS(OAEP_DECRYPT_FULL)
#if TC_RSA_OAEP_DECRYPT_FULL_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA OAEP DECRYPT FULL selects a disabled modulus width"
#endif
#if TC_RSA_HASH_PAIRS_ALL_WIDTHS(OAEP_DECRYPT_FULL) & ~TC_RSA_HASH_PAIRS_AVAILABLE
#error "RSA OAEP DECRYPT FULL selects a disabled hash"
#endif

#if TC_RSA_ENABLE_1024 && TC_RSA_OAEP_DECRYPT_FULL_1024_PAIRS != TC_RSA_HASH_PAIR_ALL &&           \
    (TC_RSA_OAEP_DECRYPT_FULL_1024_PAIRS & (31UL << 20))
#error "RSA-1024 OAEP requires a message digest shorter than SHA-512"
#endif

#ifndef TC_RSA_OAEP_DECRYPT_CRT_1024_PAIRS
#define TC_RSA_OAEP_DECRYPT_CRT_1024_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_OAEP_DECRYPT_CRT_2048_PAIRS
#define TC_RSA_OAEP_DECRYPT_CRT_2048_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_OAEP_DECRYPT_CRT_3072_PAIRS
#define TC_RSA_OAEP_DECRYPT_CRT_3072_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_OAEP_DECRYPT_CRT_4096_PAIRS
#define TC_RSA_OAEP_DECRYPT_CRT_4096_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#if TC_RSA_OAEP_DECRYPT_CRT_1024_PAIRS < 0 ||                                                      \
    TC_RSA_OAEP_DECRYPT_CRT_1024_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                   \
    TC_RSA_OAEP_DECRYPT_CRT_2048_PAIRS < 0 ||                                                      \
    TC_RSA_OAEP_DECRYPT_CRT_2048_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                   \
    TC_RSA_OAEP_DECRYPT_CRT_3072_PAIRS < 0 ||                                                      \
    TC_RSA_OAEP_DECRYPT_CRT_3072_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                   \
    TC_RSA_OAEP_DECRYPT_CRT_4096_PAIRS < 0 ||                                                      \
    TC_RSA_OAEP_DECRYPT_CRT_4096_PAIRS > TC_RSA_HASH_PAIR_ALL
#error "Invalid OAEP DECRYPT CRT hash-pair mask"
#endif
#define TC_RSA_OAEP_DECRYPT_CRT_MASK TC_RSA_HASH_PAIR_WIDTHS(OAEP_DECRYPT_CRT)
#if TC_RSA_OAEP_DECRYPT_CRT_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA OAEP DECRYPT CRT selects a disabled modulus width"
#endif
#if TC_RSA_HASH_PAIRS_ALL_WIDTHS(OAEP_DECRYPT_CRT) & ~TC_RSA_HASH_PAIRS_AVAILABLE
#error "RSA OAEP DECRYPT CRT selects a disabled hash"
#endif

#if TC_RSA_ENABLE_1024 && TC_RSA_OAEP_DECRYPT_CRT_1024_PAIRS != TC_RSA_HASH_PAIR_ALL &&            \
    (TC_RSA_OAEP_DECRYPT_CRT_1024_PAIRS & (31UL << 20))
#error "RSA-1024 OAEP requires a message digest shorter than SHA-512"
#endif

#define TC_RSA_OAEP_DECRYPT_MASK (TC_RSA_OAEP_DECRYPT_FULL_MASK | TC_RSA_OAEP_DECRYPT_CRT_MASK)
#define TC_RSA_OAEP_MASK (TC_RSA_OAEP_ENCRYPT_MASK | TC_RSA_OAEP_DECRYPT_MASK)

#ifndef TC_RSA_PSS_ENCODE_1024_PAIRS
#define TC_RSA_PSS_ENCODE_1024_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_ENCODE_2048_PAIRS
#define TC_RSA_PSS_ENCODE_2048_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_ENCODE_3072_PAIRS
#define TC_RSA_PSS_ENCODE_3072_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_ENCODE_4096_PAIRS
#define TC_RSA_PSS_ENCODE_4096_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#if TC_RSA_PSS_ENCODE_1024_PAIRS < 0 || TC_RSA_PSS_ENCODE_1024_PAIRS > TC_RSA_HASH_PAIR_ALL ||     \
    TC_RSA_PSS_ENCODE_2048_PAIRS < 0 || TC_RSA_PSS_ENCODE_2048_PAIRS > TC_RSA_HASH_PAIR_ALL ||     \
    TC_RSA_PSS_ENCODE_3072_PAIRS < 0 || TC_RSA_PSS_ENCODE_3072_PAIRS > TC_RSA_HASH_PAIR_ALL ||     \
    TC_RSA_PSS_ENCODE_4096_PAIRS < 0 || TC_RSA_PSS_ENCODE_4096_PAIRS > TC_RSA_HASH_PAIR_ALL
#error "Invalid PSS ENCODE hash-pair mask"
#endif
#define TC_RSA_PSS_ENCODE_MASK TC_RSA_HASH_PAIR_WIDTHS(PSS_ENCODE)
#if TC_RSA_PSS_ENCODE_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA PSS ENCODE selects a disabled modulus width"
#endif
#if TC_RSA_HASH_PAIRS_ALL_WIDTHS(PSS_ENCODE) & ~TC_RSA_HASH_PAIRS_AVAILABLE
#error "RSA PSS ENCODE selects a disabled hash"
#endif

#ifndef TC_RSA_PSS_VERIFY_1024_PAIRS
#define TC_RSA_PSS_VERIFY_1024_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_VERIFY_2048_PAIRS
#define TC_RSA_PSS_VERIFY_2048_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_VERIFY_3072_PAIRS
#define TC_RSA_PSS_VERIFY_3072_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_VERIFY_4096_PAIRS
#define TC_RSA_PSS_VERIFY_4096_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#if TC_RSA_PSS_VERIFY_1024_PAIRS < 0 || TC_RSA_PSS_VERIFY_1024_PAIRS > TC_RSA_HASH_PAIR_ALL ||     \
    TC_RSA_PSS_VERIFY_2048_PAIRS < 0 || TC_RSA_PSS_VERIFY_2048_PAIRS > TC_RSA_HASH_PAIR_ALL ||     \
    TC_RSA_PSS_VERIFY_3072_PAIRS < 0 || TC_RSA_PSS_VERIFY_3072_PAIRS > TC_RSA_HASH_PAIR_ALL ||     \
    TC_RSA_PSS_VERIFY_4096_PAIRS < 0 || TC_RSA_PSS_VERIFY_4096_PAIRS > TC_RSA_HASH_PAIR_ALL
#error "Invalid PSS VERIFY hash-pair mask"
#endif
#define TC_RSA_PSS_VERIFY_MASK TC_RSA_HASH_PAIR_WIDTHS(PSS_VERIFY)
#if TC_RSA_PSS_VERIFY_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA PSS VERIFY selects a disabled modulus width"
#endif
#if TC_RSA_HASH_PAIRS_ALL_WIDTHS(PSS_VERIFY) & ~TC_RSA_HASH_PAIRS_AVAILABLE
#error "RSA PSS VERIFY selects a disabled hash"
#endif

#ifndef TC_RSA_PSS_VERIFY_PREPARED_1024_PAIRS
#define TC_RSA_PSS_VERIFY_PREPARED_1024_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_VERIFY_PREPARED_2048_PAIRS
#define TC_RSA_PSS_VERIFY_PREPARED_2048_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_VERIFY_PREPARED_3072_PAIRS
#define TC_RSA_PSS_VERIFY_PREPARED_3072_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_VERIFY_PREPARED_4096_PAIRS
#define TC_RSA_PSS_VERIFY_PREPARED_4096_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#if TC_RSA_PSS_VERIFY_PREPARED_1024_PAIRS < 0 ||                                                   \
    TC_RSA_PSS_VERIFY_PREPARED_1024_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                \
    TC_RSA_PSS_VERIFY_PREPARED_2048_PAIRS < 0 ||                                                   \
    TC_RSA_PSS_VERIFY_PREPARED_2048_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                \
    TC_RSA_PSS_VERIFY_PREPARED_3072_PAIRS < 0 ||                                                   \
    TC_RSA_PSS_VERIFY_PREPARED_3072_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                \
    TC_RSA_PSS_VERIFY_PREPARED_4096_PAIRS < 0 ||                                                   \
    TC_RSA_PSS_VERIFY_PREPARED_4096_PAIRS > TC_RSA_HASH_PAIR_ALL
#error "Invalid PSS VERIFY PREPARED hash-pair mask"
#endif
#define TC_RSA_PSS_VERIFY_PREPARED_MASK TC_RSA_HASH_PAIR_WIDTHS(PSS_VERIFY_PREPARED)
#if TC_RSA_PSS_VERIFY_PREPARED_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA PSS VERIFY PREPARED selects a disabled modulus width"
#endif
#if TC_RSA_HASH_PAIRS_ALL_WIDTHS(PSS_VERIFY_PREPARED) & ~TC_RSA_HASH_PAIRS_AVAILABLE
#error "RSA PSS VERIFY PREPARED selects a disabled hash"
#endif

#ifndef TC_RSA_PSS_SIGN_FULL_1024_PAIRS
#define TC_RSA_PSS_SIGN_FULL_1024_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_SIGN_FULL_2048_PAIRS
#define TC_RSA_PSS_SIGN_FULL_2048_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_SIGN_FULL_3072_PAIRS
#define TC_RSA_PSS_SIGN_FULL_3072_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_SIGN_FULL_4096_PAIRS
#define TC_RSA_PSS_SIGN_FULL_4096_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#if TC_RSA_PSS_SIGN_FULL_1024_PAIRS < 0 ||                                                         \
    TC_RSA_PSS_SIGN_FULL_1024_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                      \
    TC_RSA_PSS_SIGN_FULL_2048_PAIRS < 0 ||                                                         \
    TC_RSA_PSS_SIGN_FULL_2048_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                      \
    TC_RSA_PSS_SIGN_FULL_3072_PAIRS < 0 ||                                                         \
    TC_RSA_PSS_SIGN_FULL_3072_PAIRS > TC_RSA_HASH_PAIR_ALL ||                                      \
    TC_RSA_PSS_SIGN_FULL_4096_PAIRS < 0 || TC_RSA_PSS_SIGN_FULL_4096_PAIRS > TC_RSA_HASH_PAIR_ALL
#error "Invalid PSS SIGN FULL hash-pair mask"
#endif
#define TC_RSA_PSS_SIGN_FULL_MASK TC_RSA_HASH_PAIR_WIDTHS(PSS_SIGN_FULL)
#if TC_RSA_PSS_SIGN_FULL_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA PSS SIGN FULL selects a disabled modulus width"
#endif
#if TC_RSA_HASH_PAIRS_ALL_WIDTHS(PSS_SIGN_FULL) & ~TC_RSA_HASH_PAIRS_AVAILABLE
#error "RSA PSS SIGN FULL selects a disabled hash"
#endif

#ifndef TC_RSA_PSS_SIGN_CRT_1024_PAIRS
#define TC_RSA_PSS_SIGN_CRT_1024_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_SIGN_CRT_2048_PAIRS
#define TC_RSA_PSS_SIGN_CRT_2048_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_SIGN_CRT_3072_PAIRS
#define TC_RSA_PSS_SIGN_CRT_3072_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#ifndef TC_RSA_PSS_SIGN_CRT_4096_PAIRS
#define TC_RSA_PSS_SIGN_CRT_4096_PAIRS TC_RSA_HASH_PAIR_ALL
#endif
#if TC_RSA_PSS_SIGN_CRT_1024_PAIRS < 0 || TC_RSA_PSS_SIGN_CRT_1024_PAIRS > TC_RSA_HASH_PAIR_ALL || \
    TC_RSA_PSS_SIGN_CRT_2048_PAIRS < 0 || TC_RSA_PSS_SIGN_CRT_2048_PAIRS > TC_RSA_HASH_PAIR_ALL || \
    TC_RSA_PSS_SIGN_CRT_3072_PAIRS < 0 || TC_RSA_PSS_SIGN_CRT_3072_PAIRS > TC_RSA_HASH_PAIR_ALL || \
    TC_RSA_PSS_SIGN_CRT_4096_PAIRS < 0 || TC_RSA_PSS_SIGN_CRT_4096_PAIRS > TC_RSA_HASH_PAIR_ALL
#error "Invalid PSS SIGN CRT hash-pair mask"
#endif
#define TC_RSA_PSS_SIGN_CRT_MASK TC_RSA_HASH_PAIR_WIDTHS(PSS_SIGN_CRT)
#if TC_RSA_PSS_SIGN_CRT_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA PSS SIGN CRT selects a disabled modulus width"
#endif
#if TC_RSA_HASH_PAIRS_ALL_WIDTHS(PSS_SIGN_CRT) & ~TC_RSA_HASH_PAIRS_AVAILABLE
#error "RSA PSS SIGN CRT selects a disabled hash"
#endif

#define TC_RSA_PSS_VERIFICATION_MASK (TC_RSA_PSS_VERIFY_MASK | TC_RSA_PSS_VERIFY_PREPARED_MASK)
#define TC_RSA_PSS_SIGN_MASK (TC_RSA_PSS_SIGN_FULL_MASK | TC_RSA_PSS_SIGN_CRT_MASK)
#define TC_RSA_PSS_MASK                                                                            \
  (TC_RSA_PSS_ENCODE_MASK | TC_RSA_PSS_VERIFICATION_MASK | TC_RSA_PSS_SIGN_MASK)

#ifndef TC_RSA_VERIFY_V15_SHA1_BITS
#define TC_RSA_VERIFY_V15_SHA1_BITS 16
#endif
#ifndef TC_RSA_VERIFY_V15_SHA224_BITS
#define TC_RSA_VERIFY_V15_SHA224_BITS 16
#endif
#ifndef TC_RSA_VERIFY_V15_SHA256_BITS
#define TC_RSA_VERIFY_V15_SHA256_BITS 16
#endif
#ifndef TC_RSA_VERIFY_V15_SHA384_BITS
#define TC_RSA_VERIFY_V15_SHA384_BITS 16
#endif
#ifndef TC_RSA_VERIFY_V15_SHA512_BITS
#define TC_RSA_VERIFY_V15_SHA512_BITS 16
#endif
#if TC_RSA_VERIFY_V15_SHA1_BITS < 0 || TC_RSA_VERIFY_V15_SHA1_BITS > 16 ||                         \
    TC_RSA_VERIFY_V15_SHA224_BITS < 0 || TC_RSA_VERIFY_V15_SHA224_BITS > 16 ||                     \
    TC_RSA_VERIFY_V15_SHA256_BITS < 0 || TC_RSA_VERIFY_V15_SHA256_BITS > 16 ||                     \
    TC_RSA_VERIFY_V15_SHA384_BITS < 0 || TC_RSA_VERIFY_V15_SHA384_BITS > 16 ||                     \
    TC_RSA_VERIFY_V15_SHA512_BITS < 0 || TC_RSA_VERIFY_V15_SHA512_BITS > 16
#error "Invalid RSA VERIFY_V15 modulus mask"
#endif
#define TC_RSA_VERIFY_V15_FOR(hash) TC_RSA_USE_BITS(TC_RSA_VERIFY_V15_##hash##_BITS)
#define TC_RSA_VERIFY_V15_MASK                                                                     \
  (TC_RSA_VERIFY_V15_FOR(SHA1) | TC_RSA_VERIFY_V15_FOR(SHA224) | TC_RSA_VERIFY_V15_FOR(SHA256) |   \
   TC_RSA_VERIFY_V15_FOR(SHA384) | TC_RSA_VERIFY_V15_FOR(SHA512))
#if TC_RSA_VERIFY_V15_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA VERIFY_V15 selects a disabled modulus width"
#endif
#ifndef TC_RSA_VERIFY_V15_PREPARED_SHA1_BITS
#define TC_RSA_VERIFY_V15_PREPARED_SHA1_BITS 16
#endif
#ifndef TC_RSA_VERIFY_V15_PREPARED_SHA224_BITS
#define TC_RSA_VERIFY_V15_PREPARED_SHA224_BITS 16
#endif
#ifndef TC_RSA_VERIFY_V15_PREPARED_SHA256_BITS
#define TC_RSA_VERIFY_V15_PREPARED_SHA256_BITS 16
#endif
#ifndef TC_RSA_VERIFY_V15_PREPARED_SHA384_BITS
#define TC_RSA_VERIFY_V15_PREPARED_SHA384_BITS 16
#endif
#ifndef TC_RSA_VERIFY_V15_PREPARED_SHA512_BITS
#define TC_RSA_VERIFY_V15_PREPARED_SHA512_BITS 16
#endif
#if TC_RSA_VERIFY_V15_PREPARED_SHA1_BITS < 0 || TC_RSA_VERIFY_V15_PREPARED_SHA1_BITS > 16 ||       \
    TC_RSA_VERIFY_V15_PREPARED_SHA224_BITS < 0 || TC_RSA_VERIFY_V15_PREPARED_SHA224_BITS > 16 ||   \
    TC_RSA_VERIFY_V15_PREPARED_SHA256_BITS < 0 || TC_RSA_VERIFY_V15_PREPARED_SHA256_BITS > 16 ||   \
    TC_RSA_VERIFY_V15_PREPARED_SHA384_BITS < 0 || TC_RSA_VERIFY_V15_PREPARED_SHA384_BITS > 16 ||   \
    TC_RSA_VERIFY_V15_PREPARED_SHA512_BITS < 0 || TC_RSA_VERIFY_V15_PREPARED_SHA512_BITS > 16
#error "Invalid RSA VERIFY_V15_PREPARED modulus mask"
#endif
#define TC_RSA_VERIFY_V15_PREPARED_FOR(hash)                                                       \
  TC_RSA_USE_BITS(TC_RSA_VERIFY_V15_PREPARED_##hash##_BITS)
#define TC_RSA_VERIFY_V15_PREPARED_MASK                                                            \
  (TC_RSA_VERIFY_V15_PREPARED_FOR(SHA1) | TC_RSA_VERIFY_V15_PREPARED_FOR(SHA224) |                 \
   TC_RSA_VERIFY_V15_PREPARED_FOR(SHA256) | TC_RSA_VERIFY_V15_PREPARED_FOR(SHA384) |               \
   TC_RSA_VERIFY_V15_PREPARED_FOR(SHA512))
#if TC_RSA_VERIFY_V15_PREPARED_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA VERIFY_V15_PREPARED selects a disabled modulus width"
#endif
#ifndef TC_RSA_RAW_PRIVATE_BITS
#define TC_RSA_RAW_PRIVATE_BITS 16
#endif
#if TC_RSA_RAW_PRIVATE_BITS < 0 || TC_RSA_RAW_PRIVATE_BITS > 16
#error "TC_RSA_RAW_PRIVATE_BITS must be a modulus mask or 16"
#endif
#define TC_RSA_RAW_PRIVATE_MASK TC_RSA_USE_BITS(TC_RSA_RAW_PRIVATE_BITS)
#if TC_RSA_RAW_PRIVATE_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "TC_RSA_RAW_PRIVATE_BITS selects a disabled modulus width"
#endif
#ifndef TC_RSA_SIGN_V15_FULL_SHA1_BITS
#define TC_RSA_SIGN_V15_FULL_SHA1_BITS 16
#endif
#ifndef TC_RSA_SIGN_V15_FULL_SHA224_BITS
#define TC_RSA_SIGN_V15_FULL_SHA224_BITS 16
#endif
#ifndef TC_RSA_SIGN_V15_FULL_SHA256_BITS
#define TC_RSA_SIGN_V15_FULL_SHA256_BITS 16
#endif
#ifndef TC_RSA_SIGN_V15_FULL_SHA384_BITS
#define TC_RSA_SIGN_V15_FULL_SHA384_BITS 16
#endif
#ifndef TC_RSA_SIGN_V15_FULL_SHA512_BITS
#define TC_RSA_SIGN_V15_FULL_SHA512_BITS 16
#endif
#if TC_RSA_SIGN_V15_FULL_SHA1_BITS < 0 || TC_RSA_SIGN_V15_FULL_SHA1_BITS > 16 ||                   \
    TC_RSA_SIGN_V15_FULL_SHA224_BITS < 0 || TC_RSA_SIGN_V15_FULL_SHA224_BITS > 16 ||               \
    TC_RSA_SIGN_V15_FULL_SHA256_BITS < 0 || TC_RSA_SIGN_V15_FULL_SHA256_BITS > 16 ||               \
    TC_RSA_SIGN_V15_FULL_SHA384_BITS < 0 || TC_RSA_SIGN_V15_FULL_SHA384_BITS > 16 ||               \
    TC_RSA_SIGN_V15_FULL_SHA512_BITS < 0 || TC_RSA_SIGN_V15_FULL_SHA512_BITS > 16
#error "Invalid RSA v1.5 FULL signing modulus mask"
#endif
#define TC_RSA_SIGN_V15_FULL_FOR(hash) TC_RSA_USE_BITS(TC_RSA_SIGN_V15_FULL_##hash##_BITS)
#define TC_RSA_SIGN_V15_FULL_MASK                                                                  \
  (TC_RSA_SIGN_V15_FULL_FOR(SHA1) | TC_RSA_SIGN_V15_FULL_FOR(SHA224) |                             \
   TC_RSA_SIGN_V15_FULL_FOR(SHA256) | TC_RSA_SIGN_V15_FULL_FOR(SHA384) |                           \
   TC_RSA_SIGN_V15_FULL_FOR(SHA512))
#if TC_RSA_SIGN_V15_FULL_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA v1.5 FULL signing selects a disabled modulus width"
#endif
#ifndef TC_RSA_SIGN_V15_CRT_SHA1_BITS
#define TC_RSA_SIGN_V15_CRT_SHA1_BITS 16
#endif
#ifndef TC_RSA_SIGN_V15_CRT_SHA224_BITS
#define TC_RSA_SIGN_V15_CRT_SHA224_BITS 16
#endif
#ifndef TC_RSA_SIGN_V15_CRT_SHA256_BITS
#define TC_RSA_SIGN_V15_CRT_SHA256_BITS 16
#endif
#ifndef TC_RSA_SIGN_V15_CRT_SHA384_BITS
#define TC_RSA_SIGN_V15_CRT_SHA384_BITS 16
#endif
#ifndef TC_RSA_SIGN_V15_CRT_SHA512_BITS
#define TC_RSA_SIGN_V15_CRT_SHA512_BITS 16
#endif
#if TC_RSA_SIGN_V15_CRT_SHA1_BITS < 0 || TC_RSA_SIGN_V15_CRT_SHA1_BITS > 16 ||                     \
    TC_RSA_SIGN_V15_CRT_SHA224_BITS < 0 || TC_RSA_SIGN_V15_CRT_SHA224_BITS > 16 ||                 \
    TC_RSA_SIGN_V15_CRT_SHA256_BITS < 0 || TC_RSA_SIGN_V15_CRT_SHA256_BITS > 16 ||                 \
    TC_RSA_SIGN_V15_CRT_SHA384_BITS < 0 || TC_RSA_SIGN_V15_CRT_SHA384_BITS > 16 ||                 \
    TC_RSA_SIGN_V15_CRT_SHA512_BITS < 0 || TC_RSA_SIGN_V15_CRT_SHA512_BITS > 16
#error "Invalid RSA v1.5 CRT signing modulus mask"
#endif
#define TC_RSA_SIGN_V15_CRT_FOR(hash) TC_RSA_USE_BITS(TC_RSA_SIGN_V15_CRT_##hash##_BITS)
#define TC_RSA_SIGN_V15_CRT_MASK                                                                   \
  (TC_RSA_SIGN_V15_CRT_FOR(SHA1) | TC_RSA_SIGN_V15_CRT_FOR(SHA224) |                               \
   TC_RSA_SIGN_V15_CRT_FOR(SHA256) | TC_RSA_SIGN_V15_CRT_FOR(SHA384) |                             \
   TC_RSA_SIGN_V15_CRT_FOR(SHA512))
#if TC_RSA_SIGN_V15_CRT_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "RSA v1.5 CRT signing selects a disabled modulus width"
#endif
#define TC_RSA_SIGN_V15_MASK (TC_RSA_SIGN_V15_FULL_MASK | TC_RSA_SIGN_V15_CRT_MASK)
#define TC_RSA_FULL_PRIVATE_MASK                                                                   \
  ((TC_ENABLE_RSA && TC_RSA_ENABLE_USE ? TC_RSA_ENABLED_WIDTHS : 0) | TC_RSA_RAW_PRIVATE_MASK |    \
   TC_RSA_SIGN_V15_FULL_MASK | TC_RSA_PSS_SIGN_FULL_MASK | TC_RSA_OAEP_DECRYPT_FULL_MASK)
#define TC_RSA_CRT_PRIVATE_MASK                                                                    \
  ((TC_ENABLE_RSA && TC_RSA_ENABLE_USE ? TC_RSA_ENABLED_WIDTHS : 0) | TC_RSA_SIGN_V15_CRT_MASK |   \
   TC_RSA_PSS_SIGN_CRT_MASK | TC_RSA_OAEP_DECRYPT_CRT_MASK)
#define TC_RSA_PRIVATE_EXP_MASK (TC_RSA_FULL_PRIVATE_MASK | TC_RSA_CRT_PRIVATE_MASK)
#define TC_RSA_SIGN_MASK                                                                           \
  ((TC_ENABLE_RSA && TC_RSA_ENABLE_USE ? TC_RSA_ENABLED_WIDTHS : 0) | TC_RSA_SIGN_V15_MASK |       \
   TC_RSA_PSS_SIGN_MASK)
#ifndef TC_RSA_VALIDATE_KEY_BITS
#define TC_RSA_VALIDATE_KEY_BITS 16
#endif
#if TC_RSA_VALIDATE_KEY_BITS < 0 || TC_RSA_VALIDATE_KEY_BITS > 16
#error "TC_RSA_VALIDATE_KEY_BITS must be a modulus mask or 16"
#endif
#define TC_RSA_VALIDATE_KEY_MASK TC_RSA_USE_BITS(TC_RSA_VALIDATE_KEY_BITS)
#if TC_RSA_VALIDATE_KEY_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "TC_RSA_VALIDATE_KEY_BITS selects a disabled modulus width"
#endif
#ifndef TC_RSA_VALIDATE_CRT_BITS
#define TC_RSA_VALIDATE_CRT_BITS 16
#endif
#if TC_RSA_VALIDATE_CRT_BITS < 0 || TC_RSA_VALIDATE_CRT_BITS > 16
#error "TC_RSA_VALIDATE_CRT_BITS must be a modulus mask or 16"
#endif
#define TC_RSA_VALIDATE_CRT_MASK TC_RSA_USE_BITS(TC_RSA_VALIDATE_CRT_BITS)
#if TC_RSA_VALIDATE_CRT_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "TC_RSA_VALIDATE_CRT_BITS selects a disabled modulus width"
#endif
#ifndef TC_RSA_DERIVE_CRT_BITS
#define TC_RSA_DERIVE_CRT_BITS 16
#endif
#if TC_RSA_DERIVE_CRT_BITS < 0 || TC_RSA_DERIVE_CRT_BITS > 16
#error "TC_RSA_DERIVE_CRT_BITS must be a modulus mask or 16"
#endif
#define TC_RSA_DERIVE_CRT_MASK TC_RSA_USE_BITS(TC_RSA_DERIVE_CRT_BITS)
#if TC_RSA_DERIVE_CRT_MASK & ~TC_RSA_ENABLED_WIDTHS
#error "TC_RSA_DERIVE_CRT_BITS selects a disabled modulus width"
#endif
#define TC_RSA_CRT_MASK (TC_RSA_VALIDATE_CRT_MASK | TC_RSA_DERIVE_CRT_MASK)
#define TC_RSA_KEY_INSPECTION_MASK (TC_RSA_VALIDATE_KEY_MASK | TC_RSA_CRT_MASK)
#define TC_RSA_PUBLIC_EXP_MASK                                                                     \
  ((TC_ENABLE_RSA && TC_RSA_ENABLE_USE ? TC_RSA_ENABLED_WIDTHS : 0) | TC_RSA_RAW_PUBLIC_MASK |     \
   TC_RSA_OAEP_ENCRYPT_MASK | TC_RSA_VERIFY_V15_MASK | TC_RSA_VERIFY_V15_PREPARED_MASK |           \
   TC_RSA_PSS_VERIFICATION_MASK)
#define TC_RSA_PREPARE_PUBLIC_MASK                                                                 \
  ((TC_ENABLE_RSA && TC_RSA_ENABLE_USE ? TC_RSA_ENABLED_WIDTHS : 0) |                              \
   TC_RSA_VERIFY_V15_PREPARED_MASK | TC_RSA_PSS_VERIFY_PREPARED_MASK)
#define TC_RSA_VERIFY_MASK                                                                         \
  ((TC_ENABLE_RSA && TC_RSA_ENABLE_USE ? TC_RSA_ENABLED_WIDTHS : 0) | TC_RSA_VERIFY_V15_MASK |     \
   TC_RSA_VERIFY_V15_PREPARED_MASK | TC_RSA_PSS_VERIFICATION_MASK)
#if TC_ENABLE_RSA && !TC_RSA_GENERATE_MASK && !TC_RSA_ENABLE_USE && !TC_RSA_PUBLIC_EXP_MASK &&     \
    !TC_RSA_ENCODE_V15_MASK && !TC_RSA_PSS_ENCODE_MASK && !TC_RSA_PRIVATE_EXP_MASK &&              \
    !TC_RSA_KEY_INSPECTION_MASK
#error "RSA requires key generation or key use"
#endif
/* RSA limb width:
 *   TC_RSA_WORD_MODE_AUTO - byte limbs with TC_RSA_SMALL or on AVR, else 32-bit
 *     (default)
 *   TC_RSA_WORD_MODE_WIDE - 64-bit limbs with a 128-bit product. Requires
 *     unsigned __int128.
 */
#define TC_RSA_WORD_MODE_AUTO 1
#define TC_RSA_WORD_MODE_WIDE 2
#ifndef TC_RSA_WORD_MODE
#define TC_RSA_WORD_MODE TC_RSA_WORD_MODE_AUTO
#endif
#if TC_RSA_WORD_MODE != TC_RSA_WORD_MODE_AUTO && TC_RSA_WORD_MODE != TC_RSA_WORD_MODE_WIDE
#error "TC_RSA_WORD_MODE must be TC_RSA_WORD_MODE_AUTO or TC_RSA_WORD_MODE_WIDE"
#endif
#if TC_RSA_WORD_MODE == TC_RSA_WORD_MODE_WIDE && (TC_RSA_SMALL || !defined(__SIZEOF_INT128__))
#error "TC_RSA_WORD_MODE_WIDE needs unsigned __int128 and excludes TC_RSA_SMALL"
#endif
/* Secret-exponent RSA exponentiation:
 *   TC_RSA_POWER_MODE_BINARY - square-and-multiply ladder, two multiplies per
 *     bit (default)
 *   TC_RSA_POWER_MODE_WINDOW - 4-bit windows over a masked table of sixteen
 *     powers
 */
#define TC_RSA_POWER_MODE_BINARY 1
#define TC_RSA_POWER_MODE_WINDOW 2
#ifndef TC_RSA_POWER_MODE
#define TC_RSA_POWER_MODE TC_RSA_POWER_MODE_BINARY
#endif
#if TC_RSA_POWER_MODE != TC_RSA_POWER_MODE_BINARY && TC_RSA_POWER_MODE != TC_RSA_POWER_MODE_WINDOW
#error "TC_RSA_POWER_MODE must be TC_RSA_POWER_MODE_BINARY or TC_RSA_POWER_MODE_WINDOW"
#endif

#ifndef TC_ENABLE_EC
#define TC_ENABLE_EC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_EC_ENABLE_KEYGEN
#define TC_EC_ENABLE_KEYGEN TC_ENABLE_EC
#endif
#ifndef TC_EC_ENABLE_USE
#define TC_EC_ENABLE_USE TC_ENABLE_EC
#endif
#ifndef TC_EC_ENABLE_P256
#define TC_EC_ENABLE_P256 TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_EC_ENABLE_P192
#define TC_EC_ENABLE_P192 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_EC_ENABLE_P384
#define TC_EC_ENABLE_P384 TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_EC_ENABLE_P521
#define TC_EC_ENABLE_P521 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_EC_ENABLE_BRAINPOOL_P256
#define TC_EC_ENABLE_BRAINPOOL_P256 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_EC_ENABLE_BRAINPOOL_P384
#define TC_EC_ENABLE_BRAINPOOL_P384 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_EC_ENABLE_BRAINPOOL_P512
#define TC_EC_ENABLE_BRAINPOOL_P512 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_EC_SMALL
#define TC_EC_SMALL TC_PROFILE_VALUE(0, 1, 0, 0)
#endif
#if (TC_ENABLE_EC != 0 && TC_ENABLE_EC != 1) ||                                                    \
    (TC_EC_ENABLE_KEYGEN != 0 && TC_EC_ENABLE_KEYGEN != 1) ||                                      \
    (TC_EC_ENABLE_USE != 0 && TC_EC_ENABLE_USE != 1) ||                                            \
    (TC_EC_ENABLE_P192 != 0 && TC_EC_ENABLE_P192 != 1) ||                                          \
    (TC_EC_ENABLE_P256 != 0 && TC_EC_ENABLE_P256 != 1) ||                                          \
    (TC_EC_ENABLE_P384 != 0 && TC_EC_ENABLE_P384 != 1) ||                                          \
    (TC_EC_ENABLE_P521 != 0 && TC_EC_ENABLE_P521 != 1) ||                                          \
    (TC_EC_ENABLE_BRAINPOOL_P256 != 0 && TC_EC_ENABLE_BRAINPOOL_P256 != 1) ||                      \
    (TC_EC_ENABLE_BRAINPOOL_P384 != 0 && TC_EC_ENABLE_BRAINPOOL_P384 != 1) ||                      \
    (TC_EC_ENABLE_BRAINPOOL_P512 != 0 && TC_EC_ENABLE_BRAINPOOL_P512 != 1) ||                      \
    (TC_EC_SMALL != 0 && TC_EC_SMALL != 1)
#error "EC switches must be 0 or 1"
#endif
#if TC_ENABLE_EC && !TC_EC_ENABLE_P192 && !TC_EC_ENABLE_P256 && !TC_EC_ENABLE_P384 &&              \
    !TC_EC_ENABLE_P521 && !TC_EC_ENABLE_BRAINPOOL_P256 && !TC_EC_ENABLE_BRAINPOOL_P384 &&          \
    !TC_EC_ENABLE_BRAINPOOL_P512
#error "EC requires at least one curve"
#endif
/* One bit selects each curve. Value 128 follows the
 * curve switches. Each operation also follows the use or keygen gate. */
#define TC_EC_CURVE_P192_BIT 1
#define TC_EC_CURVE_P256_BIT 2
#define TC_EC_CURVE_P384_BIT 4
#define TC_EC_CURVE_P521_BIT 8
#define TC_EC_CURVE_BRAINPOOL_P256_BIT 16
#define TC_EC_CURVE_BRAINPOOL_P384_BIT 32
#define TC_EC_CURVE_BRAINPOOL_P512_BIT 64
#define TC_EC_ENABLED_CURVES                                                                       \
  ((TC_EC_ENABLE_P192 * TC_EC_CURVE_P192_BIT) | (TC_EC_ENABLE_P256 * TC_EC_CURVE_P256_BIT) |       \
   (TC_EC_ENABLE_P384 * TC_EC_CURVE_P384_BIT) | (TC_EC_ENABLE_P521 * TC_EC_CURVE_P521_BIT) |       \
   (TC_EC_ENABLE_BRAINPOOL_P256 * TC_EC_CURVE_BRAINPOOL_P256_BIT) |                                \
   (TC_EC_ENABLE_BRAINPOOL_P384 * TC_EC_CURVE_BRAINPOOL_P384_BIT) |                                \
   (TC_EC_ENABLE_BRAINPOOL_P512 * TC_EC_CURVE_BRAINPOOL_P512_BIT))
#define TC_EC_CURVE_SELECTION(mask) ((mask) == 128 ? TC_EC_ENABLED_CURVES : (mask))
#ifndef TC_EC_PUBLIC_CURVES
#define TC_EC_PUBLIC_CURVES 128
#endif
#if TC_EC_PUBLIC_CURVES < 0 || TC_EC_PUBLIC_CURVES > 128
#error "TC_EC_PUBLIC_CURVES must be a curve mask or 128"
#endif
#if TC_ENABLE_EC && TC_EC_ENABLE_USE &&                                                            \
    (TC_EC_CURVE_SELECTION(TC_EC_PUBLIC_CURVES) & ~TC_EC_ENABLED_CURVES)
#error "TC_EC_PUBLIC_CURVES selects a disabled curve"
#endif
#define TC_EC_PUBLIC_MASK                                                                          \
  (TC_ENABLE_EC && TC_EC_ENABLE_USE ? TC_EC_CURVE_SELECTION(TC_EC_PUBLIC_CURVES) : 0)
#ifndef TC_EC_VALIDATE_CURVES
#define TC_EC_VALIDATE_CURVES 128
#endif
#if TC_EC_VALIDATE_CURVES < 0 || TC_EC_VALIDATE_CURVES > 128
#error "TC_EC_VALIDATE_CURVES must be a curve mask or 128"
#endif
#if TC_ENABLE_EC && TC_EC_ENABLE_USE &&                                                            \
    (TC_EC_CURVE_SELECTION(TC_EC_VALIDATE_CURVES) & ~TC_EC_ENABLED_CURVES)
#error "TC_EC_VALIDATE_CURVES selects a disabled curve"
#endif
#define TC_EC_VALIDATE_MASK                                                                        \
  (TC_ENABLE_EC && TC_EC_ENABLE_USE ? TC_EC_CURVE_SELECTION(TC_EC_VALIDATE_CURVES) : 0)
#define TC_EC_CVC_CURVES                                                                           \
  ((TC_ENABLE_PIV_CVC_VERIFY_P256 * TC_EC_CURVE_P256_BIT) |                                        \
   (TC_ENABLE_PIV_CVC_VERIFY_P384 * TC_EC_CURVE_P384_BIT))
#if TC_EC_CVC_CURVES && (!TC_ENABLE_EC || (TC_EC_CVC_CURVES & ~TC_EC_ENABLED_CURVES))
#error "PIV CVC verification requires EC and the selected curves"
#endif
#if TC_PIV_CVC_VERIFY_STANDALONE
#define TC_EC_CVC_VALIDATE_MASK TC_EC_CVC_CURVES
#elif TC_PIV_CVC_VERIFY_BUNDLE
#define TC_EC_CVC_VALIDATE_MASK                                                                    \
  (TC_EC_VALIDATE_MASK & (TC_EC_CURVE_P256_BIT | TC_EC_CURVE_P384_BIT))
#else
#define TC_EC_CVC_VALIDATE_MASK 0
#endif
#ifndef TC_EC_ECDH_CURVES
#define TC_EC_ECDH_CURVES 128
#endif
#if TC_EC_ECDH_CURVES < 0 || TC_EC_ECDH_CURVES > 128
#error "TC_EC_ECDH_CURVES must be a curve mask or 128"
#endif
#if TC_ENABLE_EC && TC_EC_ENABLE_USE &&                                                            \
    (TC_EC_CURVE_SELECTION(TC_EC_ECDH_CURVES) & ~TC_EC_ENABLED_CURVES)
#error "TC_EC_ECDH_CURVES selects a disabled curve"
#endif
#define TC_EC_ECDH_MASK                                                                            \
  (TC_ENABLE_EC && TC_EC_ENABLE_USE ? TC_EC_CURVE_SELECTION(TC_EC_ECDH_CURVES) : 0)
#ifndef TC_EC_VERIFY_CURVES
#define TC_EC_VERIFY_CURVES 128
#endif
#if TC_EC_VERIFY_CURVES < 0 || TC_EC_VERIFY_CURVES > 128
#error "TC_EC_VERIFY_CURVES must be a curve mask or 128"
#endif
#if TC_ENABLE_EC && TC_EC_ENABLE_USE &&                                                            \
    (TC_EC_CURVE_SELECTION(TC_EC_VERIFY_CURVES) & ~TC_EC_ENABLED_CURVES)
#error "TC_EC_VERIFY_CURVES selects a disabled curve"
#endif
#define TC_EC_VERIFY_MASK                                                                          \
  (TC_ENABLE_EC && TC_EC_ENABLE_USE ? TC_EC_CURVE_SELECTION(TC_EC_VERIFY_CURVES) : 0)
#ifndef TC_EC_SIGN_RANDOM_CURVES
#define TC_EC_SIGN_RANDOM_CURVES 128
#endif
#if TC_EC_SIGN_RANDOM_CURVES < 0 || TC_EC_SIGN_RANDOM_CURVES > 128
#error "TC_EC_SIGN_RANDOM_CURVES must be a curve mask or 128"
#endif
#if TC_ENABLE_EC && TC_EC_ENABLE_USE &&                                                            \
    (TC_EC_CURVE_SELECTION(TC_EC_SIGN_RANDOM_CURVES) & ~TC_EC_ENABLED_CURVES)
#error "TC_EC_SIGN_RANDOM_CURVES selects a disabled curve"
#endif
#define TC_EC_SIGN_RANDOM_MASK                                                                     \
  (TC_ENABLE_EC && TC_EC_ENABLE_USE ? TC_EC_CURVE_SELECTION(TC_EC_SIGN_RANDOM_CURVES) : 0)
#ifndef TC_EC_SIGN_RFC6979_CURVES
#define TC_EC_SIGN_RFC6979_CURVES 128
#endif
#if TC_EC_SIGN_RFC6979_CURVES < 0 || TC_EC_SIGN_RFC6979_CURVES > 128
#error "TC_EC_SIGN_RFC6979_CURVES must be a curve mask or 128"
#endif
#if TC_ENABLE_EC && TC_EC_ENABLE_USE &&                                                            \
    (TC_EC_CURVE_SELECTION(TC_EC_SIGN_RFC6979_CURVES) & ~TC_EC_ENABLED_CURVES)
#error "TC_EC_SIGN_RFC6979_CURVES selects a disabled curve"
#endif
#ifndef TC_EC_RFC6979_SHA1_CURVES
#define TC_EC_RFC6979_SHA1_CURVES 128
#endif
#if TC_EC_RFC6979_SHA1_CURVES < 0 || TC_EC_RFC6979_SHA1_CURVES > 128
#error "TC_EC_RFC6979_SHA1_CURVES must be a curve mask or 128"
#endif
#ifndef TC_EC_RFC6979_SHA224_CURVES
#define TC_EC_RFC6979_SHA224_CURVES 128
#endif
#if TC_EC_RFC6979_SHA224_CURVES < 0 || TC_EC_RFC6979_SHA224_CURVES > 128
#error "TC_EC_RFC6979_SHA224_CURVES must be a curve mask or 128"
#endif
#ifndef TC_EC_RFC6979_SHA256_CURVES
#define TC_EC_RFC6979_SHA256_CURVES 128
#endif
#if TC_EC_RFC6979_SHA256_CURVES < 0 || TC_EC_RFC6979_SHA256_CURVES > 128
#error "TC_EC_RFC6979_SHA256_CURVES must be a curve mask or 128"
#endif
#ifndef TC_EC_RFC6979_SHA384_CURVES
#define TC_EC_RFC6979_SHA384_CURVES 128
#endif
#if TC_EC_RFC6979_SHA384_CURVES < 0 || TC_EC_RFC6979_SHA384_CURVES > 128
#error "TC_EC_RFC6979_SHA384_CURVES must be a curve mask or 128"
#endif
#ifndef TC_EC_RFC6979_SHA512_CURVES
#define TC_EC_RFC6979_SHA512_CURVES 128
#endif
#if TC_EC_RFC6979_SHA512_CURVES < 0 || TC_EC_RFC6979_SHA512_CURVES > 128
#error "TC_EC_RFC6979_SHA512_CURVES must be a curve mask or 128"
#endif
#define TC_EC_RFC6979_HASH_CURVES                                                                  \
  ((TC_ENABLE_SHA1 ? TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA1_CURVES) : 0) |                       \
   (TC_ENABLE_SHA224 ? TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA224_CURVES) : 0) |                   \
   (TC_ENABLE_SHA256 ? TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA256_CURVES) : 0) |                   \
   (TC_ENABLE_SHA384 ? TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA384_CURVES) : 0) |                   \
   (TC_ENABLE_SHA512 ? TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA512_CURVES) : 0))
#define TC_EC_SIGN_RFC6979_MASK                                                                    \
  (TC_ENABLE_EC && TC_EC_ENABLE_USE ? TC_EC_CURVE_SELECTION(TC_EC_SIGN_RFC6979_CURVES) : 0)
#define TC_EC_SIGN_RFC6979_SUPPORTED (TC_EC_SIGN_RFC6979_MASK & TC_EC_RFC6979_HASH_CURVES)
#define TC_EC_SIGN_MASK (TC_EC_SIGN_RANDOM_MASK | TC_EC_SIGN_RFC6979_MASK)
#ifndef TC_EC_GENERATE_CURVES
#define TC_EC_GENERATE_CURVES 128
#endif
#if TC_EC_GENERATE_CURVES < 0 || TC_EC_GENERATE_CURVES > 128
#error "TC_EC_GENERATE_CURVES must be a curve mask or 128"
#endif
#if TC_ENABLE_EC && TC_EC_ENABLE_KEYGEN &&                                                         \
    (TC_EC_CURVE_SELECTION(TC_EC_GENERATE_CURVES) & ~TC_EC_ENABLED_CURVES)
#error "TC_EC_GENERATE_CURVES selects a disabled curve"
#endif
#define TC_EC_GENERATE_MASK                                                                        \
  (TC_ENABLE_EC && TC_EC_ENABLE_KEYGEN ? TC_EC_CURVE_SELECTION(TC_EC_GENERATE_CURVES) : 0)
#define TC_EC_PUBLIC_OPERATIONS                                                                    \
  (TC_EC_PUBLIC_MASK | TC_EC_VALIDATE_MASK | TC_EC_ECDH_MASK | TC_EC_VERIFY_MASK |                 \
   TC_EC_SIGN_MASK | TC_EC_GENERATE_MASK)
#if TC_ENABLE_EC && !(TC_EC_PUBLIC_OPERATIONS | TC_EC_CVC_VALIDATE_MASK)
#error "EC requires at least one enabled operation and curve"
#endif
/* EC limb width:
 *   TC_EC_WORD_MODE_AUTO - byte limbs with TC_EC_SMALL or on AVR, else 32-bit
 *     (default)
 *   TC_EC_WORD_MODE_WIDE - 64-bit limbs with a 128-bit product. Requires
 *     unsigned __int128.
 */
#define TC_EC_WORD_MODE_AUTO 1
#define TC_EC_WORD_MODE_WIDE 2
#ifndef TC_EC_WORD_MODE
#define TC_EC_WORD_MODE TC_EC_WORD_MODE_AUTO
#endif
#if TC_EC_WORD_MODE != TC_EC_WORD_MODE_AUTO && TC_EC_WORD_MODE != TC_EC_WORD_MODE_WIDE
#error "TC_EC_WORD_MODE must be TC_EC_WORD_MODE_AUTO or TC_EC_WORD_MODE_WIDE"
#endif
#if TC_EC_WORD_MODE == TC_EC_WORD_MODE_WIDE && (TC_EC_SMALL || !defined(__SIZEOF_INT128__))
#error "TC_EC_WORD_MODE_WIDE needs unsigned __int128 and excludes TC_EC_SMALL"
#endif
/* ECDSA verification scalar multiplication:
 *   TC_EC_VERIFY_MODE_SEQUENTIAL - two scalar multiplications, then one
 *     addition (default)
 *   TC_EC_VERIFY_MODE_SHAMIR - one joint double-and-add with G + Q precomputed
 */
#define TC_EC_VERIFY_MODE_SEQUENTIAL 1
#define TC_EC_VERIFY_MODE_SHAMIR 2
#ifndef TC_EC_VERIFY_MODE
#define TC_EC_VERIFY_MODE TC_EC_VERIFY_MODE_SEQUENTIAL
#endif
#if TC_EC_VERIFY_MODE != TC_EC_VERIFY_MODE_SEQUENTIAL &&                                           \
    TC_EC_VERIFY_MODE != TC_EC_VERIFY_MODE_SHAMIR
#error "TC_EC_VERIFY_MODE must be TC_EC_VERIFY_MODE_SEQUENTIAL or TC_EC_VERIFY_MODE_SHAMIR"
#endif
/* Montgomery multiplication for RSA and EC:
 *   TC_MP_MONTGOMERY_MODE_SEPARATED  - schoolbook product, then one reduction
 *     pass (default)
 *   TC_MP_MONTGOMERY_MODE_INTEGRATED - multiply and reduce limb by limb in one
 *     pass
 */
#define TC_MP_MONTGOMERY_MODE_SEPARATED 1
#define TC_MP_MONTGOMERY_MODE_INTEGRATED 2
#ifndef TC_MP_MONTGOMERY_MODE
#define TC_MP_MONTGOMERY_MODE TC_MP_MONTGOMERY_MODE_SEPARATED
#endif
#if TC_MP_MONTGOMERY_MODE != TC_MP_MONTGOMERY_MODE_SEPARATED &&                                    \
    TC_MP_MONTGOMERY_MODE != TC_MP_MONTGOMERY_MODE_INTEGRATED
#error "TC_MP_MONTGOMERY_MODE must be TC_MP_MONTGOMERY_MODE_SEPARATED or _INTEGRATED"
#endif
/* Verify each ECDSA signature before returning it, to catch faults during
 * signing. */
#ifndef TC_ECDSA_SIGN_VERIFY
#define TC_ECDSA_SIGN_VERIFY 1
#endif
#if TC_ECDSA_SIGN_VERIFY != 0 && TC_ECDSA_SIGN_VERIFY != 1
#error "TC_ECDSA_SIGN_VERIFY must be 0 or 1"
#endif

#ifndef TC_ENABLE_SSKDF
#define TC_ENABLE_SSKDF TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_SSKDF_SHA1_PUBLIC
#define TC_SSKDF_SHA1_PUBLIC TC_ENABLE_SHA1
#endif
#ifndef TC_SSKDF_SHA224_PUBLIC
#define TC_SSKDF_SHA224_PUBLIC TC_ENABLE_SHA224
#endif
#ifndef TC_SSKDF_SHA256_PUBLIC
#define TC_SSKDF_SHA256_PUBLIC TC_ENABLE_SHA256
#endif
#ifndef TC_SSKDF_SHA384_PUBLIC
#define TC_SSKDF_SHA384_PUBLIC TC_ENABLE_SHA384
#endif
#ifndef TC_SSKDF_SHA512_PUBLIC
#define TC_SSKDF_SHA512_PUBLIC TC_ENABLE_SHA512
#endif
#define TC_SSKDF_PUBLIC(hash) (TC_ENABLE_SSKDF && TC_ENABLE_##hash && TC_SSKDF_##hash##_PUBLIC)
#if TC_ENABLE_SSKDF != 0 && TC_ENABLE_SSKDF != 1
#error "TC_ENABLE_SSKDF must be 0 or 1"
#endif
#if TC_ENABLE_SSKDF && !(TC_ENABLE_SHA1 || TC_ENABLE_SHA224 || TC_ENABLE_SHA256 ||                 \
                         TC_ENABLE_SHA384 || TC_ENABLE_SHA512)
#error "Single-step KDF requires an enabled SHA algorithm"
#endif

/* NIST SP 800-90A deterministic random bit generators. Each mechanism is
 * compiled only when TC_ENABLE_DRBG is set. */
#ifndef TC_ENABLE_DRBG
#define TC_ENABLE_DRBG TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DRBG_ENABLE_HASH
#define TC_DRBG_ENABLE_HASH TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DRBG_ENABLE_HMAC
#define TC_DRBG_ENABLE_HMAC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DRBG_ENABLE_CTR
#define TC_DRBG_ENABLE_CTR TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
/* CTR_DRBG width values 0 through 7 are explicit AES width masks.
 * Value 8 selects the configured dynamic-key widths. */
#ifndef TC_AES_DRBG_CTR_DF_WIDTHS
#define TC_AES_DRBG_CTR_DF_WIDTHS 8
#endif
#ifndef TC_AES_DRBG_CTR_NO_DF_WIDTHS
#define TC_AES_DRBG_CTR_NO_DF_WIDTHS 8
#endif
#if TC_AES_DRBG_CTR_DF_WIDTHS < 0 || TC_AES_DRBG_CTR_DF_WIDTHS > 8 ||                              \
    TC_AES_DRBG_CTR_NO_DF_WIDTHS < 0 || TC_AES_DRBG_CTR_NO_DF_WIDTHS > 8
#error "Invalid CTR_DRBG AES key width mask"
#endif
#define TC_DRBG_CTR_CONFIGURED_WIDTHS (TC_AES_ENABLE_DYNAMIC ? TC_AES_DYNAMIC_WIDTHS : 0)
#define TC_DRBG_CTR_MODE_MASK(mode)                                                                \
  ((TC_ENABLE_DRBG && TC_DRBG_ENABLE_CTR && TC_ENABLE_AES)                                         \
       ? TC_AES_SELECT_WIDTHS(TC_AES_DRBG_CTR_##mode##_WIDTHS, TC_DRBG_CTR_CONFIGURED_WIDTHS)      \
       : 0)
#define TC_DRBG_CTR_WIDTH_MASK (TC_DRBG_CTR_MODE_MASK(DF) | TC_DRBG_CTR_MODE_MASK(NO_DF))
#define TC_DRBG_HAVE_CTR (TC_DRBG_CTR_WIDTH_MASK != 0)
#if (TC_ENABLE_DRBG != 0 && TC_ENABLE_DRBG != 1) ||                                                \
    (TC_DRBG_ENABLE_HASH != 0 && TC_DRBG_ENABLE_HASH != 1) ||                                      \
    (TC_DRBG_ENABLE_HMAC != 0 && TC_DRBG_ENABLE_HMAC != 1) ||                                      \
    (TC_DRBG_ENABLE_CTR != 0 && TC_DRBG_ENABLE_CTR != 1)
#error "DRBG switches must be 0 or 1"
#endif
#ifndef TC_DRBG_HASH_SHA1
#define TC_DRBG_HASH_SHA1 TC_ENABLE_SHA1
#endif
#ifndef TC_DRBG_HASH_SHA224
#define TC_DRBG_HASH_SHA224 TC_ENABLE_SHA224
#endif
#ifndef TC_DRBG_HASH_SHA256
#define TC_DRBG_HASH_SHA256 TC_ENABLE_SHA256
#endif
#ifndef TC_DRBG_HASH_SHA384
#define TC_DRBG_HASH_SHA384 TC_ENABLE_SHA384
#endif
#ifndef TC_DRBG_HASH_SHA512
#define TC_DRBG_HASH_SHA512 TC_ENABLE_SHA512
#endif
#define TC_DRBG_HASH_FOR(hash)                                                                     \
  (TC_ENABLE_DRBG && TC_DRBG_ENABLE_HASH && TC_ENABLE_##hash && TC_DRBG_HASH_##hash)
#define TC_DRBG_HAVE_HASH                                                                          \
  (TC_DRBG_HASH_FOR(SHA1) || TC_DRBG_HASH_FOR(SHA224) || TC_DRBG_HASH_FOR(SHA256) ||               \
   TC_DRBG_HASH_FOR(SHA384) || TC_DRBG_HASH_FOR(SHA512))
#ifndef TC_DRBG_HMAC_SHA1
#define TC_DRBG_HMAC_SHA1 TC_ENABLE_SHA1
#endif
#ifndef TC_DRBG_HMAC_SHA224
#define TC_DRBG_HMAC_SHA224 TC_ENABLE_SHA224
#endif
#ifndef TC_DRBG_HMAC_SHA256
#define TC_DRBG_HMAC_SHA256 TC_ENABLE_SHA256
#endif
#ifndef TC_DRBG_HMAC_SHA384
#define TC_DRBG_HMAC_SHA384 TC_ENABLE_SHA384
#endif
#ifndef TC_DRBG_HMAC_SHA512
#define TC_DRBG_HMAC_SHA512 TC_ENABLE_SHA512
#endif
#define TC_DRBG_HMAC_FOR(hash)                                                                     \
  (TC_ENABLE_DRBG && TC_DRBG_ENABLE_HMAC && TC_ENABLE_##hash && TC_DRBG_HMAC_##hash)
#define TC_DRBG_HAVE_HMAC                                                                          \
  (TC_DRBG_HMAC_FOR(SHA1) || TC_DRBG_HMAC_FOR(SHA224) || TC_DRBG_HMAC_FOR(SHA256) ||               \
   TC_DRBG_HMAC_FOR(SHA384) || TC_DRBG_HMAC_FOR(SHA512))
#if (TC_DRBG_HASH_SHA1 != 0 && TC_DRBG_HASH_SHA1 != 1) ||                                          \
    (TC_DRBG_HASH_SHA224 != 0 && TC_DRBG_HASH_SHA224 != 1) ||                                      \
    (TC_DRBG_HASH_SHA256 != 0 && TC_DRBG_HASH_SHA256 != 1) ||                                      \
    (TC_DRBG_HASH_SHA384 != 0 && TC_DRBG_HASH_SHA384 != 1) ||                                      \
    (TC_DRBG_HASH_SHA512 != 0 && TC_DRBG_HASH_SHA512 != 1) ||                                      \
    (TC_DRBG_HMAC_SHA1 != 0 && TC_DRBG_HMAC_SHA1 != 1) ||                                          \
    (TC_DRBG_HMAC_SHA224 != 0 && TC_DRBG_HMAC_SHA224 != 1) ||                                      \
    (TC_DRBG_HMAC_SHA256 != 0 && TC_DRBG_HMAC_SHA256 != 1) ||                                      \
    (TC_DRBG_HMAC_SHA384 != 0 && TC_DRBG_HMAC_SHA384 != 1) ||                                      \
    (TC_DRBG_HMAC_SHA512 != 0 && TC_DRBG_HMAC_SHA512 != 1)
#error "DRBG digest switches must be 0 or 1"
#endif
/* Largest DRBG entropy input per instantiate or reseed, in bytes, including a
 * nonce drawn from the entropy source. The default covers every mechanism at
 * its full strength. CTR_DRBG with AES-256 needs a 48-byte seed without a
 * derivation function (SP 800-90A Table 3). */
#ifndef TC_DRBG_MAX_ENTROPY_BYTES
#define TC_DRBG_MAX_ENTROPY_BYTES 64u
#endif
#if TC_ENABLE_DRBG && TC_DRBG_MAX_ENTROPY_BYTES < 48u
#error "TC_DRBG_MAX_ENTROPY_BYTES must hold a CTR_DRBG seed (48 bytes)"
#endif

/* Secret wiping and public argument checks are always enabled. Every final,
 * one-shot and failure path wipes key-dependent state, and every public entry
 * validates its pointers. CPU registers used as round working variables are
 * not wiped. Defining TC_ZEROIZE or TC_STRICT is an error because neither
 * behavior can be disabled.
 * TC_AVR_PROGMEM: keep constant tables in AVR flash. 0 copies them into SRAM.
 */
#if defined(TC_ZEROIZE) || defined(TC_STRICT)
#error "TC_ZEROIZE and TC_STRICT are removed: wiping and argument checks are always on"
#endif
#ifndef TC_AVR_PROGMEM
#define TC_AVR_PROGMEM TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#if TC_AVR_PROGMEM != 0 && TC_AVR_PROGMEM != 1
#error "TC_AVR_PROGMEM must be 0 or 1"
#endif
/* Minimum tag length in bytes for the default CCM, EAX, AES-CMAC and
 * DES-CMAC entry points. SP 800-38B Appendix A.2 asks for at least 64 bits
 * unless a protocol limits failed verifications. The value may be raised to
 * 16. Protocols with shorter tags call the explicit _short_tag entry points,
 * which take the lengths below this minimum. GCM keeps its SP 800-38D
 * lengths, and the EAX' tag is fixed at 4 bytes by ANSI C12.22. */
#if defined(TC_AES_EAX_MIN_TAG_LEN) || defined(TC_AES_CMAC_MIN_TAG_LEN) ||                         \
    defined(TC_DES_CMAC_MIN_TAG_LEN)
#error "Per-mode minimum tag lengths are removed: set TC_MIN_TAG_LEN or call the _short_tag APIs"
#endif
#ifndef TC_MIN_TAG_LEN
#define TC_MIN_TAG_LEN 8
#endif
#if TC_MIN_TAG_LEN < 8 || TC_MIN_TAG_LEN > 16
#error "TC_MIN_TAG_LEN must be in 8..16"
#endif
/* Library-wide floor in bytes for the default one-shot HMAC and verify APIs.
 * RFC 2104 section 5 asks for at least 80 bits and at least half the digest.
 * The floor must be at least 10 bytes, and hash.h raises it to half of each
 * digest (TC_HMAC_MIN_TAG_LEN_FOR). It may not exceed the digest length of
 * any selected public HMAC. */
#ifndef TC_HMAC_MIN_TAG_LEN
#define TC_HMAC_MIN_TAG_LEN 16
#endif
#if TC_ENABLE_HMAC && TC_HMAC_MIN_TAG_LEN < 10
#error "TC_HMAC_MIN_TAG_LEN must be at least 10"
#endif
#if ((TC_HMAC_CAN_GENERATE_ONESHOT(SHA1) || TC_HMAC_CAN_VERIFY(SHA1)) &&                           \
     TC_HMAC_MIN_TAG_LEN > 20) ||                                                                  \
    ((TC_HMAC_CAN_GENERATE_ONESHOT(SHA224) || TC_HMAC_CAN_VERIFY(SHA224)) &&                       \
     TC_HMAC_MIN_TAG_LEN > 28) ||                                                                  \
    ((TC_HMAC_CAN_GENERATE_ONESHOT(SHA256) || TC_HMAC_CAN_VERIFY(SHA256)) &&                       \
     TC_HMAC_MIN_TAG_LEN > 32) ||                                                                  \
    ((TC_HMAC_CAN_GENERATE_ONESHOT(SHA384) || TC_HMAC_CAN_VERIFY(SHA384)) &&                       \
     TC_HMAC_MIN_TAG_LEN > 48) ||                                                                  \
    ((TC_HMAC_CAN_GENERATE_ONESHOT(SHA512) || TC_HMAC_CAN_VERIFY(SHA512)) &&                       \
     TC_HMAC_MIN_TAG_LEN > 64)
#error "TC_HMAC_MIN_TAG_LEN must be at least 10 and at most every enabled public HMAC digest length"
#endif

#ifndef TC_CRC_ENABLE_16
#define TC_CRC_ENABLE_16 TC_ENABLE_CRC
#endif
#ifndef TC_CRC_ENABLE_32
#define TC_CRC_ENABLE_32 TC_ENABLE_CRC
#endif
#if (TC_CRC_ENABLE_16 != 0 && TC_CRC_ENABLE_16 != 1) ||                                            \
    (TC_CRC_ENABLE_32 != 0 && TC_CRC_ENABLE_32 != 1)
#error "CRC switches must be 0 or 1"
#endif
#if (TC_CRC_ENABLE_16 || TC_CRC_ENABLE_32) && !TC_ENABLE_CRC
#error "CRC variants require TC_ENABLE_CRC"
#endif

/* AES defaults favor small constant-time firmware: one key schedule size,
 * CTR only, no authentication-mode workspaces or lookup tables. */
#ifndef TC_AES_KEY_BITS
#define TC_AES_KEY_BITS 128
#endif
#ifndef TC_AES_ENABLE_DYNAMIC
#define TC_AES_ENABLE_DYNAMIC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_DYNAMIC_WIDTHS
#define TC_AES_DYNAMIC_WIDTHS 7
#endif
#ifndef TC_AES_DYNAMIC_CBC
#define TC_AES_DYNAMIC_CBC TC_AES_ENABLE_DYNAMIC
#endif
#ifndef TC_AES_DYNAMIC_CMAC
#define TC_AES_DYNAMIC_CMAC TC_AES_ENABLE_DYNAMIC
#endif
#if (TC_AES_DYNAMIC_CBC != 0 && TC_AES_DYNAMIC_CBC != 1) ||                                        \
    (TC_AES_DYNAMIC_CMAC != 0 && TC_AES_DYNAMIC_CMAC != 1)
#error "Dynamic AES mode switches must be 0 or 1"
#endif
#if (TC_AES_DYNAMIC_CBC || TC_AES_DYNAMIC_CMAC) && !TC_AES_ENABLE_DYNAMIC
#error "Dynamic AES modes require dynamic AES keys"
#endif
#if TC_AES_DYNAMIC_WIDTHS < 1 || TC_AES_DYNAMIC_WIDTHS > 7
#error "TC_AES_DYNAMIC_WIDTHS must select at least one AES key width"
#endif
#if TC_AES_ENABLE_DYNAMIC != 0 && TC_AES_ENABLE_DYNAMIC != 1
#error "TC_AES_ENABLE_DYNAMIC must be 0 or 1"
#endif
#if TC_AES_ENABLE_DYNAMIC && !TC_ENABLE_AES
#error "Dynamic AES requires TC_ENABLE_AES"
#endif
#ifndef TC_AES_ENABLE_CBC
#define TC_AES_ENABLE_CBC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_ENABLE_CBC_ENCRYPT
#define TC_AES_ENABLE_CBC_ENCRYPT TC_AES_ENABLE_CBC
#endif
#ifndef TC_AES_ENABLE_CBC_DECRYPT
#define TC_AES_ENABLE_CBC_DECRYPT TC_AES_ENABLE_CBC
#endif
#if (TC_AES_ENABLE_CBC_ENCRYPT != 0 && TC_AES_ENABLE_CBC_ENCRYPT != 1) ||                          \
    (TC_AES_ENABLE_CBC_DECRYPT != 0 && TC_AES_ENABLE_CBC_DECRYPT != 1)
#error "AES-CBC direction selectors must be 0 or 1"
#endif
#define TC_AES_PUBLIC_CBC (TC_AES_ENABLE_CBC_ENCRYPT || TC_AES_ENABLE_CBC_DECRYPT)
#ifndef TC_AES_ENABLE_ECB
#define TC_AES_ENABLE_ECB TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_ENABLE_ECB_ENCRYPT
#define TC_AES_ENABLE_ECB_ENCRYPT TC_AES_ENABLE_ECB
#endif
#ifndef TC_AES_ENABLE_ECB_DECRYPT
#define TC_AES_ENABLE_ECB_DECRYPT TC_AES_ENABLE_ECB
#endif
#if (TC_AES_ENABLE_ECB_ENCRYPT != 0 && TC_AES_ENABLE_ECB_ENCRYPT != 1) ||                          \
    (TC_AES_ENABLE_ECB_DECRYPT != 0 && TC_AES_ENABLE_ECB_DECRYPT != 1)
#error "AES-ECB direction selectors must be 0 or 1"
#endif
#define TC_AES_PUBLIC_ECB (TC_AES_ENABLE_ECB_ENCRYPT || TC_AES_ENABLE_ECB_DECRYPT)
#ifndef TC_AES_ENABLE_CTR
#define TC_AES_ENABLE_CTR TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_AES_ENABLE_OFB
#define TC_AES_ENABLE_OFB TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_ENABLE_GCM
#define TC_AES_ENABLE_GCM TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
/* Mode width masks use bits 0, 1 and 2 for AES-128, AES-192 and AES-256.
 * Value 8 uses the key widths from the enclosing AES configuration. */
#if TC_AES_KEY_BITS == 256
#define TC_AES_FIXED_WIDTH_MASK 4
#elif TC_AES_KEY_BITS == 192
#define TC_AES_FIXED_WIDTH_MASK 2
#else
#define TC_AES_FIXED_WIDTH_MASK 1
#endif
#define TC_AES_SELECT_WIDTHS(mask, configured)                                                     \
  (((mask) == 8) * (configured) + ((mask) != 8) * (mask))
#define TC_AES_WIDTH_ALLOWED(widths, length)                                                       \
  ((((widths) & 1) && (length) == 16) || (((widths) & 2) && (length) == 24) ||                     \
   (((widths) & 4) && (length) == 32))
#ifndef TC_AES_DYNAMIC_BLOCK_ENCRYPT_WIDTHS
#define TC_AES_DYNAMIC_BLOCK_ENCRYPT_WIDTHS 8
#endif
#if TC_AES_DYNAMIC_BLOCK_ENCRYPT_WIDTHS < 0 || TC_AES_DYNAMIC_BLOCK_ENCRYPT_WIDTHS > 8
#error "TC_AES_DYNAMIC_BLOCK_ENCRYPT_WIDTHS must select AES operation widths"
#endif
#define TC_AES_DYNAMIC_BLOCK_ENCRYPT_MASK                                                          \
  (TC_AES_ENABLE_DYNAMIC                                                                           \
       ? TC_AES_SELECT_WIDTHS(TC_AES_DYNAMIC_BLOCK_ENCRYPT_WIDTHS, TC_AES_DYNAMIC_WIDTHS)          \
       : 0)
#if (TC_AES_DYNAMIC_BLOCK_ENCRYPT_MASK & ~TC_AES_DYNAMIC_WIDTHS) != 0
#error "TC_AES_DYNAMIC_BLOCK_ENCRYPT_WIDTHS must be a subset of TC_AES_DYNAMIC_WIDTHS"
#endif
#ifndef TC_AES_DYNAMIC_BLOCK_DECRYPT_WIDTHS
#define TC_AES_DYNAMIC_BLOCK_DECRYPT_WIDTHS 8
#endif
#if TC_AES_DYNAMIC_BLOCK_DECRYPT_WIDTHS < 0 || TC_AES_DYNAMIC_BLOCK_DECRYPT_WIDTHS > 8
#error "TC_AES_DYNAMIC_BLOCK_DECRYPT_WIDTHS must select AES operation widths"
#endif
#define TC_AES_DYNAMIC_BLOCK_DECRYPT_MASK                                                          \
  (TC_AES_ENABLE_DYNAMIC                                                                           \
       ? TC_AES_SELECT_WIDTHS(TC_AES_DYNAMIC_BLOCK_DECRYPT_WIDTHS, TC_AES_DYNAMIC_WIDTHS)          \
       : 0)
#if (TC_AES_DYNAMIC_BLOCK_DECRYPT_MASK & ~TC_AES_DYNAMIC_WIDTHS) != 0
#error "TC_AES_DYNAMIC_BLOCK_DECRYPT_WIDTHS must be a subset of TC_AES_DYNAMIC_WIDTHS"
#endif
#ifndef TC_AES_DYNAMIC_CBC_ENCRYPT_WIDTHS
#define TC_AES_DYNAMIC_CBC_ENCRYPT_WIDTHS 8
#endif
#if TC_AES_DYNAMIC_CBC_ENCRYPT_WIDTHS < 0 || TC_AES_DYNAMIC_CBC_ENCRYPT_WIDTHS > 8
#error "TC_AES_DYNAMIC_CBC_ENCRYPT_WIDTHS must select AES operation widths"
#endif
#define TC_AES_DYNAMIC_CBC_ENCRYPT_MASK                                                            \
  (TC_AES_ENABLE_DYNAMIC ? TC_AES_SELECT_WIDTHS(TC_AES_DYNAMIC_CBC_ENCRYPT_WIDTHS,                 \
                                                TC_AES_DYNAMIC_CBC ? TC_AES_DYNAMIC_WIDTHS : 0)    \
                         : 0)
#if (TC_AES_DYNAMIC_CBC_ENCRYPT_MASK & ~TC_AES_DYNAMIC_WIDTHS) != 0
#error "TC_AES_DYNAMIC_CBC_ENCRYPT_WIDTHS must be a subset of TC_AES_DYNAMIC_WIDTHS"
#endif
#ifndef TC_AES_DYNAMIC_CBC_DECRYPT_WIDTHS
#define TC_AES_DYNAMIC_CBC_DECRYPT_WIDTHS 8
#endif
#if TC_AES_DYNAMIC_CBC_DECRYPT_WIDTHS < 0 || TC_AES_DYNAMIC_CBC_DECRYPT_WIDTHS > 8
#error "TC_AES_DYNAMIC_CBC_DECRYPT_WIDTHS must select AES operation widths"
#endif
#define TC_AES_DYNAMIC_CBC_DECRYPT_MASK                                                            \
  (TC_AES_ENABLE_DYNAMIC ? TC_AES_SELECT_WIDTHS(TC_AES_DYNAMIC_CBC_DECRYPT_WIDTHS,                 \
                                                TC_AES_DYNAMIC_CBC ? TC_AES_DYNAMIC_WIDTHS : 0)    \
                         : 0)
#if (TC_AES_DYNAMIC_CBC_DECRYPT_MASK & ~TC_AES_DYNAMIC_WIDTHS) != 0
#error "TC_AES_DYNAMIC_CBC_DECRYPT_WIDTHS must be a subset of TC_AES_DYNAMIC_WIDTHS"
#endif
#ifndef TC_AES_DYNAMIC_CMAC_WIDTHS
#define TC_AES_DYNAMIC_CMAC_WIDTHS 8
#endif
#if TC_AES_DYNAMIC_CMAC_WIDTHS < 0 || TC_AES_DYNAMIC_CMAC_WIDTHS > 8
#error "TC_AES_DYNAMIC_CMAC_WIDTHS must select AES operation widths"
#endif
#define TC_AES_DYNAMIC_CMAC_MASK                                                                   \
  (TC_AES_ENABLE_DYNAMIC ? TC_AES_SELECT_WIDTHS(TC_AES_DYNAMIC_CMAC_WIDTHS,                        \
                                                TC_AES_DYNAMIC_CMAC ? TC_AES_DYNAMIC_WIDTHS : 0)   \
                         : 0)
#if (TC_AES_DYNAMIC_CMAC_MASK & ~TC_AES_DYNAMIC_WIDTHS) != 0
#error "TC_AES_DYNAMIC_CMAC_WIDTHS must be a subset of TC_AES_DYNAMIC_WIDTHS"
#endif
#ifndef TC_AES_DYNAMIC_CMAC_VERIFY_WIDTHS
#define TC_AES_DYNAMIC_CMAC_VERIFY_WIDTHS 0
#endif
#if TC_AES_DYNAMIC_CMAC_VERIFY_WIDTHS < 0 || TC_AES_DYNAMIC_CMAC_VERIFY_WIDTHS > 8
#error "TC_AES_DYNAMIC_CMAC_VERIFY_WIDTHS must select AES operation widths"
#endif
#define TC_AES_DYNAMIC_CMAC_VERIFY_MASK                                                            \
  (TC_AES_ENABLE_DYNAMIC                                                                           \
       ? TC_AES_SELECT_WIDTHS(TC_AES_DYNAMIC_CMAC_VERIFY_WIDTHS, TC_AES_DYNAMIC_WIDTHS)            \
       : 0)
#if (TC_AES_DYNAMIC_CMAC_VERIFY_MASK & ~TC_AES_DYNAMIC_WIDTHS) != 0
#error "TC_AES_DYNAMIC_CMAC_VERIFY_WIDTHS must be a subset of TC_AES_DYNAMIC_WIDTHS"
#endif
#define TC_AES_DYNAMIC_KEY_MASK                                                                    \
  (TC_AES_DYNAMIC_BLOCK_ENCRYPT_MASK | TC_AES_DYNAMIC_BLOCK_DECRYPT_MASK |                         \
   TC_AES_DYNAMIC_CBC_ENCRYPT_MASK | TC_AES_DYNAMIC_CBC_DECRYPT_MASK |                             \
   TC_AES_DYNAMIC_CMAC_VERIFY_MASK)
#define TC_AES_DYNAMIC_CMAC_PROVIDER (TC_AES_DYNAMIC_CMAC_MASK || TC_PIV_SM_CORE)
#define TC_AES_MAX_SCHEDULE_BYTES(widths) (((widths) & 4) ? 240 : ((widths) & 2) ? 208 : 176)
#ifndef TC_AES_BINDING_BLOCK
#define TC_AES_BINDING_BLOCK TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_AES_BINDING_BLOCK != 0 && TC_AES_BINDING_BLOCK != 1
#error "TC_AES_BINDING_BLOCK must be 0 or 1"
#endif
#ifndef TC_AES_BLOCK_ENCRYPT_WIDTHS
#define TC_AES_BLOCK_ENCRYPT_WIDTHS 0
#endif
#ifndef TC_AES_BLOCK_DECRYPT_WIDTHS
#define TC_AES_BLOCK_DECRYPT_WIDTHS 0
#endif
#if TC_AES_BLOCK_ENCRYPT_WIDTHS < 0 || TC_AES_BLOCK_ENCRYPT_WIDTHS > 8 ||                          \
    TC_AES_BLOCK_DECRYPT_WIDTHS < 0 || TC_AES_BLOCK_DECRYPT_WIDTHS > 8
#error "Invalid AES block direction width mask"
#endif
#if TC_AES_BINDING_BLOCK
#define TC_AES_BLOCK_ENCRYPT_MASK                                                                  \
  TC_AES_SELECT_WIDTHS(TC_AES_BLOCK_ENCRYPT_WIDTHS, TC_AES_FIXED_WIDTH_MASK)
#define TC_AES_BLOCK_DECRYPT_MASK                                                                  \
  TC_AES_SELECT_WIDTHS(TC_AES_BLOCK_DECRYPT_WIDTHS, TC_AES_FIXED_WIDTH_MASK)
#if (TC_AES_BLOCK_ENCRYPT_WIDTHS | TC_AES_BLOCK_DECRYPT_WIDTHS) == 0
#error "Selected block directions require at least one AES operation and key width"
#endif
#else
#define TC_AES_BLOCK_ENCRYPT_MASK 0
#define TC_AES_BLOCK_DECRYPT_MASK 0
#endif
#define TC_AES_BINDING_BLOCK_MASK (TC_AES_BLOCK_ENCRYPT_MASK | TC_AES_BLOCK_DECRYPT_MASK)
#ifndef TC_AES_BINDING_IV_MODES
#define TC_AES_BINDING_IV_MODES TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_AES_BINDING_IV_MODES != 0 && TC_AES_BINDING_IV_MODES != 1
#error "TC_AES_BINDING_IV_MODES must be 0 or 1"
#endif
#ifndef TC_AES_CBC_ENCRYPT_WIDTHS
#define TC_AES_CBC_ENCRYPT_WIDTHS 0
#endif
#if TC_AES_CBC_ENCRYPT_WIDTHS < 0 || TC_AES_CBC_ENCRYPT_WIDTHS > 8
#error "Invalid TC_AES_CBC_ENCRYPT key-width mask"
#endif
#define TC_AES_CBC_ENCRYPT_MASK                                                                    \
  (TC_AES_BINDING_IV_MODES                                                                         \
       ? TC_AES_SELECT_WIDTHS(TC_AES_CBC_ENCRYPT_WIDTHS, TC_AES_FIXED_WIDTH_MASK)                  \
       : 0)
#ifndef TC_AES_CBC_DECRYPT_WIDTHS
#define TC_AES_CBC_DECRYPT_WIDTHS 0
#endif
#if TC_AES_CBC_DECRYPT_WIDTHS < 0 || TC_AES_CBC_DECRYPT_WIDTHS > 8
#error "Invalid TC_AES_CBC_DECRYPT key-width mask"
#endif
#define TC_AES_CBC_DECRYPT_MASK                                                                    \
  (TC_AES_BINDING_IV_MODES                                                                         \
       ? TC_AES_SELECT_WIDTHS(TC_AES_CBC_DECRYPT_WIDTHS, TC_AES_FIXED_WIDTH_MASK)                  \
       : 0)
#ifndef TC_AES_CTR_WIDTHS
#define TC_AES_CTR_WIDTHS 0
#endif
#if TC_AES_CTR_WIDTHS < 0 || TC_AES_CTR_WIDTHS > 8
#error "Invalid TC_AES_CTR key-width mask"
#endif
#define TC_AES_CTR_MASK                                                                            \
  (TC_AES_BINDING_IV_MODES ? TC_AES_SELECT_WIDTHS(TC_AES_CTR_WIDTHS, TC_AES_FIXED_WIDTH_MASK) : 0)
#ifndef TC_AES_OFB_WIDTHS
#define TC_AES_OFB_WIDTHS 0
#endif
#if TC_AES_OFB_WIDTHS < 0 || TC_AES_OFB_WIDTHS > 8
#error "Invalid TC_AES_OFB key-width mask"
#endif
#define TC_AES_OFB_MASK                                                                            \
  (TC_AES_BINDING_IV_MODES ? TC_AES_SELECT_WIDTHS(TC_AES_OFB_WIDTHS, TC_AES_FIXED_WIDTH_MASK) : 0)
#define TC_AES_IV_MODE_MASK                                                                        \
  (TC_AES_CBC_ENCRYPT_MASK | TC_AES_CBC_DECRYPT_MASK | TC_AES_CTR_MASK | TC_AES_OFB_MASK)
#if TC_AES_BINDING_IV_MODES && !TC_AES_IV_MODE_MASK
#error "Selected IV modes require at least one AES operation and key width"
#endif
#define TC_AES_BINDING_KEY_MASK (TC_AES_BINDING_BLOCK_MASK | TC_AES_IV_MODE_MASK)
#ifndef TC_AES_GCM_SEAL_WIDTHS
#define TC_AES_GCM_SEAL_WIDTHS 8
#endif
#ifndef TC_AES_GCM_OPEN_WIDTHS
#define TC_AES_GCM_OPEN_WIDTHS 8
#endif
#ifndef TC_AES_GCM_SEAL_ONESHOT_WIDTHS
#define TC_AES_GCM_SEAL_ONESHOT_WIDTHS 0
#endif
#ifndef TC_AES_GCM_SEAL_STREAM_WIDTHS
#define TC_AES_GCM_SEAL_STREAM_WIDTHS 0
#endif
#if TC_AES_GCM_SEAL_WIDTHS < 0 || TC_AES_GCM_SEAL_WIDTHS > 8 || TC_AES_GCM_OPEN_WIDTHS < 0 ||      \
    TC_AES_GCM_OPEN_WIDTHS > 8 || TC_AES_GCM_SEAL_ONESHOT_WIDTHS < 0 ||                            \
    TC_AES_GCM_SEAL_ONESHOT_WIDTHS > 8 || TC_AES_GCM_SEAL_STREAM_WIDTHS < 0 ||                     \
    TC_AES_GCM_SEAL_STREAM_WIDTHS > 8
#error "AES-GCM widths must select a key width mask or 8"
#endif
#define TC_AES_GCM_MASK(widths)                                                                    \
  (TC_AES_ENABLE_GCM * TC_AES_SELECT_WIDTHS(widths, TC_AES_FIXED_WIDTH_MASK))
#define TC_AES_GCM_SEAL_ONESHOT_MASK                                                               \
  (TC_AES_GCM_MASK(TC_AES_GCM_SEAL_WIDTHS) | TC_AES_GCM_MASK(TC_AES_GCM_SEAL_ONESHOT_WIDTHS))
#define TC_AES_GCM_SEAL_STREAM_MASK                                                                \
  (TC_AES_GCM_MASK(TC_AES_GCM_SEAL_WIDTHS) | TC_AES_GCM_MASK(TC_AES_GCM_SEAL_STREAM_WIDTHS))
#define TC_AES_GCM_SEAL_MASK (TC_AES_GCM_SEAL_ONESHOT_MASK | TC_AES_GCM_SEAL_STREAM_MASK)
#define TC_AES_GCM_OPEN_MASK TC_AES_GCM_MASK(TC_AES_GCM_OPEN_WIDTHS)
#define TC_AES_GCM_WIDTH_MASK (TC_AES_GCM_SEAL_MASK | TC_AES_GCM_OPEN_MASK)
#define TC_AES_GCM_FIXED_KEY (TC_AES_GCM_WIDTH_MASK == TC_AES_FIXED_WIDTH_MASK)
#if TC_AES_ENABLE_GCM && !TC_AES_GCM_WIDTH_MASK
#error "AES-GCM requires at least one seal or open key width"
#endif
#ifndef TC_AES_ENABLE_CCM
#define TC_AES_ENABLE_CCM TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_CCM_SEAL_WIDTHS
#define TC_AES_CCM_SEAL_WIDTHS 8
#endif
#ifndef TC_AES_CCM_OPEN_WIDTHS
#define TC_AES_CCM_OPEN_WIDTHS 8
#endif
#if TC_AES_CCM_SEAL_WIDTHS < 0 || TC_AES_CCM_SEAL_WIDTHS > 8 || TC_AES_CCM_OPEN_WIDTHS < 0 ||      \
    TC_AES_CCM_OPEN_WIDTHS > 8
#error "Invalid AES-CCM key width mask"
#endif
#define TC_AES_CCM_SEAL_MASK                                                                       \
  (TC_AES_ENABLE_CCM ? TC_AES_SELECT_WIDTHS(TC_AES_CCM_SEAL_WIDTHS, TC_AES_FIXED_WIDTH_MASK) : 0)
#define TC_AES_CCM_OPEN_MASK                                                                       \
  (TC_AES_ENABLE_CCM ? TC_AES_SELECT_WIDTHS(TC_AES_CCM_OPEN_WIDTHS, TC_AES_FIXED_WIDTH_MASK) : 0)
#define TC_AES_CCM_WIDTH_MASK (TC_AES_CCM_SEAL_MASK | TC_AES_CCM_OPEN_MASK)
#if TC_AES_ENABLE_CCM && !TC_AES_CCM_WIDTH_MASK
#error "AES-CCM requires at least one seal or open key width"
#endif
#ifndef TC_AES_ENABLE_EAX
#define TC_AES_ENABLE_EAX TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_EAX_SEAL_WIDTHS
#define TC_AES_EAX_SEAL_WIDTHS 8
#endif
#if TC_AES_EAX_SEAL_WIDTHS < 0 || TC_AES_EAX_SEAL_WIDTHS > 8
#error "Invalid AES-EAX seal key width mask"
#endif
#define TC_AES_EAX_SEAL_MASK                                                                       \
  (TC_AES_ENABLE_EAX ? TC_AES_SELECT_WIDTHS(TC_AES_EAX_SEAL_WIDTHS, TC_AES_FIXED_WIDTH_MASK) : 0)
#ifndef TC_AES_EAX_OPEN_WIDTHS
#define TC_AES_EAX_OPEN_WIDTHS 8
#endif
#if TC_AES_EAX_OPEN_WIDTHS < 0 || TC_AES_EAX_OPEN_WIDTHS > 8
#error "Invalid AES-EAX open key width mask"
#endif
#define TC_AES_EAX_OPEN_MASK                                                                       \
  (TC_AES_ENABLE_EAX ? TC_AES_SELECT_WIDTHS(TC_AES_EAX_OPEN_WIDTHS, TC_AES_FIXED_WIDTH_MASK) : 0)
#define TC_AES_EAX_WIDTH_MASK (TC_AES_EAX_SEAL_MASK | TC_AES_EAX_OPEN_MASK)
#if TC_AES_ENABLE_EAX && !TC_AES_EAX_WIDTH_MASK
#error "AES-EAX requires at least one seal or open key width"
#endif
#ifndef TC_AES_ENABLE_EAX_PRIME
#define TC_AES_ENABLE_EAX_PRIME TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_EAX_PRIME_SEAL_WIDTHS
#define TC_AES_EAX_PRIME_SEAL_WIDTHS 8
#endif
#if TC_AES_EAX_PRIME_SEAL_WIDTHS < 0 || TC_AES_EAX_PRIME_SEAL_WIDTHS > 8
#error "Invalid AES-EAX-PRIME seal key width mask"
#endif
#define TC_AES_EAX_PRIME_SEAL_MASK                                                                 \
  (TC_AES_ENABLE_EAX_PRIME                                                                         \
       ? TC_AES_SELECT_WIDTHS(TC_AES_EAX_PRIME_SEAL_WIDTHS, TC_AES_FIXED_WIDTH_MASK)               \
       : 0)
#ifndef TC_AES_EAX_PRIME_OPEN_WIDTHS
#define TC_AES_EAX_PRIME_OPEN_WIDTHS 8
#endif
#if TC_AES_EAX_PRIME_OPEN_WIDTHS < 0 || TC_AES_EAX_PRIME_OPEN_WIDTHS > 8
#error "Invalid AES-EAX-PRIME open key width mask"
#endif
#define TC_AES_EAX_PRIME_OPEN_MASK                                                                 \
  (TC_AES_ENABLE_EAX_PRIME                                                                         \
       ? TC_AES_SELECT_WIDTHS(TC_AES_EAX_PRIME_OPEN_WIDTHS, TC_AES_FIXED_WIDTH_MASK)               \
       : 0)
#define TC_AES_EAX_PRIME_WIDTH_MASK (TC_AES_EAX_PRIME_SEAL_MASK | TC_AES_EAX_PRIME_OPEN_MASK)
#if TC_AES_ENABLE_EAX_PRIME && !TC_AES_EAX_PRIME_WIDTH_MASK
#error "AES-EAX-PRIME requires at least one seal or open key width"
#endif
#ifndef TC_AES_ENABLE_SIV
#define TC_AES_ENABLE_SIV TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_SIV_SEAL_WIDTHS
#define TC_AES_SIV_SEAL_WIDTHS 8
#endif
#ifndef TC_AES_SIV_OPEN_WIDTHS
#define TC_AES_SIV_OPEN_WIDTHS 8
#endif
#if TC_AES_SIV_SEAL_WIDTHS < 0 || TC_AES_SIV_SEAL_WIDTHS > 8 || TC_AES_SIV_OPEN_WIDTHS < 0 ||      \
    TC_AES_SIV_OPEN_WIDTHS > 8
#error "Invalid AES-SIV key width mask"
#endif
#define TC_AES_SIV_SEAL_MASK                                                                       \
  (TC_AES_ENABLE_SIV ? TC_AES_SELECT_WIDTHS(TC_AES_SIV_SEAL_WIDTHS, TC_AES_FIXED_WIDTH_MASK) : 0)
#define TC_AES_SIV_OPEN_MASK                                                                       \
  (TC_AES_ENABLE_SIV ? TC_AES_SELECT_WIDTHS(TC_AES_SIV_OPEN_WIDTHS, TC_AES_FIXED_WIDTH_MASK) : 0)
#define TC_AES_SIV_WIDTH_MASK (TC_AES_SIV_SEAL_MASK | TC_AES_SIV_OPEN_MASK)
#if TC_AES_ENABLE_SIV && !TC_AES_SIV_WIDTH_MASK
#error "AES-SIV requires at least one seal or open key width"
#endif
#ifndef TC_AES_ENABLE_CMAC
#define TC_AES_ENABLE_CMAC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_CMAC_GENERATE_WIDTHS
#define TC_AES_CMAC_GENERATE_WIDTHS 8
#endif
#ifndef TC_AES_CMAC_GENERATE_ONESHOT_WIDTHS
#define TC_AES_CMAC_GENERATE_ONESHOT_WIDTHS 0
#endif
#ifndef TC_AES_CMAC_GENERATE_STREAM_WIDTHS
#define TC_AES_CMAC_GENERATE_STREAM_WIDTHS 0
#endif
#ifndef TC_AES_CMAC_VERIFY_WIDTHS
#define TC_AES_CMAC_VERIFY_WIDTHS 8
#endif
#if TC_AES_CMAC_GENERATE_WIDTHS < 0 || TC_AES_CMAC_GENERATE_WIDTHS > 8 ||                          \
    TC_AES_CMAC_GENERATE_ONESHOT_WIDTHS < 0 || TC_AES_CMAC_GENERATE_ONESHOT_WIDTHS > 8 ||          \
    TC_AES_CMAC_GENERATE_STREAM_WIDTHS < 0 || TC_AES_CMAC_GENERATE_STREAM_WIDTHS > 8 ||            \
    TC_AES_CMAC_VERIFY_WIDTHS < 0 || TC_AES_CMAC_VERIFY_WIDTHS > 8
#error "Invalid AES-CMAC key width mask"
#endif
#define TC_AES_CMAC_MASK(widths)                                                                   \
  (TC_AES_ENABLE_CMAC * TC_AES_SELECT_WIDTHS(widths, TC_AES_FIXED_WIDTH_MASK))
#define TC_AES_CMAC_GENERATE_ONESHOT_MASK                                                          \
  (TC_AES_CMAC_MASK(TC_AES_CMAC_GENERATE_WIDTHS) |                                                 \
   TC_AES_CMAC_MASK(TC_AES_CMAC_GENERATE_ONESHOT_WIDTHS))
#define TC_AES_CMAC_GENERATE_STREAM_MASK                                                           \
  (TC_AES_CMAC_MASK(TC_AES_CMAC_GENERATE_WIDTHS) |                                                 \
   TC_AES_CMAC_MASK(TC_AES_CMAC_GENERATE_STREAM_WIDTHS))
#define TC_AES_CMAC_GENERATE_MASK                                                                  \
  (TC_AES_CMAC_GENERATE_ONESHOT_MASK | TC_AES_CMAC_GENERATE_STREAM_MASK)
#define TC_AES_CMAC_VERIFY_MASK TC_AES_CMAC_MASK(TC_AES_CMAC_VERIFY_WIDTHS)
#define TC_AES_CMAC_ONESHOT_MASK (TC_AES_CMAC_GENERATE_ONESHOT_MASK | TC_AES_CMAC_VERIFY_MASK)
#define TC_AES_CMAC_WIDTH_MASK (TC_AES_CMAC_GENERATE_MASK | TC_AES_CMAC_VERIFY_MASK)
#ifndef TC_AES_CMAC_KDF_PROVIDER
#define TC_AES_CMAC_KDF_PROVIDER TC_AES_ENABLE_CMAC
#endif
#if TC_AES_CMAC_KDF_PROVIDER != 0 && TC_AES_CMAC_KDF_PROVIDER != 1
#error "TC_AES_CMAC_KDF_PROVIDER must be 0 or 1"
#endif
#ifndef TC_AES_CMAC_KDF_COUNTER_WIDTHS
#define TC_AES_CMAC_KDF_COUNTER_WIDTHS 8
#endif
#ifndef TC_AES_CMAC_KDF_FEEDBACK_WIDTHS
#define TC_AES_CMAC_KDF_FEEDBACK_WIDTHS 8
#endif
#ifndef TC_AES_CMAC_KDF_PIPELINE_WIDTHS
#define TC_AES_CMAC_KDF_PIPELINE_WIDTHS 8
#endif
#if TC_AES_CMAC_KDF_COUNTER_WIDTHS < 0 || TC_AES_CMAC_KDF_COUNTER_WIDTHS > 8 ||                    \
    TC_AES_CMAC_KDF_FEEDBACK_WIDTHS < 0 || TC_AES_CMAC_KDF_FEEDBACK_WIDTHS > 8 ||                  \
    TC_AES_CMAC_KDF_PIPELINE_WIDTHS < 0 || TC_AES_CMAC_KDF_PIPELINE_WIDTHS > 8
#error "Invalid AES-CMAC KBKDF key width mask"
#endif
#define TC_AES_CMAC_KDF_MODE_MASK(mode)                                                            \
  ((TC_ENABLE_KDF && TC_ENABLE_AES && TC_AES_ENABLE_CMAC && TC_AES_CMAC_KDF_PROVIDER)              \
       ? TC_AES_SELECT_WIDTHS(TC_AES_CMAC_KDF_##mode##_WIDTHS, TC_AES_FIXED_WIDTH_MASK)            \
       : 0)
#define TC_AES_CMAC_KDF_MASK                                                                       \
  (TC_AES_CMAC_KDF_MODE_MASK(COUNTER) | TC_AES_CMAC_KDF_MODE_MASK(FEEDBACK) |                      \
   TC_AES_CMAC_KDF_MODE_MASK(PIPELINE))
#define TC_AES_CMAC_KDF (TC_AES_CMAC_KDF_MASK != 0)
#define TC_AES_CMAC_STREAM_MASK (TC_AES_CMAC_GENERATE_STREAM_MASK | TC_AES_CMAC_KDF_MASK)
#define TC_AES_CMAC_FIXED_STREAM (TC_AES_CMAC_STREAM_MASK == TC_AES_FIXED_WIDTH_MASK)
/* SP 800-38F KW and KWP key wrap (aes_kw.c). */
#ifndef TC_AES_ENABLE_KW
#define TC_AES_ENABLE_KW TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AES_KW_WRAP_WIDTHS
#define TC_AES_KW_WRAP_WIDTHS 8
#endif
#ifndef TC_AES_KW_UNWRAP_WIDTHS
#define TC_AES_KW_UNWRAP_WIDTHS 8
#endif
#ifndef TC_AES_KWP_WRAP_WIDTHS
#define TC_AES_KWP_WRAP_WIDTHS 8
#endif
#ifndef TC_AES_KWP_UNWRAP_WIDTHS
#define TC_AES_KWP_UNWRAP_WIDTHS 8
#endif
#define TC_AES_KW_CONFIGURED_WIDTHS                                                                \
  (TC_AES_ENABLE_DYNAMIC ? TC_AES_DYNAMIC_WIDTHS : TC_AES_FIXED_WIDTH_MASK)
#define TC_AES_KW_OPERATION_MASK(widths)                                                           \
  (TC_AES_ENABLE_KW ? TC_AES_SELECT_WIDTHS(widths, TC_AES_KW_CONFIGURED_WIDTHS) : 0)
#if TC_AES_KW_WRAP_WIDTHS < 0 || TC_AES_KW_WRAP_WIDTHS > 8
#error "Invalid AES-KW_WRAP width mask"
#endif
#define TC_AES_KW_WRAP_MASK TC_AES_KW_OPERATION_MASK(TC_AES_KW_WRAP_WIDTHS)
#if TC_AES_KW_UNWRAP_WIDTHS < 0 || TC_AES_KW_UNWRAP_WIDTHS > 8
#error "Invalid AES-KW_UNWRAP width mask"
#endif
#define TC_AES_KW_UNWRAP_MASK TC_AES_KW_OPERATION_MASK(TC_AES_KW_UNWRAP_WIDTHS)
#if TC_AES_KWP_WRAP_WIDTHS < 0 || TC_AES_KWP_WRAP_WIDTHS > 8
#error "Invalid AES-KWP_WRAP width mask"
#endif
#define TC_AES_KWP_WRAP_MASK TC_AES_KW_OPERATION_MASK(TC_AES_KWP_WRAP_WIDTHS)
#if TC_AES_KWP_UNWRAP_WIDTHS < 0 || TC_AES_KWP_UNWRAP_WIDTHS > 8
#error "Invalid AES-KWP_UNWRAP width mask"
#endif
#define TC_AES_KWP_UNWRAP_MASK TC_AES_KW_OPERATION_MASK(TC_AES_KWP_UNWRAP_WIDTHS)
#define TC_AES_KW_WIDTH_MASK                                                                       \
  (TC_AES_KW_WRAP_MASK | TC_AES_KW_UNWRAP_MASK | TC_AES_KWP_WRAP_MASK | TC_AES_KWP_UNWRAP_MASK)
#if TC_AES_ENABLE_KW && !TC_AES_KW_WIDTH_MASK
#error "AES key wrap requires at least one operation and key width"
#endif
#ifndef TC_AES_TINY
#define TC_AES_TINY TC_PROFILE_VALUE(0, 1, 0, 0)
#endif
/* Single-block AES known-answer entry points used by the CAVP harness.
 * Production builds leave them off. */
#ifndef TC_AES_CAVP
#define TC_AES_CAVP 0
#endif
#if TC_AES_CAVP != 0 && TC_AES_CAVP != 1
#error "TC_AES_CAVP must be 0 or 1"
#endif
/* GCM GHASH implementation profiles. */
#define TC_AES_GCM_GHASH_MODE_AUTO 0
#define TC_AES_GCM_GHASH_MODE_BITWISE 1
#define TC_AES_GCM_GHASH_MODE_WIDE 2
#define TC_AES_GCM_GHASH_MODE_FAST_TABLE 3
#define TC_AES_GCM_GHASH_MODE_HARDWARE 4
#ifndef TC_AES_GCM_GHASH_MODE
#define TC_AES_GCM_GHASH_MODE TC_PROFILE_VALUE(0, 1, 0, 2)
#endif
/* S-box implementations:
 *   TC_AES_SBOX_MODE_CONSTANT_TIME - algebraic inversion (default)
 *   TC_AES_SBOX_MODE_RUNTIME       - generated in RAM, then masked scan
 *   TC_AES_SBOX_MODE_FAST          - direct lookup, not constant-time
 *   TC_AES_SBOX_MODE_PACKED        - algebraic inversion, four bytes per 32-bit
 *     word
 *   TC_AES_SBOX_MODE_RUNTIME_WORDS - generated in RAM. Masked scan one word at
 *     a time.
 */
#define TC_AES_SBOX_MODE_CONSTANT_TIME 1
#define TC_AES_SBOX_MODE_RUNTIME 2
#define TC_AES_SBOX_MODE_FAST 3
#define TC_AES_SBOX_MODE_PACKED 4
#define TC_AES_SBOX_MODE_RUNTIME_WORDS 5
#ifndef TC_AES_SBOX_MODE
#define TC_AES_SBOX_MODE TC_AES_SBOX_MODE_CONSTANT_TIME
#endif
/* Both runtime modes build their tables in RAM through TC_AES_init_sbox. */
#define TC_AES_SBOX_RUNTIME_TABLES                                                                 \
  (TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME ||                                                 \
   TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME_WORDS)
/* 0 keeps byte-safe operations. 1 enables portable native-width helpers. */
#ifndef TC_AES_WIDE_OPS
#define TC_AES_WIDE_OPS TC_PROFILE_VALUE(0, 0, 1, 1)
#endif
#if TC_AES_ENABLE_CBC != 0 && TC_AES_ENABLE_CBC != 1
#error "TC_AES_ENABLE_CBC must be 0 or 1"
#endif
#if TC_AES_ENABLE_ECB != 0 && TC_AES_ENABLE_ECB != 1
#error "TC_AES_ENABLE_ECB must be 0 or 1"
#endif
#if TC_AES_ENABLE_CTR != 0 && TC_AES_ENABLE_CTR != 1
#error "TC_AES_ENABLE_CTR must be 0 or 1"
#endif
#if TC_AES_ENABLE_OFB != 0 && TC_AES_ENABLE_OFB != 1
#error "TC_AES_ENABLE_OFB must be 0 or 1"
#endif
#if TC_AES_ENABLE_GCM != 0 && TC_AES_ENABLE_GCM != 1
#error "TC_AES_ENABLE_GCM must be 0 or 1"
#endif
#if TC_AES_ENABLE_CCM != 0 && TC_AES_ENABLE_CCM != 1
#error "TC_AES_ENABLE_CCM must be 0 or 1"
#endif
#if TC_AES_ENABLE_EAX != 0 && TC_AES_ENABLE_EAX != 1
#error "TC_AES_ENABLE_EAX must be 0 or 1"
#endif
#if TC_AES_ENABLE_EAX_PRIME != 0 && TC_AES_ENABLE_EAX_PRIME != 1
#error "TC_AES_ENABLE_EAX_PRIME must be 0 or 1"
#endif
#if TC_AES_ENABLE_SIV != 0 && TC_AES_ENABLE_SIV != 1
#error "TC_AES_ENABLE_SIV must be 0 or 1"
#endif
#if TC_AES_ENABLE_CMAC != 0 && TC_AES_ENABLE_CMAC != 1
#error "TC_AES_ENABLE_CMAC must be 0 or 1"
#endif
#if TC_AES_ENABLE_KW != 0 && TC_AES_ENABLE_KW != 1
#error "TC_AES_ENABLE_KW must be 0 or 1"
#endif
#if TC_AES_TINY != 0 && TC_AES_TINY != 1
#error "TC_AES_TINY must be 0 or 1"
#endif
#if TC_AES_WIDE_OPS != 0 && TC_AES_WIDE_OPS != 1
#error "TC_AES_WIDE_OPS must be 0 or 1"
#endif
/* Exactly one AES key schedule size per library profile. */
#if TC_AES_KEY_BITS != 128 && TC_AES_KEY_BITS != 192 && TC_AES_KEY_BITS != 256
#error "TC_AES_KEY_BITS must be 128, 192, or 256"
#endif
#if TC_AES_GCM_GHASH_MODE < TC_AES_GCM_GHASH_MODE_AUTO ||                                          \
    TC_AES_GCM_GHASH_MODE > TC_AES_GCM_GHASH_MODE_HARDWARE
#error "TC_AES_GCM_GHASH_MODE is invalid"
#endif
/* TC_AES_TINY rejects the per-key 256-byte fast GHASH table. */
#if TC_AES_TINY && TC_AES_GCM_GHASH_MODE == TC_AES_GCM_GHASH_MODE_FAST_TABLE
#error "TC_AES_TINY forbids the 256-byte fast GHASH table"
#endif
#if TC_AES_SBOX_MODE < TC_AES_SBOX_MODE_CONSTANT_TIME ||                                           \
    TC_AES_SBOX_MODE > TC_AES_SBOX_MODE_RUNTIME_WORDS
#error                                                                                             \
    "TC_AES_SBOX_MODE must be TC_AES_SBOX_MODE_CONSTANT_TIME, _RUNTIME, _FAST, _PACKED, or _RUNTIME_WORDS"
#endif

#ifndef TC_ENABLE_TWIC_OBJECT_CRYPTO
#define TC_ENABLE_TWIC_OBJECT_CRYPTO TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_TWIC_OBJECT_CRYPTO != 0 && TC_ENABLE_TWIC_OBJECT_CRYPTO != 1
#error "TC_ENABLE_TWIC_OBJECT_CRYPTO must be 0 or 1"
#endif
#ifndef TC_TWIC_OBJECT_ENCRYPT
#define TC_TWIC_OBJECT_ENCRYPT TC_ENABLE_TWIC_OBJECT_CRYPTO
#endif
#ifndef TC_TWIC_OBJECT_DECRYPT
#define TC_TWIC_OBJECT_DECRYPT TC_ENABLE_TWIC_OBJECT_CRYPTO
#endif
#if (TC_TWIC_OBJECT_ENCRYPT != 0 && TC_TWIC_OBJECT_ENCRYPT != 1) ||                                \
    (TC_TWIC_OBJECT_DECRYPT != 0 && TC_TWIC_OBJECT_DECRYPT != 1)
#error "TWIC object direction switches must be 0 or 1"
#endif
#if (TC_TWIC_OBJECT_ENCRYPT || TC_TWIC_OBJECT_DECRYPT) &&                                          \
    (!TC_ENABLE_TWIC_OBJECT_CRYPTO || !TC_ENABLE_AES)
#error "TWIC object operations require TWIC object crypto and AES"
#endif

/* DES defaults enable CTR and Triple DES only. DES has a 56-bit effective
 * key; use it only where a protocol requires it. */
/* DES S-box implementation:
 *   TC_DES_SBOX_MODE_CONSTANT_TIME - algebraic normal form (default)
 *   TC_DES_SBOX_MODE_FAST          - direct lookup, not constant-time */
#define TC_DES_SBOX_MODE_CONSTANT_TIME 1
#define TC_DES_SBOX_MODE_FAST 2
#ifndef TC_DES_SBOX_MODE
#define TC_DES_SBOX_MODE TC_DES_SBOX_MODE_CONSTANT_TIME
#endif
#if TC_DES_SBOX_MODE != TC_DES_SBOX_MODE_CONSTANT_TIME && TC_DES_SBOX_MODE != TC_DES_SBOX_MODE_FAST
#error "TC_DES_SBOX_MODE must be TC_DES_SBOX_MODE_CONSTANT_TIME or TC_DES_SBOX_MODE_FAST"
#endif
#ifndef TC_DES_ENABLE_ECB
#define TC_DES_ENABLE_ECB TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DES_ENABLE_ECB_ENCRYPT
#define TC_DES_ENABLE_ECB_ENCRYPT TC_DES_ENABLE_ECB
#endif
#ifndef TC_DES_ENABLE_ECB_DECRYPT
#define TC_DES_ENABLE_ECB_DECRYPT TC_DES_ENABLE_ECB
#endif
#if (TC_DES_ENABLE_ECB_ENCRYPT != 0 && TC_DES_ENABLE_ECB_ENCRYPT != 1) ||                          \
    (TC_DES_ENABLE_ECB_DECRYPT != 0 && TC_DES_ENABLE_ECB_DECRYPT != 1)
#error "DES-ECB direction selectors must be 0 or 1"
#endif
#define TC_DES_PUBLIC_ECB (TC_DES_ENABLE_ECB_ENCRYPT || TC_DES_ENABLE_ECB_DECRYPT)
#ifndef TC_DES_ENABLE_CBC
#define TC_DES_ENABLE_CBC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DES_ENABLE_CBC_ENCRYPT
#define TC_DES_ENABLE_CBC_ENCRYPT TC_DES_ENABLE_CBC
#endif
#ifndef TC_DES_ENABLE_CBC_DECRYPT
#define TC_DES_ENABLE_CBC_DECRYPT TC_DES_ENABLE_CBC
#endif
#ifndef TC_DES_ENABLE_CBC_ENCRYPT_INVERSE
#define TC_DES_ENABLE_CBC_ENCRYPT_INVERSE TC_DES_ENABLE_CBC
#endif
#ifndef TC_DES_ENABLE_CBC_DECRYPT_INVERSE
#define TC_DES_ENABLE_CBC_DECRYPT_INVERSE TC_DES_ENABLE_CBC
#endif
#if (TC_DES_ENABLE_CBC_ENCRYPT != 0 && TC_DES_ENABLE_CBC_ENCRYPT != 1) ||                          \
    (TC_DES_ENABLE_CBC_DECRYPT != 0 && TC_DES_ENABLE_CBC_DECRYPT != 1) ||                          \
    (TC_DES_ENABLE_CBC_ENCRYPT_INVERSE != 0 && TC_DES_ENABLE_CBC_ENCRYPT_INVERSE != 1) ||          \
    (TC_DES_ENABLE_CBC_DECRYPT_INVERSE != 0 && TC_DES_ENABLE_CBC_DECRYPT_INVERSE != 1)
#error "DES-CBC direction selectors must be 0 or 1"
#endif
#define TC_DES_PUBLIC_CBC                                                                          \
  (TC_DES_ENABLE_CBC_ENCRYPT || TC_DES_ENABLE_CBC_DECRYPT || TC_DES_ENABLE_CBC_ENCRYPT_INVERSE ||  \
   TC_DES_ENABLE_CBC_DECRYPT_INVERSE)
#ifndef TC_DES_ENABLE_CTR
#define TC_DES_ENABLE_CTR TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_DES_ENABLE_OFB
#define TC_DES_ENABLE_OFB TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DES_ENABLE_CFB1
#define TC_DES_ENABLE_CFB1 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DES_ENABLE_CFB1_ENCRYPT
#define TC_DES_ENABLE_CFB1_ENCRYPT TC_DES_ENABLE_CFB1
#endif
#ifndef TC_DES_ENABLE_CFB1_DECRYPT
#define TC_DES_ENABLE_CFB1_DECRYPT TC_DES_ENABLE_CFB1
#endif
#if (TC_DES_ENABLE_CFB1_ENCRYPT != 0 && TC_DES_ENABLE_CFB1_ENCRYPT != 1) ||                        \
    (TC_DES_ENABLE_CFB1_DECRYPT != 0 && TC_DES_ENABLE_CFB1_DECRYPT != 1)
#error "DES-CFB1 direction selectors must be 0 or 1"
#endif
#ifndef TC_DES_ENABLE_CFB8
#define TC_DES_ENABLE_CFB8 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DES_ENABLE_CFB8_ENCRYPT
#define TC_DES_ENABLE_CFB8_ENCRYPT TC_DES_ENABLE_CFB8
#endif
#ifndef TC_DES_ENABLE_CFB8_DECRYPT
#define TC_DES_ENABLE_CFB8_DECRYPT TC_DES_ENABLE_CFB8
#endif
#if (TC_DES_ENABLE_CFB8_ENCRYPT != 0 && TC_DES_ENABLE_CFB8_ENCRYPT != 1) ||                        \
    (TC_DES_ENABLE_CFB8_DECRYPT != 0 && TC_DES_ENABLE_CFB8_DECRYPT != 1)
#error "DES-CFB8 direction selectors must be 0 or 1"
#endif
#ifndef TC_DES_ENABLE_CFB64
#define TC_DES_ENABLE_CFB64 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DES_ENABLE_CFB64_ENCRYPT
#define TC_DES_ENABLE_CFB64_ENCRYPT TC_DES_ENABLE_CFB64
#endif
#ifndef TC_DES_ENABLE_CFB64_DECRYPT
#define TC_DES_ENABLE_CFB64_DECRYPT TC_DES_ENABLE_CFB64
#endif
#if (TC_DES_ENABLE_CFB64_ENCRYPT != 0 && TC_DES_ENABLE_CFB64_ENCRYPT != 1) ||                      \
    (TC_DES_ENABLE_CFB64_DECRYPT != 0 && TC_DES_ENABLE_CFB64_DECRYPT != 1)
#error "DES-CFB64 direction selectors must be 0 or 1"
#endif
#ifndef TC_DES_ENABLE_TDES
#define TC_DES_ENABLE_TDES TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_DES_ENABLE_CMAC
#define TC_DES_ENABLE_CMAC TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_DES_CMAC_DES_GENERATE
#define TC_DES_CMAC_DES_GENERATE TC_DES_ENABLE_CMAC
#endif
#ifndef TC_DES_CMAC_DES_GENERATE_ONESHOT
#define TC_DES_CMAC_DES_GENERATE_ONESHOT TC_DES_CMAC_DES_GENERATE
#endif
#ifndef TC_DES_CMAC_DES_GENERATE_STREAM
#define TC_DES_CMAC_DES_GENERATE_STREAM TC_DES_CMAC_DES_GENERATE
#endif
#ifndef TC_DES_CMAC_DES_VERIFY
#define TC_DES_CMAC_DES_VERIFY TC_DES_ENABLE_CMAC
#endif
#ifndef TC_DES_CMAC_TDEA2_GENERATE
#define TC_DES_CMAC_TDEA2_GENERATE TC_DES_ENABLE_CMAC
#endif
#ifndef TC_DES_CMAC_TDEA2_GENERATE_ONESHOT
#define TC_DES_CMAC_TDEA2_GENERATE_ONESHOT TC_DES_CMAC_TDEA2_GENERATE
#endif
#ifndef TC_DES_CMAC_TDEA2_GENERATE_STREAM
#define TC_DES_CMAC_TDEA2_GENERATE_STREAM TC_DES_CMAC_TDEA2_GENERATE
#endif
#ifndef TC_DES_CMAC_TDEA2_VERIFY
#define TC_DES_CMAC_TDEA2_VERIFY TC_DES_ENABLE_CMAC
#endif
#ifndef TC_DES_CMAC_TDEA3_GENERATE
#define TC_DES_CMAC_TDEA3_GENERATE TC_DES_ENABLE_CMAC
#endif
#ifndef TC_DES_CMAC_TDEA3_GENERATE_ONESHOT
#define TC_DES_CMAC_TDEA3_GENERATE_ONESHOT TC_DES_CMAC_TDEA3_GENERATE
#endif
#ifndef TC_DES_CMAC_TDEA3_GENERATE_STREAM
#define TC_DES_CMAC_TDEA3_GENERATE_STREAM TC_DES_CMAC_TDEA3_GENERATE
#endif
#ifndef TC_DES_CMAC_TDEA3_VERIFY
#define TC_DES_CMAC_TDEA3_VERIFY TC_DES_ENABLE_CMAC
#endif
#ifndef TC_DES_CMAC_KDF_PROVIDER
#define TC_DES_CMAC_KDF_PROVIDER TC_DES_ENABLE_CMAC
#endif
#ifndef TC_DES_CMAC_KDF_DES_COUNTER
#define TC_DES_CMAC_KDF_DES_COUNTER TC_DES_CMAC_KDF_PROVIDER
#endif
#ifndef TC_DES_CMAC_KDF_TDEA2_COUNTER
#define TC_DES_CMAC_KDF_TDEA2_COUNTER TC_DES_CMAC_KDF_PROVIDER
#endif
#ifndef TC_DES_CMAC_KDF_TDEA3_COUNTER
#define TC_DES_CMAC_KDF_TDEA3_COUNTER TC_DES_CMAC_KDF_PROVIDER
#endif
#ifndef TC_DES_CMAC_KDF_DES_FEEDBACK
#define TC_DES_CMAC_KDF_DES_FEEDBACK TC_DES_CMAC_KDF_PROVIDER
#endif
#ifndef TC_DES_CMAC_KDF_TDEA2_FEEDBACK
#define TC_DES_CMAC_KDF_TDEA2_FEEDBACK TC_DES_CMAC_KDF_PROVIDER
#endif
#ifndef TC_DES_CMAC_KDF_TDEA3_FEEDBACK
#define TC_DES_CMAC_KDF_TDEA3_FEEDBACK TC_DES_CMAC_KDF_PROVIDER
#endif
#ifndef TC_DES_CMAC_KDF_DES_PIPELINE
#define TC_DES_CMAC_KDF_DES_PIPELINE TC_DES_CMAC_KDF_PROVIDER
#endif
#ifndef TC_DES_CMAC_KDF_TDEA2_PIPELINE
#define TC_DES_CMAC_KDF_TDEA2_PIPELINE TC_DES_CMAC_KDF_PROVIDER
#endif
#ifndef TC_DES_CMAC_KDF_TDEA3_PIPELINE
#define TC_DES_CMAC_KDF_TDEA3_PIPELINE TC_DES_CMAC_KDF_PROVIDER
#endif
#ifndef TC_DES_ENABLE_ISO9797
#define TC_DES_ENABLE_ISO9797 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_DES_ISO9797_ALG1_TDEA2_GENERATE_PADDINGS
#define TC_DES_ISO9797_ALG1_TDEA2_GENERATE_PADDINGS 7
#endif
#ifndef TC_DES_ISO9797_ALG1_TDEA2_GENERATE_ONESHOT_PADDINGS
#define TC_DES_ISO9797_ALG1_TDEA2_GENERATE_ONESHOT_PADDINGS 0
#endif
#ifndef TC_DES_ISO9797_ALG1_TDEA2_GENERATE_STREAM_PADDINGS
#define TC_DES_ISO9797_ALG1_TDEA2_GENERATE_STREAM_PADDINGS 0
#endif
#ifndef TC_DES_ISO9797_ALG1_TDEA2_VERIFY_PADDINGS
#define TC_DES_ISO9797_ALG1_TDEA2_VERIFY_PADDINGS 7
#endif
#ifndef TC_DES_ISO9797_ALG1_TDEA3_GENERATE_PADDINGS
#define TC_DES_ISO9797_ALG1_TDEA3_GENERATE_PADDINGS 7
#endif
#ifndef TC_DES_ISO9797_ALG1_TDEA3_GENERATE_ONESHOT_PADDINGS
#define TC_DES_ISO9797_ALG1_TDEA3_GENERATE_ONESHOT_PADDINGS 0
#endif
#ifndef TC_DES_ISO9797_ALG1_TDEA3_GENERATE_STREAM_PADDINGS
#define TC_DES_ISO9797_ALG1_TDEA3_GENERATE_STREAM_PADDINGS 0
#endif
#ifndef TC_DES_ISO9797_ALG1_TDEA3_VERIFY_PADDINGS
#define TC_DES_ISO9797_ALG1_TDEA3_VERIFY_PADDINGS 7
#endif
#ifndef TC_DES_ISO9797_ALG3_TDEA2_GENERATE_PADDINGS
#define TC_DES_ISO9797_ALG3_TDEA2_GENERATE_PADDINGS 7
#endif
#ifndef TC_DES_ISO9797_ALG3_TDEA2_GENERATE_ONESHOT_PADDINGS
#define TC_DES_ISO9797_ALG3_TDEA2_GENERATE_ONESHOT_PADDINGS 0
#endif
#ifndef TC_DES_ISO9797_ALG3_TDEA2_GENERATE_STREAM_PADDINGS
#define TC_DES_ISO9797_ALG3_TDEA2_GENERATE_STREAM_PADDINGS 0
#endif
#ifndef TC_DES_ISO9797_ALG3_TDEA2_VERIFY_PADDINGS
#define TC_DES_ISO9797_ALG3_TDEA2_VERIFY_PADDINGS 7
#endif
#ifndef TC_DES_ISO9797_ALG3_TDEA3_GENERATE_PADDINGS
#define TC_DES_ISO9797_ALG3_TDEA3_GENERATE_PADDINGS 7
#endif
#ifndef TC_DES_ISO9797_ALG3_TDEA3_GENERATE_ONESHOT_PADDINGS
#define TC_DES_ISO9797_ALG3_TDEA3_GENERATE_ONESHOT_PADDINGS 0
#endif
#ifndef TC_DES_ISO9797_ALG3_TDEA3_GENERATE_STREAM_PADDINGS
#define TC_DES_ISO9797_ALG3_TDEA3_GENERATE_STREAM_PADDINGS 0
#endif
#ifndef TC_DES_ISO9797_ALG3_TDEA3_VERIFY_PADDINGS
#define TC_DES_ISO9797_ALG3_TDEA3_VERIFY_PADDINGS 7
#endif
#ifndef TC_DES_REJECT_WEAK_KEYS
#define TC_DES_REJECT_WEAK_KEYS TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_DES_ENABLE_ECB != 0 && TC_DES_ENABLE_ECB != 1
#error "TC_DES_ENABLE_ECB must be 0 or 1"
#endif
#if TC_DES_ENABLE_CBC != 0 && TC_DES_ENABLE_CBC != 1
#error "TC_DES_ENABLE_CBC must be 0 or 1"
#endif
#if TC_DES_ENABLE_CTR != 0 && TC_DES_ENABLE_CTR != 1
#error "TC_DES_ENABLE_CTR must be 0 or 1"
#endif
#if TC_DES_ENABLE_OFB != 0 && TC_DES_ENABLE_OFB != 1
#error "TC_DES_ENABLE_OFB must be 0 or 1"
#endif
#if TC_DES_ENABLE_CFB1 != 0 && TC_DES_ENABLE_CFB1 != 1
#error "TC_DES_ENABLE_CFB1 must be 0 or 1"
#endif
#if TC_DES_ENABLE_CFB8 != 0 && TC_DES_ENABLE_CFB8 != 1
#error "TC_DES_ENABLE_CFB8 must be 0 or 1"
#endif
#if TC_DES_ENABLE_CFB64 != 0 && TC_DES_ENABLE_CFB64 != 1
#error "TC_DES_ENABLE_CFB64 must be 0 or 1"
#endif
#if TC_DES_ENABLE_TDES != 0 && TC_DES_ENABLE_TDES != 1
#error "TC_DES_ENABLE_TDES must be 0 or 1"
#endif
#if TC_DES_ENABLE_CMAC != 0 && TC_DES_ENABLE_CMAC != 1
#error "TC_DES_ENABLE_CMAC must be 0 or 1"
#endif
#if TC_DES_CMAC_DES_GENERATE != 0 && TC_DES_CMAC_DES_GENERATE != 1
#error "TC_DES_CMAC_DES_GENERATE must be 0 or 1"
#endif
#if TC_DES_CMAC_DES_GENERATE_ONESHOT != 0 && TC_DES_CMAC_DES_GENERATE_ONESHOT != 1
#error "TC_DES_CMAC_DES_GENERATE_ONESHOT must be 0 or 1"
#endif
#if TC_DES_CMAC_DES_GENERATE_STREAM != 0 && TC_DES_CMAC_DES_GENERATE_STREAM != 1
#error "TC_DES_CMAC_DES_GENERATE_STREAM must be 0 or 1"
#endif
#if TC_DES_CMAC_DES_VERIFY != 0 && TC_DES_CMAC_DES_VERIFY != 1
#error "TC_DES_CMAC_DES_VERIFY must be 0 or 1"
#endif
#if TC_DES_CMAC_TDEA2_GENERATE != 0 && TC_DES_CMAC_TDEA2_GENERATE != 1
#error "TC_DES_CMAC_TDEA2_GENERATE must be 0 or 1"
#endif
#if TC_DES_CMAC_TDEA2_GENERATE_ONESHOT != 0 && TC_DES_CMAC_TDEA2_GENERATE_ONESHOT != 1
#error "TC_DES_CMAC_TDEA2_GENERATE_ONESHOT must be 0 or 1"
#endif
#if TC_DES_CMAC_TDEA2_GENERATE_STREAM != 0 && TC_DES_CMAC_TDEA2_GENERATE_STREAM != 1
#error "TC_DES_CMAC_TDEA2_GENERATE_STREAM must be 0 or 1"
#endif
#if TC_DES_CMAC_TDEA2_VERIFY != 0 && TC_DES_CMAC_TDEA2_VERIFY != 1
#error "TC_DES_CMAC_TDEA2_VERIFY must be 0 or 1"
#endif
#if TC_DES_CMAC_TDEA3_GENERATE != 0 && TC_DES_CMAC_TDEA3_GENERATE != 1
#error "TC_DES_CMAC_TDEA3_GENERATE must be 0 or 1"
#endif
#if TC_DES_CMAC_TDEA3_GENERATE_ONESHOT != 0 && TC_DES_CMAC_TDEA3_GENERATE_ONESHOT != 1
#error "TC_DES_CMAC_TDEA3_GENERATE_ONESHOT must be 0 or 1"
#endif
#if TC_DES_CMAC_TDEA3_GENERATE_STREAM != 0 && TC_DES_CMAC_TDEA3_GENERATE_STREAM != 1
#error "TC_DES_CMAC_TDEA3_GENERATE_STREAM must be 0 or 1"
#endif
#if TC_DES_CMAC_TDEA3_VERIFY != 0 && TC_DES_CMAC_TDEA3_VERIFY != 1
#error "TC_DES_CMAC_TDEA3_VERIFY must be 0 or 1"
#endif
#if TC_DES_CMAC_KDF_PROVIDER != 0 && TC_DES_CMAC_KDF_PROVIDER != 1
#error "TC_DES_CMAC_KDF_PROVIDER must be 0 or 1"
#endif
#define TC_DES_CMAC_DIRECTION_MASK(direction)                                                      \
  ((TC_ENABLE_DES && TC_DES_ENABLE_CMAC)                                                           \
       ? (TC_DES_CMAC_DES_##direction | (TC_DES_CMAC_TDEA2_##direction << 1) |                     \
          (TC_DES_CMAC_TDEA3_##direction << 2))                                                    \
       : 0)
#define TC_DES_CMAC_GENERATE_ONESHOT_MASK TC_DES_CMAC_DIRECTION_MASK(GENERATE_ONESHOT)
#define TC_DES_CMAC_GENERATE_STREAM_MASK TC_DES_CMAC_DIRECTION_MASK(GENERATE_STREAM)
#define TC_DES_CMAC_GENERATE_MASK                                                                  \
  (TC_DES_CMAC_GENERATE_ONESHOT_MASK | TC_DES_CMAC_GENERATE_STREAM_MASK)
#define TC_DES_CMAC_VERIFY_MASK TC_DES_CMAC_DIRECTION_MASK(VERIFY)
#if TC_DES_CMAC_KDF_DES_COUNTER != 0 && TC_DES_CMAC_KDF_DES_COUNTER != 1
#error "TC_DES_CMAC_KDF_DES_COUNTER must be 0 or 1"
#endif
#if TC_DES_CMAC_KDF_TDEA2_COUNTER != 0 && TC_DES_CMAC_KDF_TDEA2_COUNTER != 1
#error "TC_DES_CMAC_KDF_TDEA2_COUNTER must be 0 or 1"
#endif
#if TC_DES_CMAC_KDF_TDEA3_COUNTER != 0 && TC_DES_CMAC_KDF_TDEA3_COUNTER != 1
#error "TC_DES_CMAC_KDF_TDEA3_COUNTER must be 0 or 1"
#endif
#if TC_DES_CMAC_KDF_DES_FEEDBACK != 0 && TC_DES_CMAC_KDF_DES_FEEDBACK != 1
#error "TC_DES_CMAC_KDF_DES_FEEDBACK must be 0 or 1"
#endif
#if TC_DES_CMAC_KDF_TDEA2_FEEDBACK != 0 && TC_DES_CMAC_KDF_TDEA2_FEEDBACK != 1
#error "TC_DES_CMAC_KDF_TDEA2_FEEDBACK must be 0 or 1"
#endif
#if TC_DES_CMAC_KDF_TDEA3_FEEDBACK != 0 && TC_DES_CMAC_KDF_TDEA3_FEEDBACK != 1
#error "TC_DES_CMAC_KDF_TDEA3_FEEDBACK must be 0 or 1"
#endif
#if TC_DES_CMAC_KDF_DES_PIPELINE != 0 && TC_DES_CMAC_KDF_DES_PIPELINE != 1
#error "TC_DES_CMAC_KDF_DES_PIPELINE must be 0 or 1"
#endif
#if TC_DES_CMAC_KDF_TDEA2_PIPELINE != 0 && TC_DES_CMAC_KDF_TDEA2_PIPELINE != 1
#error "TC_DES_CMAC_KDF_TDEA2_PIPELINE must be 0 or 1"
#endif
#if TC_DES_CMAC_KDF_TDEA3_PIPELINE != 0 && TC_DES_CMAC_KDF_TDEA3_PIPELINE != 1
#error "TC_DES_CMAC_KDF_TDEA3_PIPELINE must be 0 or 1"
#endif
#define TC_DES_CMAC_KDF_MODE_MASK(mode)                                                            \
  ((TC_ENABLE_KDF && TC_ENABLE_DES && TC_DES_CMAC_KDF_PROVIDER)                                    \
       ? (TC_DES_CMAC_KDF_DES_##mode | (TC_DES_CMAC_KDF_TDEA2_##mode << 1) |                       \
          (TC_DES_CMAC_KDF_TDEA3_##mode << 2))                                                     \
       : 0)
#define TC_DES_CMAC_KDF_MASK                                                                       \
  (TC_DES_CMAC_KDF_MODE_MASK(COUNTER) | TC_DES_CMAC_KDF_MODE_MASK(FEEDBACK) |                      \
   TC_DES_CMAC_KDF_MODE_MASK(PIPELINE))
#define TC_DES_CMAC_KDF (TC_DES_CMAC_KDF_MASK != 0)
#define TC_DES_CMAC_STREAM_MASK (TC_DES_CMAC_GENERATE_STREAM_MASK | TC_DES_CMAC_KDF_MASK)
#if TC_DES_ENABLE_ISO9797 != 0 && TC_DES_ENABLE_ISO9797 != 1
#error "TC_DES_ENABLE_ISO9797 must be 0 or 1"
#endif
#if (TC_DES_ISO9797_ALG1_TDEA2_GENERATE_PADDINGS < 0 ||                                            \
     TC_DES_ISO9797_ALG1_TDEA2_GENERATE_PADDINGS > 7) ||                                           \
    (TC_DES_ISO9797_ALG1_TDEA2_GENERATE_ONESHOT_PADDINGS < 0 ||                                    \
     TC_DES_ISO9797_ALG1_TDEA2_GENERATE_ONESHOT_PADDINGS > 7) ||                                   \
    (TC_DES_ISO9797_ALG1_TDEA2_GENERATE_STREAM_PADDINGS < 0 ||                                     \
     TC_DES_ISO9797_ALG1_TDEA2_GENERATE_STREAM_PADDINGS > 7) ||                                    \
    (TC_DES_ISO9797_ALG1_TDEA2_VERIFY_PADDINGS < 0 ||                                              \
     TC_DES_ISO9797_ALG1_TDEA2_VERIFY_PADDINGS > 7) ||                                             \
    (TC_DES_ISO9797_ALG1_TDEA3_GENERATE_PADDINGS < 0 ||                                            \
     TC_DES_ISO9797_ALG1_TDEA3_GENERATE_PADDINGS > 7) ||                                           \
    (TC_DES_ISO9797_ALG1_TDEA3_GENERATE_ONESHOT_PADDINGS < 0 ||                                    \
     TC_DES_ISO9797_ALG1_TDEA3_GENERATE_ONESHOT_PADDINGS > 7) ||                                   \
    (TC_DES_ISO9797_ALG1_TDEA3_GENERATE_STREAM_PADDINGS < 0 ||                                     \
     TC_DES_ISO9797_ALG1_TDEA3_GENERATE_STREAM_PADDINGS > 7) ||                                    \
    (TC_DES_ISO9797_ALG1_TDEA3_VERIFY_PADDINGS < 0 ||                                              \
     TC_DES_ISO9797_ALG1_TDEA3_VERIFY_PADDINGS > 7) ||                                             \
    (TC_DES_ISO9797_ALG3_TDEA2_GENERATE_PADDINGS < 0 ||                                            \
     TC_DES_ISO9797_ALG3_TDEA2_GENERATE_PADDINGS > 7) ||                                           \
    (TC_DES_ISO9797_ALG3_TDEA2_GENERATE_ONESHOT_PADDINGS < 0 ||                                    \
     TC_DES_ISO9797_ALG3_TDEA2_GENERATE_ONESHOT_PADDINGS > 7) ||                                   \
    (TC_DES_ISO9797_ALG3_TDEA2_GENERATE_STREAM_PADDINGS < 0 ||                                     \
     TC_DES_ISO9797_ALG3_TDEA2_GENERATE_STREAM_PADDINGS > 7) ||                                    \
    (TC_DES_ISO9797_ALG3_TDEA2_VERIFY_PADDINGS < 0 ||                                              \
     TC_DES_ISO9797_ALG3_TDEA2_VERIFY_PADDINGS > 7) ||                                             \
    (TC_DES_ISO9797_ALG3_TDEA3_GENERATE_PADDINGS < 0 ||                                            \
     TC_DES_ISO9797_ALG3_TDEA3_GENERATE_PADDINGS > 7) ||                                           \
    (TC_DES_ISO9797_ALG3_TDEA3_GENERATE_ONESHOT_PADDINGS < 0 ||                                    \
     TC_DES_ISO9797_ALG3_TDEA3_GENERATE_ONESHOT_PADDINGS > 7) ||                                   \
    (TC_DES_ISO9797_ALG3_TDEA3_GENERATE_STREAM_PADDINGS < 0 ||                                     \
     TC_DES_ISO9797_ALG3_TDEA3_GENERATE_STREAM_PADDINGS > 7) ||                                    \
    (TC_DES_ISO9797_ALG3_TDEA3_VERIFY_PADDINGS < 0 ||                                              \
     TC_DES_ISO9797_ALG3_TDEA3_VERIFY_PADDINGS > 7)
#error "Invalid ISO 9797 padding mask"
#endif
#define TC_DES_ISO9797_RAW_PAD(variant, direction) TC_DES_ISO9797_##variant##_##direction##_PADDINGS
#define TC_DES_ISO9797_PAD_GENERATE_ONESHOT(variant)                                               \
  (TC_DES_ISO9797_RAW_PAD(variant, GENERATE) | TC_DES_ISO9797_RAW_PAD(variant, GENERATE_ONESHOT))
#define TC_DES_ISO9797_PAD_GENERATE_STREAM(variant)                                                \
  (TC_DES_ISO9797_RAW_PAD(variant, GENERATE) | TC_DES_ISO9797_RAW_PAD(variant, GENERATE_STREAM))
#define TC_DES_ISO9797_PAD_GENERATE(variant)                                                       \
  (TC_DES_ISO9797_PAD_GENERATE_ONESHOT(variant) | TC_DES_ISO9797_PAD_GENERATE_STREAM(variant))
#define TC_DES_ISO9797_PAD_VERIFY(variant) TC_DES_ISO9797_RAW_PAD(variant, VERIFY)
#define TC_DES_ISO9797_PAD_MASK(variant, direction)                                                \
  ((TC_ENABLE_DES && TC_DES_ENABLE_ISO9797) ? TC_DES_ISO9797_PAD_##direction(variant) : 0)
#define TC_DES_ISO9797_VARIANT_MASK(variant)                                                       \
  (TC_DES_ISO9797_PAD_MASK(variant, GENERATE) | TC_DES_ISO9797_PAD_MASK(variant, VERIFY))
#define TC_DES_ISO9797_DIRECTION_MASK(direction)                                                   \
  (TC_DES_ISO9797_PAD_MASK(ALG1_TDEA2, direction) |                                                \
   TC_DES_ISO9797_PAD_MASK(ALG1_TDEA3, direction) |                                                \
   TC_DES_ISO9797_PAD_MASK(ALG3_TDEA2, direction) |                                                \
   TC_DES_ISO9797_PAD_MASK(ALG3_TDEA3, direction))
#define TC_DES_ISO9797_MASK                                                                        \
  (TC_DES_ISO9797_DIRECTION_MASK(GENERATE) | TC_DES_ISO9797_DIRECTION_MASK(VERIFY))
#define TC_DES_ISO9797_CBC_MASK                                                                    \
  (TC_DES_ISO9797_VARIANT_MASK(ALG1_TDEA2) | TC_DES_ISO9797_VARIANT_MASK(ALG1_TDEA3))
#define TC_DES_ISO9797_RETAIL_MASK                                                                 \
  (TC_DES_ISO9797_VARIANT_MASK(ALG3_TDEA2) | TC_DES_ISO9797_VARIANT_MASK(ALG3_TDEA3))
#define TC_DES_ISO9797_WIDE_SCHEDULE                                                               \
  (TC_DES_ISO9797_CBC_MASK | TC_DES_ISO9797_VARIANT_MASK(ALG3_TDEA3))
#if TC_DES_REJECT_WEAK_KEYS != 0 && TC_DES_REJECT_WEAK_KEYS != 1
#error "TC_DES_REJECT_WEAK_KEYS must be 0 or 1"
#endif
/* AN10922 calls the shared block and CMAC primitives. Defaults follow the
 * public CMAC options as a convenience for existing C profiles. */
#ifndef TC_ENABLE_AN10922
#define TC_ENABLE_AN10922 TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_AN10922_ENABLE_AES128
#define TC_AN10922_ENABLE_AES128 TC_AES_ENABLE_CMAC
#endif
#ifndef TC_AN10922_ENABLE_TDEA2
#define TC_AN10922_ENABLE_TDEA2 TC_DES_ENABLE_CMAC
#endif
#ifndef TC_AN10922_ENABLE_TDEA3
#define TC_AN10922_ENABLE_TDEA3 TC_DES_ENABLE_CMAC
#endif
#define TC_AN10922_HAVE_AES (TC_ENABLE_AN10922 && TC_ENABLE_AES && TC_AN10922_ENABLE_AES128)
#define TC_AN10922_HAVE_TDEA2                                                                      \
  (TC_ENABLE_AN10922 && TC_ENABLE_DES && TC_DES_ENABLE_TDES && TC_AN10922_ENABLE_TDEA2)
#define TC_AN10922_HAVE_TDEA3                                                                      \
  (TC_ENABLE_AN10922 && TC_ENABLE_DES && TC_DES_ENABLE_TDES && TC_AN10922_ENABLE_TDEA3)
#define TC_AN10922_HAVE_TDEA (TC_AN10922_HAVE_TDEA2 || TC_AN10922_HAVE_TDEA3)
#if TC_ENABLE_AN10922 != 0 && TC_ENABLE_AN10922 != 1
#error "TC_ENABLE_AN10922 must be 0 or 1"
#endif
#if TC_ENABLE_AN10922 && !(TC_AN10922_HAVE_AES || TC_AN10922_HAVE_TDEA)
#error "AN10922 requires an enabled AES-128 or TDEA diversification algorithm"
#endif
#ifndef TC_DES_BINDING_BLOCK_ENCRYPT_WIDTHS
#define TC_DES_BINDING_BLOCK_ENCRYPT_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_BLOCK_DECRYPT_WIDTHS
#define TC_DES_BINDING_BLOCK_DECRYPT_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CBC_ENCRYPT_WIDTHS
#define TC_DES_BINDING_CBC_ENCRYPT_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CBC_DECRYPT_WIDTHS
#define TC_DES_BINDING_CBC_DECRYPT_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CBC_ENCRYPT_INVERSE_WIDTHS
#define TC_DES_BINDING_CBC_ENCRYPT_INVERSE_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CBC_DECRYPT_INVERSE_WIDTHS
#define TC_DES_BINDING_CBC_DECRYPT_INVERSE_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CTR_WIDTHS
#define TC_DES_BINDING_CTR_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_OFB_WIDTHS
#define TC_DES_BINDING_OFB_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CFB1_ENCRYPT_WIDTHS
#define TC_DES_BINDING_CFB1_ENCRYPT_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CFB1_DECRYPT_WIDTHS
#define TC_DES_BINDING_CFB1_DECRYPT_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CFB8_ENCRYPT_WIDTHS
#define TC_DES_BINDING_CFB8_ENCRYPT_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CFB8_DECRYPT_WIDTHS
#define TC_DES_BINDING_CFB8_DECRYPT_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CFB64_ENCRYPT_WIDTHS
#define TC_DES_BINDING_CFB64_ENCRYPT_WIDTHS 0
#endif
#ifndef TC_DES_BINDING_CFB64_DECRYPT_WIDTHS
#define TC_DES_BINDING_CFB64_DECRYPT_WIDTHS 0
#endif
#if TC_DES_BINDING_BLOCK_ENCRYPT_WIDTHS < 0 || TC_DES_BINDING_BLOCK_ENCRYPT_WIDTHS > 7 ||          \
    TC_DES_BINDING_BLOCK_DECRYPT_WIDTHS < 0 || TC_DES_BINDING_BLOCK_DECRYPT_WIDTHS > 7 ||          \
    TC_DES_BINDING_CBC_ENCRYPT_WIDTHS < 0 || TC_DES_BINDING_CBC_ENCRYPT_WIDTHS > 7 ||              \
    TC_DES_BINDING_CBC_DECRYPT_WIDTHS < 0 || TC_DES_BINDING_CBC_DECRYPT_WIDTHS > 7 ||              \
    TC_DES_BINDING_CBC_ENCRYPT_INVERSE_WIDTHS < 0 ||                                               \
    TC_DES_BINDING_CBC_ENCRYPT_INVERSE_WIDTHS > 7 ||                                               \
    TC_DES_BINDING_CBC_DECRYPT_INVERSE_WIDTHS < 0 ||                                               \
    TC_DES_BINDING_CBC_DECRYPT_INVERSE_WIDTHS > 7 || TC_DES_BINDING_CTR_WIDTHS < 0 ||              \
    TC_DES_BINDING_CTR_WIDTHS > 7 || TC_DES_BINDING_OFB_WIDTHS < 0 ||                              \
    TC_DES_BINDING_OFB_WIDTHS > 7 || TC_DES_BINDING_CFB1_ENCRYPT_WIDTHS < 0 ||                     \
    TC_DES_BINDING_CFB1_ENCRYPT_WIDTHS > 7 || TC_DES_BINDING_CFB1_DECRYPT_WIDTHS < 0 ||            \
    TC_DES_BINDING_CFB1_DECRYPT_WIDTHS > 7 || TC_DES_BINDING_CFB8_ENCRYPT_WIDTHS < 0 ||            \
    TC_DES_BINDING_CFB8_ENCRYPT_WIDTHS > 7 || TC_DES_BINDING_CFB8_DECRYPT_WIDTHS < 0 ||            \
    TC_DES_BINDING_CFB8_DECRYPT_WIDTHS > 7 || TC_DES_BINDING_CFB64_ENCRYPT_WIDTHS < 0 ||           \
    TC_DES_BINDING_CFB64_ENCRYPT_WIDTHS > 7 || TC_DES_BINDING_CFB64_DECRYPT_WIDTHS < 0 ||          \
    TC_DES_BINDING_CFB64_DECRYPT_WIDTHS > 7
#error "Invalid DES binding key width mask"
#endif
#define TC_DES_BINDING_MASK(mode) (TC_ENABLE_DES ? TC_DES_BINDING_##mode##_WIDTHS : 0)
#define TC_DES_BINDING_BLOCK_MASK                                                                  \
  (TC_DES_BINDING_MASK(BLOCK_ENCRYPT) | TC_DES_BINDING_MASK(BLOCK_DECRYPT))
#define TC_DES_BINDING_CBC_ENCRYPT_MASK                                                            \
  (TC_DES_BINDING_MASK(CBC_ENCRYPT) | TC_DES_BINDING_MASK(CBC_ENCRYPT_INVERSE))
#define TC_DES_BINDING_CBC_DECRYPT_MASK                                                            \
  (TC_DES_BINDING_MASK(CBC_DECRYPT) | TC_DES_BINDING_MASK(CBC_DECRYPT_INVERSE))
#define TC_DES_BINDING_CBC_MASK (TC_DES_BINDING_CBC_ENCRYPT_MASK | TC_DES_BINDING_CBC_DECRYPT_MASK)
#define TC_DES_BINDING_CFB_MASK(bits)                                                              \
  (TC_DES_BINDING_MASK(CFB##bits##_ENCRYPT) | TC_DES_BINDING_MASK(CFB##bits##_DECRYPT))
#define TC_DES_BINDING_STREAM_MASK                                                                 \
  (TC_DES_BINDING_MASK(CTR) | TC_DES_BINDING_MASK(OFB) | TC_DES_BINDING_CFB_MASK(1) |              \
   TC_DES_BINDING_CFB_MASK(8) | TC_DES_BINDING_CFB_MASK(64))
#define TC_DES_BINDING_KEY_MASK                                                                    \
  (TC_DES_BINDING_BLOCK_MASK | TC_DES_BINDING_CBC_MASK | TC_DES_BINDING_STREAM_MASK)
#define TC_DES_PUBLIC_CFB(bits)                                                                    \
  (TC_DES_ENABLE_CFB##bits##_ENCRYPT || TC_DES_ENABLE_CFB##bits##_DECRYPT)
#define TC_DES_PUBLIC_CBC_ENCRYPT (TC_DES_ENABLE_CBC_ENCRYPT || TC_DES_ENABLE_CBC_ENCRYPT_INVERSE)
#define TC_DES_PUBLIC_CBC_DECRYPT (TC_DES_ENABLE_CBC_DECRYPT || TC_DES_ENABLE_CBC_DECRYPT_INVERSE)
#define TC_DES_PUBLIC                                                                              \
  (TC_ENABLE_DES &&                                                                                \
   (TC_DES_PUBLIC_ECB || TC_DES_PUBLIC_CBC || TC_DES_ENABLE_CTR || TC_DES_ENABLE_OFB ||            \
    TC_DES_PUBLIC_CFB(1) || TC_DES_PUBLIC_CFB(8) || TC_DES_PUBLIC_CFB(64)))
#if TC_ENABLE_DES && !TC_DES_PUBLIC && !TC_AN10922_HAVE_TDEA && !TC_DES_CMAC_KDF &&                \
    !TC_DES_CMAC_GENERATE_MASK && !TC_DES_CMAC_VERIFY_MASK && !TC_DES_ISO9797_MASK &&              \
    !TC_DES_BINDING_KEY_MASK
#error "DES requires at least one enabled mode or MAC"
#endif
/* A full DES-CMAC tag is one 8-byte block. A higher minimum would leave the
 * default DES-CMAC entry points with no accepted length. */
#if (TC_DES_CMAC_GENERATE_MASK || TC_DES_CMAC_VERIFY_MASK) && TC_MIN_TAG_LEN > 8
#error "TC_MIN_TAG_LEN above 8 requires TC_DES_ENABLE_CMAC=0"
#endif
/* KBKDF needs a PRF: HMAC with an enabled SHA, AES-CMAC or DES-CMAC. */
#if TC_ENABLE_KDF && !TC_KBKDF_HAVE_HMAC && !TC_AES_CMAC_KDF && !TC_DES_CMAC_KDF
#error                                                                                             \
    "TC_ENABLE_KDF needs a PRF: HMAC with an enabled SHA, TC_AES_CMAC_KDF_PROVIDER or TC_DES_CMAC_KDF_PROVIDER"
#endif

#ifndef TC_ENABLE_OSDP_SC
#define TC_ENABLE_OSDP_SC TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_OSDP_SC != 0 && TC_ENABLE_OSDP_SC != 1
#error "TC_ENABLE_OSDP_SC must be 0 or 1"
#endif
/* OSDP selects internal AES-128 and CBC routines. Public AES modes are optional. */
#if TC_ENABLE_OSDP_SC && !TC_ENABLE_AES
#error "OSDP Secure Channel requires AES"
#endif

#ifndef TC_ENABLE_SCP
#define TC_ENABLE_SCP TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_SCP_ENABLE_01
#define TC_SCP_ENABLE_01 TC_ENABLE_SCP
#endif
#ifndef TC_SCP_ENABLE_02
#define TC_SCP_ENABLE_02 TC_ENABLE_SCP
#endif
#ifndef TC_SCP_ENABLE_03
#define TC_SCP_ENABLE_03 TC_ENABLE_SCP
#endif
#ifndef TC_SCP_ENABLE_11
#define TC_SCP_ENABLE_11 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_SCP11_ENABLE_HOST
#define TC_SCP11_ENABLE_HOST TC_SCP_ENABLE_11
#endif
#ifndef TC_SCP11_ENABLE_CARD
#define TC_SCP11_ENABLE_CARD TC_SCP_ENABLE_11
#endif
#ifndef TC_SCP11_ENABLE_A
#define TC_SCP11_ENABLE_A TC_SCP_ENABLE_11
#endif
#ifndef TC_SCP11_ENABLE_B
#define TC_SCP11_ENABLE_B TC_SCP_ENABLE_11
#endif
#ifndef TC_SCP11_ENABLE_C
#define TC_SCP11_ENABLE_C TC_SCP_ENABLE_11
#endif
#ifndef TC_SCP11_CURVES
#define TC_SCP11_CURVES 128
#endif
#ifndef TC_SCP11_AES_WIDTHS
#define TC_SCP11_AES_WIDTHS 8
#endif
#ifndef TC_SCP01_ENABLE_HOST
#define TC_SCP01_ENABLE_HOST TC_SCP_ENABLE_01
#endif
#ifndef TC_SCP01_ENABLE_CARD
#define TC_SCP01_ENABLE_CARD TC_SCP_ENABLE_01
#endif
#ifndef TC_SCP02_ENABLE_HOST
#define TC_SCP02_ENABLE_HOST TC_SCP_ENABLE_02
#endif
#ifndef TC_SCP02_ENABLE_CARD
#define TC_SCP02_ENABLE_CARD TC_SCP_ENABLE_02
#endif
#ifndef TC_SCP03_ENABLE_HOST
#define TC_SCP03_ENABLE_HOST TC_SCP_ENABLE_03
#endif
#ifndef TC_SCP03_ENABLE_CARD
#define TC_SCP03_ENABLE_CARD TC_SCP_ENABLE_03
#endif
#ifndef TC_SCP03_ENABLE_S8
#define TC_SCP03_ENABLE_S8 TC_SCP_ENABLE_03
#endif
#ifndef TC_SCP03_ENABLE_S16
#define TC_SCP03_ENABLE_S16 TC_SCP_ENABLE_03
#endif
/* Bits 0, 1 and 2 select AES-128, AES-192 and AES-256. 8 follows dynamic AES. */
#ifndef TC_SCP03_AES_WIDTHS
#define TC_SCP03_AES_WIDTHS 8
#endif
#define TC_SCP_TDEA_CORE (TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02)
#if TC_ENABLE_SCP != 0 && TC_ENABLE_SCP != 1
#error "TC_ENABLE_SCP must be 0 or 1"
#endif
#if (TC_SCP_ENABLE_01 != 0 && TC_SCP_ENABLE_01 != 1) ||                                            \
    (TC_SCP_ENABLE_02 != 0 && TC_SCP_ENABLE_02 != 1) ||                                            \
    (TC_SCP_ENABLE_03 != 0 && TC_SCP_ENABLE_03 != 1) ||                                            \
    (TC_SCP_ENABLE_11 != 0 && TC_SCP_ENABLE_11 != 1)
#error "TC_SCP_ENABLE_* values must be 0 or 1"
#endif
#if (TC_SCP01_ENABLE_HOST != 0 && TC_SCP01_ENABLE_HOST != 1) ||                                    \
    (TC_SCP01_ENABLE_CARD != 0 && TC_SCP01_ENABLE_CARD != 1) ||                                    \
    (TC_SCP02_ENABLE_HOST != 0 && TC_SCP02_ENABLE_HOST != 1) ||                                    \
    (TC_SCP02_ENABLE_CARD != 0 && TC_SCP02_ENABLE_CARD != 1) ||                                    \
    (TC_SCP03_ENABLE_HOST != 0 && TC_SCP03_ENABLE_HOST != 1) ||                                    \
    (TC_SCP03_ENABLE_CARD != 0 && TC_SCP03_ENABLE_CARD != 1)
#error "SCP role selections must be 0 or 1"
#endif
#if (TC_SCP03_ENABLE_S8 != 0 && TC_SCP03_ENABLE_S8 != 1) ||                                        \
    (TC_SCP03_ENABLE_S16 != 0 && TC_SCP03_ENABLE_S16 != 1)
#error "SCP03 mode selections must be 0 or 1"
#endif
#if TC_SCP03_AES_WIDTHS < 1 || TC_SCP03_AES_WIDTHS > 8
#error "TC_SCP03_AES_WIDTHS must select AES-128, AES-192, or AES-256"
#endif
#define TC_SCP03_AES_MASK TC_AES_SELECT_WIDTHS(TC_SCP03_AES_WIDTHS, TC_AES_DYNAMIC_WIDTHS)
#if !TC_ENABLE_SCP && (TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02 || TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11)
#error "SCP protocol selections require TC_ENABLE_SCP"
#endif
#if TC_ENABLE_SCP && !(TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02 || TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11)
#error "SCP requires at least one protocol"
#endif
#if !TC_SCP_ENABLE_01 && (TC_SCP01_ENABLE_HOST || TC_SCP01_ENABLE_CARD)
#error "SCP01 roles require TC_SCP_ENABLE_01"
#endif
#if !TC_SCP_ENABLE_02 && (TC_SCP02_ENABLE_HOST || TC_SCP02_ENABLE_CARD)
#error "SCP02 roles require TC_SCP_ENABLE_02"
#endif
#if !TC_SCP_ENABLE_03 &&                                                                           \
    (TC_SCP03_ENABLE_HOST || TC_SCP03_ENABLE_CARD || TC_SCP03_ENABLE_S8 || TC_SCP03_ENABLE_S16)
#error "SCP03 roles and modes require TC_SCP_ENABLE_03"
#endif
#if TC_SCP_ENABLE_01 && !(TC_SCP01_ENABLE_HOST || TC_SCP01_ENABLE_CARD)
#error "SCP01 requires a host or card role"
#endif
#if TC_SCP_ENABLE_02 && !(TC_SCP02_ENABLE_HOST || TC_SCP02_ENABLE_CARD)
#error "SCP02 requires a host or card role"
#endif
#if TC_SCP_ENABLE_03 && !(TC_SCP03_ENABLE_HOST || TC_SCP03_ENABLE_CARD)
#error "SCP03 requires a host or card role"
#endif
#if TC_SCP_ENABLE_03 && !(TC_SCP03_ENABLE_S8 || TC_SCP03_ENABLE_S16)
#error "SCP03 requires S8 or S16"
#endif
#if TC_SCP_ENABLE_03 && (!TC_ENABLE_AES || !TC_AES_ENABLE_DYNAMIC || !TC_AES_DYNAMIC_CMAC_MASK)
#error "SCP03 requires dynamic AES-CMAC"
#endif
#if TC_SCP_ENABLE_03 && !TC_SCP03_AES_MASK
#error "SCP03 requires at least one AES key width"
#endif
#if TC_SCP_ENABLE_03 && ((TC_SCP03_AES_MASK & TC_AES_DYNAMIC_CMAC_MASK) != TC_SCP03_AES_MASK)
#error "SCP03 AES widths must be enabled for dynamic AES-CMAC"
#endif
#if TC_SCP_ENABLE_03 &&                                                                            \
    (((TC_SCP03_AES_MASK & TC_AES_DYNAMIC_BLOCK_ENCRYPT_MASK) != TC_SCP03_AES_MASK) ||             \
     ((TC_SCP03_AES_MASK & TC_AES_DYNAMIC_CBC_ENCRYPT_MASK) != TC_SCP03_AES_MASK) ||               \
     ((TC_SCP03_AES_MASK & TC_AES_DYNAMIC_CBC_DECRYPT_MASK) != TC_SCP03_AES_MASK))
#error "SCP03 AES widths require dynamic block encryption and CBC in both directions"
#endif
#if (TC_SCP11_ENABLE_HOST != 0 && TC_SCP11_ENABLE_HOST != 1) ||                                    \
    (TC_SCP11_ENABLE_CARD != 0 && TC_SCP11_ENABLE_CARD != 1)
#error "SCP11 role selections must be 0 or 1"
#endif
#if !TC_SCP_ENABLE_11 && (TC_SCP11_ENABLE_HOST || TC_SCP11_ENABLE_CARD)
#error "SCP11 roles require TC_SCP_ENABLE_11"
#endif
#if TC_SCP_ENABLE_11 && !(TC_SCP11_ENABLE_HOST || TC_SCP11_ENABLE_CARD)
#error "SCP11 requires a host or card role"
#endif
#if (TC_SCP11_ENABLE_A != 0 && TC_SCP11_ENABLE_A != 1) ||                                          \
    (TC_SCP11_ENABLE_B != 0 && TC_SCP11_ENABLE_B != 1) ||                                          \
    (TC_SCP11_ENABLE_C != 0 && TC_SCP11_ENABLE_C != 1)
#error "SCP11 variant selections must be 0 or 1"
#endif
#if !TC_SCP_ENABLE_11 && (TC_SCP11_ENABLE_A || TC_SCP11_ENABLE_B || TC_SCP11_ENABLE_C)
#error "SCP11 variants require TC_SCP_ENABLE_11"
#endif
#if TC_SCP_ENABLE_11 && !(TC_SCP11_ENABLE_A || TC_SCP11_ENABLE_B || TC_SCP11_ENABLE_C)
#error "SCP11 requires at least one variant"
#endif
#if TC_SCP11_CURVES < 0 || TC_SCP11_CURVES > 128
#error "TC_SCP11_CURVES must be a curve mask or 128"
#endif
/* SCP11 supports the NIST and Brainpool curves of at least 256 bits. */
#define TC_SCP11_AVAILABLE_CURVES (TC_EC_ECDH_MASK & ~TC_EC_CURVE_P192_BIT)
#define TC_SCP11_CURVE_MASK (TC_SCP11_CURVES == 128 ? TC_SCP11_AVAILABLE_CURVES : TC_SCP11_CURVES)
#if TC_SCP_ENABLE_11 && (!TC_SCP11_CURVE_MASK || (TC_SCP11_CURVE_MASK & ~TC_SCP11_AVAILABLE_CURVES))
#error "SCP11 requires selected ECDH curves from P-256, P-384, P-521, or Brainpool P256/P384/P512"
#endif
#if TC_SCP11_AES_WIDTHS < 1 || TC_SCP11_AES_WIDTHS > 8
#error "TC_SCP11_AES_WIDTHS must select AES-128, AES-192, or AES-256"
#endif
#define TC_SCP11_AES_MASK TC_AES_SELECT_WIDTHS(TC_SCP11_AES_WIDTHS, TC_AES_DYNAMIC_CMAC_MASK)
#if TC_SCP_ENABLE_11 &&                                                                            \
    (!TC_SCP11_AES_MASK || (TC_SCP11_AES_MASK & TC_AES_DYNAMIC_CMAC_MASK) != TC_SCP11_AES_MASK)
#error "SCP11 AES widths must be enabled for dynamic AES-CMAC"
#endif
#if TC_SCP_ENABLE_11 &&                                                                            \
    (((TC_SCP11_AES_MASK & TC_AES_DYNAMIC_BLOCK_ENCRYPT_MASK) != TC_SCP11_AES_MASK) ||             \
     ((TC_SCP11_AES_MASK & TC_AES_DYNAMIC_CBC_ENCRYPT_MASK) != TC_SCP11_AES_MASK) ||               \
     ((TC_SCP11_AES_MASK & TC_AES_DYNAMIC_CBC_DECRYPT_MASK) != TC_SCP11_AES_MASK))
#error "SCP11 AES widths require dynamic block encryption and CBC in both directions"
#endif
#if TC_SCP_ENABLE_11 && (!TC_SHA256_PUBLIC_STREAM || !TC_AES_DYNAMIC_CMAC_MASK || !TC_ENABLE_TLV)
#error "SCP11 requires SHA-256 streaming, dynamic AES-CMAC and TLV support"
#endif

#ifndef TC_ENABLE_PIV_SM
#define TC_ENABLE_PIV_SM TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_PIV_SM_ENABLE_CS2
#define TC_PIV_SM_ENABLE_CS2 TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_PIV_SM_ENABLE_CS7
#define TC_PIV_SM_ENABLE_CS7 TC_PROFILE_VALUE(1, 1, 1, 1)
#endif
#ifndef TC_PIV_SM_ENABLE_RAW_CS2
#define TC_PIV_SM_ENABLE_RAW_CS2 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_SM_ENABLE_RAW_CS7
#define TC_PIV_SM_ENABLE_RAW_CS7 TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if (TC_ENABLE_PIV_SM != 0 && TC_ENABLE_PIV_SM != 1) ||                                            \
    (TC_PIV_SM_ENABLE_CS2 != 0 && TC_PIV_SM_ENABLE_CS2 != 1) ||                                    \
    (TC_PIV_SM_ENABLE_CS7 != 0 && TC_PIV_SM_ENABLE_CS7 != 1) ||                                    \
    (TC_PIV_SM_ENABLE_RAW_CS2 != 0 && TC_PIV_SM_ENABLE_RAW_CS2 != 1) ||                            \
    (TC_PIV_SM_ENABLE_RAW_CS7 != 0 && TC_PIV_SM_ENABLE_RAW_CS7 != 1)
#error "PIV SM switches must be 0 or 1"
#endif
#define TC_PIV_SM_CORE (TC_ENABLE_PIV_SM || TC_PIV_SM_ENABLE_RAW_CS2 || TC_PIV_SM_ENABLE_RAW_CS7)
#define TC_PIV_SM_HAS_CS2 (TC_PIV_SM_ENABLE_RAW_CS2 || (TC_ENABLE_PIV_SM && TC_PIV_SM_ENABLE_CS2))
#define TC_PIV_SM_HAS_CS7 (TC_PIV_SM_ENABLE_RAW_CS7 || (TC_ENABLE_PIV_SM && TC_PIV_SM_ENABLE_CS7))
#if TC_PIV_SM_CORE
#if !TC_ENABLE_AES || !TC_AES_ENABLE_DYNAMIC || !TC_ENABLE_SHA256 || !TC_ENABLE_SSKDF ||           \
    !TC_ENABLE_EC
#error "PIV SM requires dynamic AES, SHA-256, single-step KDF, and EC"
#endif
#if !TC_EC_ENABLE_USE
#error "PIV SM requires EC key use"
#endif
#if !TC_PIV_SM_HAS_CS2 && !TC_PIV_SM_HAS_CS7
#error "PIV SM requires at least one cipher suite"
#endif
#if TC_PIV_SM_HAS_CS2 && !TC_EC_ENABLE_P256
#error "CS2 requires P-256"
#endif
#if TC_PIV_SM_HAS_CS7 && (!TC_EC_ENABLE_P384 || !TC_ENABLE_SHA384)
#error "CS7 requires P-384 and SHA-384"
#endif
#if (TC_PIV_SM_HAS_CS2 && !(TC_AES_DYNAMIC_WIDTHS & 1)) ||                                         \
    (TC_PIV_SM_HAS_CS7 && !(TC_AES_DYNAMIC_WIDTHS & 4))
#error "PIV SM requires dynamic AES-128 for CS2 and dynamic AES-256 for CS7"
#endif
#if (TC_PIV_SM_HAS_CS2 && !(TC_EC_PUBLIC_MASK & TC_EC_ECDH_MASK & TC_EC_CURVE_P256_BIT)) ||        \
    (TC_PIV_SM_HAS_CS7 && !(TC_EC_PUBLIC_MASK & TC_EC_ECDH_MASK & TC_EC_CURVE_P384_BIT))
#error "PIV SM requires EC public-key derivation and ECDH for each selected cipher suite"
#endif
#endif

/* PIV secure messaging framing on a PIV card link: key establishment,
 * protected commands and responses. */
#ifndef TC_ENABLE_PIV_SM_APDU
#define TC_ENABLE_PIV_SM_APDU TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_PIV_SM_APDU != 0 && TC_ENABLE_PIV_SM_APDU != 1
#error "TC_ENABLE_PIV_SM_APDU must be 0 or 1"
#endif
#if TC_ENABLE_PIV_SM_APDU && (!TC_ENABLE_PIV_COMMAND || !TC_PIV_SM_CORE)
#error "PIV secure messaging framing requires PIV card commands and a PIV SM cipher suite"
#endif

/* PIV virtual contact interface: the Discovery Object read over the link and
 * the pairing-code VERIFY under secure messaging. */
#ifndef TC_ENABLE_PIV_VCI
#define TC_ENABLE_PIV_VCI TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_PIV_VCI != 0 && TC_ENABLE_PIV_VCI != 1
#error "TC_ENABLE_PIV_VCI must be 0 or 1"
#endif
#if TC_ENABLE_PIV_VCI && (!TC_ENABLE_PIV_SM_APDU || !TC_ENABLE_TLV)
#error "The PIV virtual contact interface requires PIV secure messaging framing and TLV"
#endif

/* PIV and TWIC data object catalogs and the access-rule-aware inventory. */
#ifndef TC_ENABLE_PIV_CATALOG
#define TC_ENABLE_PIV_CATALOG TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#ifndef TC_ENABLE_PIV_INVENTORY
#define TC_ENABLE_PIV_INVENTORY TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_INVENTORY_ENABLE_PIV
#define TC_PIV_INVENTORY_ENABLE_PIV TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_INVENTORY_ENABLE_TWIC_LEGACY
#define TC_PIV_INVENTORY_ENABLE_TWIC_LEGACY TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_INVENTORY_ENABLE_TWIC_NEXGEN
#define TC_PIV_INVENTORY_ENABLE_TWIC_NEXGEN TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_ENABLE_CATALOG_ACCESS
#define TC_PIV_ENABLE_CATALOG_ACCESS TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_PIV_ENABLE_CATALOG_ACCESS != 0 && TC_PIV_ENABLE_CATALOG_ACCESS != 1
#error "TC_PIV_ENABLE_CATALOG_ACCESS must be 0 or 1"
#endif
#ifndef TC_PIV_ENABLE_CATALOG_TABLE
#define TC_PIV_ENABLE_CATALOG_TABLE TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_ENABLE_TWIC_LEGACY_CATALOG
#define TC_PIV_ENABLE_TWIC_LEGACY_CATALOG TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#ifndef TC_PIV_ENABLE_TWIC_NEXGEN_CATALOG
#define TC_PIV_ENABLE_TWIC_NEXGEN_CATALOG TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if (TC_PIV_ENABLE_CATALOG_TABLE != 0 && TC_PIV_ENABLE_CATALOG_TABLE != 1) ||                      \
    (TC_PIV_ENABLE_TWIC_LEGACY_CATALOG != 0 && TC_PIV_ENABLE_TWIC_LEGACY_CATALOG != 1) ||          \
    (TC_PIV_ENABLE_TWIC_NEXGEN_CATALOG != 0 && TC_PIV_ENABLE_TWIC_NEXGEN_CATALOG != 1)
#error "Catalog table switches must be 0 or 1"
#endif
#define TC_PIV_HAS_CATALOG_TABLE (TC_PIV_ENABLE_CATALOG_TABLE || TC_ENABLE_PIV_CATALOG)
#define TC_PIV_HAS_TWIC_LEGACY_CATALOG                                                             \
  (TC_PIV_ENABLE_TWIC_LEGACY_CATALOG || (TC_ENABLE_PIV_CATALOG && TC_ENABLE_TWIC))
#define TC_PIV_HAS_TWIC_NEXGEN_CATALOG                                                             \
  (TC_PIV_ENABLE_TWIC_NEXGEN_CATALOG || (TC_ENABLE_PIV_CATALOG && TC_ENABLE_TWIC))
#define TC_PIV_HAS_TWIC_CATALOG (TC_PIV_HAS_TWIC_LEGACY_CATALOG || TC_PIV_HAS_TWIC_NEXGEN_CATALOG)
#define TC_PIV_HAS_CATALOG (TC_PIV_HAS_CATALOG_TABLE || TC_PIV_HAS_TWIC_CATALOG)
#if TC_PIV_ENABLE_CATALOG_ACCESS && !TC_PIV_HAS_CATALOG
#error "PIV catalog access requires a card application catalog"
#endif
#if TC_ENABLE_PIV_CATALOG != 0 && TC_ENABLE_PIV_CATALOG != 1
#error "TC_ENABLE_PIV_CATALOG must be 0 or 1"
#endif
#if TC_ENABLE_PIV_CATALOG && !TC_ENABLE_PIV_COMMAND
#error "The PIV catalog requires PIV card commands"
#endif
#if TC_ENABLE_PIV_INVENTORY != 0 && TC_ENABLE_PIV_INVENTORY != 1
#error "TC_ENABLE_PIV_INVENTORY must be 0 or 1"
#endif
#if (TC_PIV_INVENTORY_ENABLE_PIV != 0 && TC_PIV_INVENTORY_ENABLE_PIV != 1) ||                      \
    (TC_PIV_INVENTORY_ENABLE_TWIC_LEGACY != 0 && TC_PIV_INVENTORY_ENABLE_TWIC_LEGACY != 1) ||      \
    (TC_PIV_INVENTORY_ENABLE_TWIC_NEXGEN != 0 && TC_PIV_INVENTORY_ENABLE_TWIC_NEXGEN != 1)
#error "Inventory profile switches must be 0 or 1"
#endif
#if TC_ENABLE_PIV_INVENTORY &&                                                                     \
    (!TC_ENABLE_PIV_COMMAND ||                                                                     \
     !(TC_PIV_INVENTORY_ENABLE_PIV || TC_PIV_INVENTORY_ENABLE_TWIC_LEGACY ||                       \
       TC_PIV_INVENTORY_ENABLE_TWIC_NEXGEN) ||                                                     \
     (TC_PIV_INVENTORY_ENABLE_PIV && !TC_PIV_HAS_CATALOG_TABLE) ||                                 \
     (TC_PIV_INVENTORY_ENABLE_TWIC_LEGACY &&                                                       \
      (!TC_PIV_HAS_TWIC_LEGACY_CATALOG || !TC_ENABLE_TWIC)) ||                                     \
     (TC_PIV_INVENTORY_ENABLE_TWIC_NEXGEN &&                                                       \
      (!TC_PIV_HAS_TWIC_NEXGEN_CATALOG || !TC_ENABLE_TWIC)))
#error "Inventory requires card commands and the selected profiles' catalog and application support"
#endif
#define TC_PIV_NEEDS_INVENTORY (TC_ENABLE_PIV_CATALOG || TC_ENABLE_PIV_INVENTORY)

/* Key proofs: a card key signs a fresh challenge over GENERAL AUTHENTICATE
 * under the SP 800-78-5 key policy. */
#ifndef TC_ENABLE_PIV_KEY_PROOF
#define TC_ENABLE_PIV_KEY_PROOF TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_PIV_KEY_PROOF != 0 && TC_ENABLE_PIV_KEY_PROOF != 1
#error "TC_ENABLE_PIV_KEY_PROOF must be 0 or 1"
#endif
#ifndef TC_ENABLE_TWIC_NEXGEN_KEY_PROOF
#define TC_ENABLE_TWIC_NEXGEN_KEY_PROOF TC_PROFILE_VALUE(0, 0, 0, 0)
#endif
#if TC_ENABLE_TWIC_NEXGEN_KEY_PROOF != 0 && TC_ENABLE_TWIC_NEXGEN_KEY_PROOF != 1
#error "TC_ENABLE_TWIC_NEXGEN_KEY_PROOF must be 0 or 1"
#endif
#define TC_PIV_NEEDS_KEY_PROOF (TC_ENABLE_PIV_KEY_PROOF || TC_ENABLE_TWIC_NEXGEN_KEY_PROOF)
/* Zero selects no RSA padding and makes RSA NEXGEN proofs unsupported. */
#define TC_TWIC_NEXGEN_KEY_PROOF_V15 (1u << 0)
#define TC_TWIC_NEXGEN_KEY_PROOF_PSS (1u << 1)
#define TC_TWIC_NEXGEN_KEY_PROOF_ALL_PADDING 3u
#ifndef TC_TWIC_NEXGEN_KEY_PROOF_PADDING
#define TC_TWIC_NEXGEN_KEY_PROOF_PADDING TC_TWIC_NEXGEN_KEY_PROOF_ALL_PADDING
#endif
#if TC_TWIC_NEXGEN_KEY_PROOF_PADDING < 0 ||                                                        \
    TC_TWIC_NEXGEN_KEY_PROOF_PADDING > TC_TWIC_NEXGEN_KEY_PROOF_ALL_PADDING
#error "Invalid TWIC NEXGEN key proof padding selection"
#endif
#define TC_PIV_KEY_PROOF_ECDSA_P256 (1u << 0)
#define TC_PIV_KEY_PROOF_ECDSA_P384 (1u << 1)
#define TC_PIV_KEY_PROOF_RSA_V15_1024 (1u << 2)
#define TC_PIV_KEY_PROOF_RSA_V15_2048 (1u << 3)
#define TC_PIV_KEY_PROOF_RSA_V15_3072 (1u << 4)
#define TC_PIV_KEY_PROOF_RSA_PSS_1024 (1u << 5)
#define TC_PIV_KEY_PROOF_RSA_PSS_2048 (1u << 6)
#define TC_PIV_KEY_PROOF_RSA_PSS_3072 (1u << 7)
#define TC_PIV_KEY_PROOF_ALL_ALGORITHMS 255u
#ifndef TC_PIV_KEY_PROOF_ALGORITHMS
#define TC_PIV_KEY_PROOF_ALGORITHMS TC_PIV_KEY_PROOF_ALL_ALGORITHMS
#endif
#if TC_PIV_KEY_PROOF_ALGORITHMS < 0 || TC_PIV_KEY_PROOF_ALGORITHMS > TC_PIV_KEY_PROOF_ALL_ALGORITHMS
#error "Invalid PIV key proof algorithm selection"
#endif
#if TC_PIV_NEEDS_KEY_PROOF &&                                                                      \
    (!TC_ENABLE_PIV_COMMAND || !TC_ENABLE_KEY_CHALLENGE || !TC_X509_NEEDS_CERTIFICATE)
#error "PIV key proofs require PIV card commands, key challenges and the X.509 reader"
#endif
#if TC_ENABLE_TWIC_NEXGEN_KEY_PROOF &&                                                             \
    (!TC_ENABLE_TWIC || !TC_ENABLE_SHA256 || !(TC_KEY_CHALLENGE_RSA_WIDTHS & 2u))
#error "Strict TWIC NEXGEN key proofs require TWIC, SHA-256 and RSA-2048 challenge encoding"
#endif

/* Composed card check: a report of every check on a card inventory, key
 * proofs and requirement-based acceptance. */
#ifndef TC_ENABLE_PIV_CARD_CHECK
#define TC_ENABLE_PIV_CARD_CHECK TC_PROFILE_VALUE(0, 0, 0, 1)
#endif
#if TC_ENABLE_PIV_CARD_CHECK != 0 && TC_ENABLE_PIV_CARD_CHECK != 1
#error "TC_ENABLE_PIV_CARD_CHECK must be 0 or 1"
#endif
#if TC_ENABLE_PIV_CARD_CHECK &&                                                                    \
    (!TC_ENABLE_CREDENTIAL || !TC_ENABLE_PIV_CATALOG || !TC_ENABLE_X509_PATH ||                    \
     !TC_ENABLE_X509_REVOCATION || !TC_ENABLE_GZIP)
#error                                                                                             \
    "The PIV card check requires credentials, the PIV catalog, X.509 paths and revocation, and GZIP"
#endif

/* DRBG mechanism dependencies, checked after every option is defined. */
#if TC_ENABLE_DRBG
#if !TC_DRBG_ENABLE_HASH && !TC_DRBG_ENABLE_HMAC && !TC_DRBG_ENABLE_CTR
#error "DRBG requires at least one mechanism"
#endif
#if TC_DRBG_ENABLE_HASH && !TC_DRBG_HAVE_HASH
#error "Hash_DRBG requires a SHA algorithm"
#endif
#if TC_DRBG_ENABLE_HMAC && !TC_ENABLE_HMAC
#error "HMAC_DRBG requires TC_ENABLE_HMAC"
#elif TC_DRBG_ENABLE_HMAC && !TC_DRBG_HAVE_HMAC
#error "HMAC_DRBG requires a SHA algorithm"
#endif
#if TC_DRBG_ENABLE_CTR && !TC_DRBG_HAVE_CTR
#error "CTR_DRBG requires AES and a selected key width"
#endif
#endif

/* Reject a consumer definition that differs from the installed archive. The
 * check runs last, after every symbolic value above is defined. */
#define TC_BUILD_CONFIG_VERIFY 1
#include "build_config.h"
#undef TC_BUILD_CONFIG_VERIFY

#endif
