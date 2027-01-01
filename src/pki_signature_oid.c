/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/common.h>
#if TC_X509_NEEDS_CERTIFICATE || TC_X509_NATIVE_SELECTED(MESSAGE) || TC_X509_NEEDS_CRL_PREPARE ||  \
    TC_CMS_HAS_STANDALONE_VERIFY
#include "pki_signature_oid_internal.h"
#include <stddef.h>

#include "progmem_internal.h"
/* Element addressing keeps 16-bit arithmetic where no far read is needed. */
#ifdef TC_FLASH_HAS_FAR_READS
#define TC_SIGNATURE_OID_READ(i, offset)                                                           \
  TC_FLASH_FAR_BYTE(signature_oids, (uint32_t)(i) * sizeof *signature_oids + (offset))
#else
#define TC_SIGNATURE_OID_READ(i, offset)                                                           \
  TC_FLASH_BYTE((const uint8_t*)&signature_oids[(i)] + (offset))
#endif

typedef struct {
  uint8_t oid[9];
  uint8_t length;
  uint8_t kind;
  uint8_t hash;
} tc_pki_signature_oid_entry;

/* A zero hash marks algorithms without a built-in digest verifier. SHA-1 and
 * broken digests stay listed so the strength guard can refuse them before an
 * application provider sees the signature. */
static const tc_pki_signature_oid_entry signature_oids[] TC_FLASH_STORAGE = {
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 2},
     9,
     TC_PKI_SIGNATURE_BROKEN_DIGEST,
     TC_HASH_UNKNOWN},
    /* md4WithRSAEncryption and the OIW md5WithRSA and SHA-1 identifiers. */
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 3},
     9,
     TC_PKI_SIGNATURE_BROKEN_DIGEST,
     TC_HASH_UNKNOWN},
    {{0x2b, 0x0e, 3, 2, 3}, 5, TC_PKI_SIGNATURE_BROKEN_DIGEST, TC_HASH_UNKNOWN},
    {{0x2b, 0x0e, 3, 2, 27}, 5, TC_PKI_SIGNATURE_UNKNOWN, TC_HASH_SHA1},
    {{0x2b, 0x0e, 3, 2, 29}, 5, TC_PKI_SIGNATURE_UNKNOWN, TC_HASH_SHA1},
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 4},
     9,
     TC_PKI_SIGNATURE_BROKEN_DIGEST,
     TC_HASH_UNKNOWN},
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 5}, 9, TC_PKI_SIGNATURE_RSA_V15, TC_HASH_SHA1},
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10}, 9, TC_PKI_SIGNATURE_RSA_PSS, TC_HASH_UNKNOWN},
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11}, 9, TC_PKI_SIGNATURE_RSA_V15, TC_HASH_SHA256},
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 12}, 9, TC_PKI_SIGNATURE_RSA_V15, TC_HASH_SHA384},
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 13}, 9, TC_PKI_SIGNATURE_RSA_V15, TC_HASH_SHA512},
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 14}, 9, TC_PKI_SIGNATURE_RSA_V15, TC_HASH_SHA224},
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 15}, 9, TC_PKI_SIGNATURE_RSA_V15, TC_HASH_UNKNOWN},
    {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 16}, 9, TC_PKI_SIGNATURE_RSA_V15, TC_HASH_UNKNOWN},
    {{0x2a, 0x86, 0x48, 0xce, 0x38, 4, 3}, 7, TC_PKI_SIGNATURE_DSA, TC_HASH_SHA1},
    {{0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 1}, 7, TC_PKI_SIGNATURE_ECDSA, TC_HASH_SHA1},
    {{0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 1}, 8, TC_PKI_SIGNATURE_ECDSA, TC_HASH_SHA224},
    {{0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2}, 8, TC_PKI_SIGNATURE_ECDSA, TC_HASH_SHA256},
    {{0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3}, 8, TC_PKI_SIGNATURE_ECDSA, TC_HASH_SHA384},
    {{0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4}, 8, TC_PKI_SIGNATURE_ECDSA, TC_HASH_SHA512},
    {{0x2b, 0x65, 112}, 3, TC_PKI_SIGNATURE_ED25519, TC_HASH_UNKNOWN},
    {{0x2b, 0x65, 113}, 3, TC_PKI_SIGNATURE_ED448, TC_HASH_UNKNOWN},
#if TC_ENABLE_ML_DSA
    /* Without ML-DSA these read as unknown algorithms. */
    {{TC_PKI_SIGALGS_OID, 17}, 9, TC_PKI_SIGNATURE_ML_DSA_44, TC_HASH_UNKNOWN},
    {{TC_PKI_SIGALGS_OID, 18}, 9, TC_PKI_SIGNATURE_ML_DSA_65, TC_HASH_UNKNOWN},
    {{TC_PKI_SIGALGS_OID, 19}, 9, TC_PKI_SIGNATURE_ML_DSA_87, TC_HASH_UNKNOWN},
#endif
};

tc_pki_signature_oid_info tc_pki_signature_oid_classify(TC_bytes oid)
{
  const tc_pki_signature_oid_info unknown = {TC_PKI_SIGNATURE_UNKNOWN, TC_HASH_UNKNOWN};
  for (size_t i = 0; i < sizeof signature_oids / sizeof *signature_oids; ++i) {
    const uint8_t length = TC_SIGNATURE_OID_READ(i, offsetof(tc_pki_signature_oid_entry, length));
    if (oid.length != length)
      continue;
    size_t byte = 0;
    while (byte < length &&
           oid.data[byte] ==
               TC_SIGNATURE_OID_READ(i, offsetof(tc_pki_signature_oid_entry, oid) + byte))
      ++byte;
    if (byte == length)
      return (tc_pki_signature_oid_info){
          (tc_pki_signature_kind)TC_SIGNATURE_OID_READ(i,
                                                       offsetof(tc_pki_signature_oid_entry, kind)),
          (TC_hash_algorithm)TC_SIGNATURE_OID_READ(i, offsetof(tc_pki_signature_oid_entry, hash))};
  }
  return unknown;
}
#endif
