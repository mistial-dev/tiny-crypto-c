/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_PKI_SIGNATURE_OID_INTERNAL_H_
#define TC_PKI_SIGNATURE_OID_INTERNAL_H_
#include <tiny_crypto/x509.h>
#include "pki_internal.h"

/* Content octets of 2.16.840.1.101.3.4.3, which id-ml-dsa-44, -65 and -87
 * extend with 17, 18 and 19 (RFC 9881 section 2). */
#define TC_PKI_SIGALGS_OID 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3

typedef enum {
  TC_PKI_SIGNATURE_UNKNOWN,
  TC_PKI_SIGNATURE_RSA_V15,
  TC_PKI_SIGNATURE_RSA_PSS,
  TC_PKI_SIGNATURE_ECDSA,
  TC_PKI_SIGNATURE_DSA,
  TC_PKI_SIGNATURE_ED25519,
  TC_PKI_SIGNATURE_ED448,
  TC_PKI_SIGNATURE_ML_DSA_44,
  TC_PKI_SIGNATURE_ML_DSA_65,
  TC_PKI_SIGNATURE_ML_DSA_87,
  /* RSA signatures over MD2, MD4 or MD5, rejected under every flag. */
  TC_PKI_SIGNATURE_BROKEN_DIGEST
} tc_pki_signature_kind;

typedef struct {
  tc_pki_signature_kind kind;
  TC_hash_algorithm hash;
} tc_pki_signature_oid_info;

/* Parameter set an ML-DSA signature kind names, 0 for other kinds. */
static inline unsigned tc_pki_signature_mldsa_set(tc_pki_signature_kind kind)
{
  if (kind == TC_PKI_SIGNATURE_ML_DSA_44)
    return 44;
  if (kind == TC_PKI_SIGNATURE_ML_DSA_65)
    return 65;
  return kind == TC_PKI_SIGNATURE_ML_DSA_87 ? 87 : 0;
}

/* Unknown OIDs remain available to external signature providers. */
tc_pki_signature_oid_info tc_pki_signature_oid_classify(TC_bytes oid);

/* AlgorithmIdentifier parameters for signature schemes without structured
 * parameters. RSASSA-PSS parameters are parsed by their own reader. Unknown
 * schemes are left to external providers. */
static inline TC_TLV_result tc_pki_signature_parameters_check(tc_pki_signature_kind kind,
                                                              TC_bytes parameters,
                                                              TC_TLV_profile profile)
{
  switch (kind) {
  case TC_PKI_SIGNATURE_RSA_V15:
  case TC_PKI_SIGNATURE_BROKEN_DIGEST:
    /* RFC 4055 section 5: readers accept absent or NULL parameters. */
    return !parameters.length || tc_pki_null(parameters, profile) == TC_TLV_OK ? TC_TLV_OK
                                                                               : TC_TLV_INVALID;
  case TC_PKI_SIGNATURE_ECDSA:
  case TC_PKI_SIGNATURE_DSA:
  case TC_PKI_SIGNATURE_ED25519:
  case TC_PKI_SIGNATURE_ED448:
  case TC_PKI_SIGNATURE_ML_DSA_44:
  case TC_PKI_SIGNATURE_ML_DSA_65:
  case TC_PKI_SIGNATURE_ML_DSA_87:
    /* RFC 5758 section 3, RFC 3279 section 2.2.2, RFC 8410 section 3, RFC 9881
     * section 2: absent. */
    return parameters.length ? TC_TLV_INVALID : TC_TLV_OK;
  default:
    return TC_TLV_OK;
  }
}
#endif
