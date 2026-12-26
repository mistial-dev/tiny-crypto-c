/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* ML-DSA-44, ML-DSA-65 and ML-DSA-87 signature verification (FIPS 204,
 * pure ML-DSA). HashML-DSA, signing and key generation are absent.
 * Configuration: TC_ENABLE_ML_DSA, TC_MLDSA_ENABLE_44, TC_MLDSA_ENABLE_65,
 * TC_MLDSA_ENABLE_87.
 * Every input of verification is public, so the implementation branches on
 * data and leaves the workspace unwiped. */
#ifndef TC_MLDSA_INTERNAL_H_
#define TC_MLDSA_INTERNAL_H_

#include <tiny_crypto/key.h>
#include <tiny_crypto/mldsa.h>

/* FIPS 204 parameter set of an ML-DSA key type: 44, 65, 87, or 0 for any other
 * type. */
static inline unsigned tc_mldsa_key_parameter_set(TC_key_type type)
{
  if (type == TC_KEY_ML_DSA_44)
    return 44;
  if (type == TC_KEY_ML_DSA_65)
    return 65;
  return type == TC_KEY_ML_DSA_87 ? 87 : 0;
}

/* Encoded sizes of a parameter set in bytes (FIPS 204 section 4, Table 2), zero
 * for an unknown set. */
typedef struct {
  uint16_t public_key;
  uint16_t signature;
} tc_mldsa_sizes;

static inline tc_mldsa_sizes tc_mldsa_encoded_sizes(unsigned parameter_set)
{
  if (parameter_set == 44)
    return (tc_mldsa_sizes){TC_MLDSA44_PUBLIC_KEY_BYTES, TC_MLDSA44_SIGNATURE_BYTES};
  if (parameter_set == 65)
    return (tc_mldsa_sizes){TC_MLDSA65_PUBLIC_KEY_BYTES, TC_MLDSA65_SIGNATURE_BYTES};
  if (parameter_set == 87)
    return (tc_mldsa_sizes){TC_MLDSA87_PUBLIC_KEY_BYTES, TC_MLDSA87_SIGNATURE_BYTES};
  return (tc_mldsa_sizes){0, 0};
}

#if TC_ENABLE_ML_DSA
#include "keccak_internal.h"

/* Work units of one verification with a k by l matrix: 32 units for each of
 * the k * (l + 1) polynomial products. */
#define TC_MLDSA_VERIFY_WORK(k, l) (32u * (k) * ((l) + 1u))

/* Work charged by tc_mldsa_verify for parameter_set 44, 65 or 87. Returns 0
 * for an unknown or disabled set. */
uint32_t tc_mldsa_verify_work(unsigned parameter_set);

/* ML-DSA.Verify (FIPS 204 Algorithm 3 over Algorithm 8).
 *
 * parameter_set  44, 65 or 87.
 * public_key     pkEncode bytes (Algorithm 22), exactly the set's size.
 * message        message_parts borrowed spans, hashed in order as one
 *                message. NULL is accepted when message_parts is 0.
 * context        0..TC_MLDSA_MAX_CONTEXT_BYTES bytes.
 * signature      sigEncode bytes (Algorithm 26), exactly the set's size.
 * workspace      written during the call.
 * work           reduced by tc_mldsa_verify_work(parameter_set) once the
 *                lengths have been accepted, whatever the verdict.
 *
 * Inputs are borrowed for the call and may share storage with each other.
 * workspace and work must be disjoint from each other and from every input.
 *
 * TC_RESULT_OK           the signature verifies.
 * TC_RESULT_ARGUMENT     NULL workspace or work, an invalid span, a context
 *                        over 255 bytes or overlapping storage.
 * TC_RESULT_UNSUPPORTED  unknown or disabled parameter set.
 * TC_RESULT_INVALID      wrong public key or signature length, a malformed
 *                        hint, z out of range or a signature that fails.
 * TC_RESULT_LIMIT        too little work.
 * ARGUMENT, UNSUPPORTED, LIMIT and length errors leave workspace and work
 * unchanged. */
TC_result tc_mldsa_verify(unsigned parameter_set, TC_bytes public_key, const TC_bytes* message,
                          size_t message_parts, TC_bytes context, TC_bytes signature,
                          TC_MLDSA_workspace* workspace, TC_work_budget* work);
#endif
#endif
