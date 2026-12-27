/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_CMS_DIGEST_INTERNAL_H_
#define TC_CMS_DIGEST_INTERNAL_H_
#include <tiny_crypto/cms.h>
#include <string.h>
#include "hash_info_internal.h"
#include "pki_internal.h"
#include "x509_path_internal.h"
#include "pki_hash_internal.h"
#include "hash_dispatch_internal.h"

/* Digest length of a content hash: SHA-1, SHA-2, or SHAKE256 in builds with
 * Ed448. Returns 0 for any other value. */
static inline size_t tc_cms_digest_length(TC_hash_algorithm algorithm)
{
  tc_hash_info info;
  if (tc_hash_is_shake(algorithm))
    return TC_HASH_SHAKE256_512_BYTES;
  return tc_hash_info_get(algorithm, &info) ? info.digest_length : 0;
}

/* Resolve a CMS digest AlgorithmIdentifier and check its parameters. Extends
 * tc_pki_hash_algorithm_profile, with its statuses, by the two SHAKE256
 * identifiers of RFC 8419 section 2.3 in builds with Ed448 or ML-DSA: id-shake256 with
 * absent parameters and id-shake256-len with the INTEGER 512. */
static inline TC_TLV_result tc_cms_hash_algorithm_profile(const TC_DER_algorithm* algorithm,
                                                          TC_TLV_profile profile,
                                                          TC_hash_algorithm* out)
{
  TC_TLV_result result = tc_pki_hash_algorithm_profile(algorithm, profile, out);
#if TC_HAS_SHAKE256_DIGEST
  /* 2.16.840.1.101.3.4.2.12 and .18 */
  static const uint8_t arc[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2};
  static const uint8_t bits_512[] = {2, 2, 2, 0};
  if (result == TC_TLV_UNSUPPORTED && algorithm->oid.length == sizeof arc + 1 &&
      !memcmp(algorithm->oid.data, arc, sizeof arc)) {
    const uint8_t last = algorithm->oid.data[sizeof arc];
    if (last != 0x0c && last != 0x12)
      return result;
    if (last == 0x0c ? algorithm->parameters.length != 0
                     : !tc_pki_equal(algorithm->parameters, (TC_bytes){bits_512, sizeof bits_512}))
      return TC_TLV_INVALID;
    *out = TC_HASH_SHAKE256_512;
    result = TC_TLV_OK;
  }
#endif
  return result;
}

/* Entry validation for a content-digest comparison: algorithm is a content
 * hash of tc_cms_digest_length and digest has its length. Returns OK, UNSUPPORTED for
 * another algorithm, or ARGUMENT for a digest of the wrong length. Charges no
 * work. */
static inline TC_TLV_result tc_cms_content_digest_length_check(TC_hash_algorithm algorithm,
                                                               TC_bytes digest)
{
  const size_t length = tc_cms_digest_length(algorithm);
  if (!length)
    return TC_TLV_UNSUPPORTED;
  return digest.length == length ? TC_TLV_OK : TC_TLV_ARGUMENT;
}

/* Bind signedAttrs to a computed content digest (RFC 5652 section 11.2).
 * Hash content once per algorithm, then reuse the digest across signers. The
 * caller has validated the arguments: attributes came from
 * TC_CMS_signed_attributes_read or passed the public entry checks,
 * expected_type is nonempty and digest passed
 * tc_cms_content_digest_length_check. Inputs are borrowed and disjoint from
 * work and matched. Charges the expected type bytes and the digest length.
 * Signature and trust validation are separate steps. */
static inline TC_TLV_result
tc_cms_content_digest_compare(const TC_CMS_signed_attributes* attributes, TC_bytes expected_type,
                              TC_bytes digest, size_t* work, int* matched)
{
  if (tc_pki_work_charge(work, expected_type.length) != TC_TLV_OK ||
      tc_pki_work_charge(work, digest.length) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  *matched = tc_pki_equal(expected_type, attributes->content_type) &&
             attributes->message_digest.length == digest.length &&
             TC_ct_equal(digest, attributes->message_digest) == TC_OK;
  return TC_TLV_OK;
}
#endif
