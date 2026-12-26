/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_CMS_SIGNATURE_INTERNAL_H_
#define TC_CMS_SIGNATURE_INTERNAL_H_
#include "cms_base_internal.h"
#include "pki_signature_internal.h"
#include "pki_key_internal.h"
#include "cms_digest_internal.h"
#include "mldsa_internal.h"

typedef struct {
  /* TC_HASH_UNKNOWN when the signature needs no content digest. */
  TC_hash_algorithm content_hash;
  TC_signature_algorithm signature; /* unused when message_signature is set */
  int message_signature;            /* EdDSA and ML-DSA: the provider takes the message */
} tc_cms_signature_algorithm;

/* 1 when the digestAlgorithm of signer has no meaning: ML-DSA without signed
 * attributes, where RFC 9882 section 3.3 has verifiers ignore it. RFC 8419
 * section 3.2 keeps it for EdDSA. */
static inline int tc_cms_signer_digest_ignored(const TC_CMS_signer_info* signer)
{
#if TC_ENABLE_ML_DSA
  const tc_pki_signature_kind kind =
      tc_pki_signature_oid_classify(signer->signature_algorithm.oid).kind;
  return !signer->signed_attributes.length && kind >= TC_PKI_SIGNATURE_ML_DSA_44 &&
         kind <= TC_PKI_SIGNATURE_ML_DSA_87;
#else
  (void)signer;
  return 0;
#endif
}

#if TC_CMS_HAS_MESSAGE_SIGNATURES
#if TC_ENABLE_ED25519 || TC_ENABLE_ED448
/* RFC 8419: check an EdDSA SignerInfo. Section 2.4: the signature parameters
 * are absent. Sections 2.3, 3.1 and 3.2: Ed25519 uses id-sha512 with absent
 * parameters. Ed448 uses id-shake256-len with 512 beside signed attributes
 * and id-shake256 without them. */
static inline TC_TLV_result tc_cms_eddsa_resolve(const TC_CMS_signer_info* signer,
                                                 const TC_X509_public_key* key,
                                                 TC_TLV_profile profile, tc_pki_signature_kind kind,
                                                 tc_cms_signature_algorithm* out)
{
  const int narrow = kind == TC_PKI_SIGNATURE_ED25519;
  TC_hash_algorithm hash = TC_HASH_UNKNOWN;
  if (signer->signature_algorithm.parameters.length ||
      key->type != (narrow ? TC_KEY_ED25519 : TC_KEY_ED448))
    return TC_TLV_INVALID;
  const TC_TLV_result result =
      tc_cms_hash_algorithm_profile(&signer->digest_algorithm, profile, &hash);
  if (result != TC_TLV_OK)
    return result;
  if (hash != (narrow ? TC_HASH_SHA512 : TC_HASH_SHAKE256_512) ||
      (narrow && signer->digest_algorithm.parameters.length) ||
      (!narrow && !signer->digest_algorithm.parameters.length != !signer->signed_attributes.length))
    return TC_TLV_INVALID;
  out->content_hash = hash;
  out->message_signature = 1;
  return TC_TLV_OK;
}
#endif
#if TC_ENABLE_ML_DSA
/* RFC 9882 section 3.3: check an ML-DSA SignerInfo. The signature parameters
 * are absent. Beside signed attributes the digest is one that Table 1 lists
 * for the parameter set and this library hashes: SHA-256 (ML-DSA-44), SHA-384
 * (44 and 65), SHA-512 or id-shake256 (all). Without them the digestAlgorithm
 * is ignored and no content digest is needed. */
static inline TC_TLV_result tc_cms_mldsa_resolve(const TC_CMS_signer_info* signer,
                                                 const TC_X509_public_key* key,
                                                 TC_TLV_profile profile, tc_pki_signature_kind kind,
                                                 tc_cms_signature_algorithm* out)
{
  const unsigned set = tc_pki_signature_mldsa_set(kind);
  TC_hash_algorithm hash = TC_HASH_UNKNOWN;
  if (signer->signature_algorithm.parameters.length || tc_mldsa_key_parameter_set(key->type) != set)
    return TC_TLV_INVALID;
  if (signer->signed_attributes.length) {
    const TC_TLV_result result =
        tc_cms_hash_algorithm_profile(&signer->digest_algorithm, profile, &hash);
    if (result != TC_TLV_OK)
      return result;
    /* The smallest digest of the set, by size. id-shake256-len is Ed448's. */
    const size_t smallest = set == 44 ? 32 : set == 65 ? 48 : 64;
    if (tc_cms_digest_length(hash) < smallest ||
        (hash == TC_HASH_SHAKE256_512 && signer->digest_algorithm.parameters.length))
      return TC_TLV_INVALID;
  }
  out->content_hash = hash;
  out->message_signature = 1;
  return TC_TLV_OK;
}
#endif
#endif

/* Resolve parsed SignerInfo algorithms. Hashing and signature validation follow.
 * Input spans are valid and disjoint from out. out changes only on success. */
static inline TC_TLV_result tc_cms_signature_resolve_policy(
    const TC_CMS_signer_info* signer, const TC_X509_public_key* key, TC_TLV_profile profile,
    const TC_TLV_limits* limits, const tc_pki_tree_workspace* tree,
    TC_CMS_rsa_parameters rsa_parameters, tc_cms_signature_algorithm* out)
{
  tc_cms_signature_algorithm parsed = {
      TC_HASH_UNKNOWN, {TC_SIGNATURE_RSA_V15, TC_HASH_UNKNOWN, TC_HASH_UNKNOWN, 0}, 0};
  TC_TLV_result result;
  if (!signer || !key || !out || !tc_cms_rsa_parameters_valid(rsa_parameters) ||
      (profile != TC_TLV_DER && profile != TC_TLV_BER) || (profile == TC_TLV_BER && !tree) ||
      (tree && (!tree->work || !limits)))
    return TC_TLV_ARGUMENT;
  if (tree) {
    const TC_bytes fields[] = {signer->digest_algorithm.oid, signer->digest_algorithm.parameters,
                               signer->signature_algorithm.oid,
                               signer->signature_algorithm.parameters, key->algorithm.parameters};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i)
      if (tc_pki_work_charge(tree->work, fields[i].length) != TC_TLV_OK)
        return TC_TLV_LIMIT;
  }
#if TC_CMS_HAS_MESSAGE_SIGNATURES
  const tc_pki_signature_kind kind =
      tc_pki_signature_oid_classify(signer->signature_algorithm.oid).kind;
#if TC_ENABLE_ED25519 || TC_ENABLE_ED448
  if ((TC_ENABLE_ED25519 && kind == TC_PKI_SIGNATURE_ED25519) ||
      (TC_ENABLE_ED448 && kind == TC_PKI_SIGNATURE_ED448)) {
    result = tc_cms_eddsa_resolve(signer, key, profile, kind, &parsed);
    if (result == TC_TLV_OK)
      *out = parsed;
    return result;
  }
#endif
#if TC_ENABLE_ML_DSA
  if (kind >= TC_PKI_SIGNATURE_ML_DSA_44 && kind <= TC_PKI_SIGNATURE_ML_DSA_87) {
    result = tc_cms_mldsa_resolve(signer, key, profile, kind, &parsed);
    if (result == TC_TLV_OK)
      *out = parsed;
    return result;
  }
#endif
#endif
  result = tc_pki_hash_algorithm_profile(&signer->digest_algorithm, profile, &parsed.content_hash);
  if (result != TC_TLV_OK)
    return result;
  if (tc_pki_equal(signer->signature_algorithm.oid, tc_pki_rsa_encryption_oid())) {
    /* RFC 3370: rsaEncryption takes its hash from digestAlgorithm. */
    if (signer->signature_algorithm.parameters.length ||
        rsa_parameters == TC_CMS_RSA_PARAMETERS_NULL)
      if (tc_pki_null(signer->signature_algorithm.parameters, profile) != TC_TLV_OK)
        return TC_TLV_INVALID;
    parsed.signature.hash = parsed.content_hash;
    result = tc_pki_signature_key_check(&parsed.signature, key);
  } else {
    result = tc_pki_signature_resolve_profile(&signer->signature_algorithm, key, profile, limits,
                                              tree, &parsed.signature);
    if (result != TC_TLV_OK)
      return result;
    /* RFC 4056 permits distinct content and signedAttrs hashes for PSS.
     * Without attributes there is only one digest to verify. */
    if (parsed.signature.hash != parsed.content_hash &&
        (parsed.signature.scheme != TC_SIGNATURE_RSA_PSS || !signer->signed_attributes.length))
      return TC_TLV_INVALID;
  }
  if (result == TC_TLV_OK)
    *out = parsed;
  return result;
}
#endif
