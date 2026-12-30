/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_CMS_BASE_INTERNAL_H_
#define TC_CMS_BASE_INTERNAL_H_
#include <tiny_crypto/cms.h>
#include "hash_dispatch_internal.h"
#include "pki_tree_internal.h"

/* A missing member of a required SEQUENCE or SET is malformed input. */
#define TC_CMS_TRY(call)                                                                           \
  do {                                                                                             \
    const TC_TLV_result cms_try_result = (call);                                                   \
    if (cms_try_result != TC_TLV_OK)                                                               \
      return cms_try_result == TC_TLV_END ? TC_TLV_INVALID : cms_try_result;                       \
  } while (0)

static inline int tc_cms_rsa_parameters_valid(TC_CMS_rsa_parameters policy)
{
  return policy == TC_CMS_RSA_PARAMETERS_NULL || policy == TC_CMS_RSA_PARAMETERS_ALLOW_ABSENT;
}

static inline int tc_cms_attribute_oids_valid(TC_CMS_attribute_oids oids)
{
#if TC_CMS_HAS_TWIC_ATTRIBUTE_OIDS
  if (oids == TC_CMS_ATTRIBUTE_OIDS_PIV_TWIC)
    return 1;
#endif
  return oids == TC_CMS_ATTRIBUTE_OIDS_CMS || oids == TC_CMS_ATTRIBUTE_OIDS_PIV;
}

static inline int tc_cms_verification_policy_valid(TC_CMS_verification_policy policy)
{
  return (policy.envelope == TC_CMS_ENVELOPE_BER || policy.envelope == TC_CMS_ENVELOPE_DER) &&
         (policy.attributes == TC_CMS_ATTRIBUTES_DER ||
          policy.attributes == TC_CMS_ATTRIBUTES_BER_DEFINITE_ORDER) &&
         tc_cms_rsa_parameters_valid(policy.rsa_parameters) &&
         tc_cms_attribute_oids_valid(policy.attribute_oids) &&
         (policy.other_attributes == TC_CMS_OTHER_ATTRIBUTES_SKIP_LISTED ||
          policy.other_attributes == TC_CMS_OTHER_ATTRIBUTES_REJECT ||
          policy.other_attributes == TC_CMS_OTHER_ATTRIBUTES_SKIP_ALL) &&
         (policy.signer_key_usage == TC_CMS_SIGNER_KEY_USAGE_SIGNING ||
          policy.signer_key_usage == TC_CMS_SIGNER_KEY_USAGE_ANY) &&
         (policy.signing_certificate == TC_CMS_SIGNING_CERTIFICATE_CHECK ||
          policy.signing_certificate == TC_CMS_SIGNING_CERTIFICATE_UNCHECKED);
}

/* TLV profile of the SignedData and SignerInfo framing. */
static inline TC_TLV_profile tc_cms_envelope_profile(TC_CMS_verification_policy policy)
{
  return policy.envelope == TC_CMS_ENVELOPE_DER ? TC_TLV_DER : TC_TLV_BER;
}

typedef enum {
  TC_CMS_CERT_X509,
  TC_CMS_CERT_EXTENDED,
  TC_CMS_CERT_ATTRIBUTE_V1,
  TC_CMS_CERT_ATTRIBUTE_V2,
  TC_CMS_CERT_OTHER
} tc_cms_certificate_kind;
enum { TC_CMS_SIGNER_SPAN_COUNT = 11 };

TC_TLV_result tc_cms_digest_algorithms(TC_bytes encoded, const TC_DER_algorithm* required,
                                       const TC_TLV_limits* limits,
                                       const tc_pki_tree_workspace* tree, TC_hash_algorithm* out);
TC_TLV_result tc_cms_digest_algorithms_profile(TC_bytes encoded, TC_TLV_profile profile,
                                               const TC_DER_algorithm* required,
                                               const TC_TLV_limits* limits,
                                               const tc_pki_tree_workspace* tree,
                                               TC_hash_algorithm* out);

/* Scope the operation's hashes even when other operations select more hash engines. */
static inline int tc_cms_verify_hash_selected(TC_hash_algorithm hash, unsigned hashes)
{
  return tc_hash_sha_selected_or_all(hash, hashes, TC_CMS_VERIFY_ALL_HASHES) ||
         (tc_hash_is_shake(hash) && (hashes & TC_CMS_VERIFY_SHAKE256) != 0);
}
TC_TLV_result tc_cms_signed_data_read(TC_bytes encoded, TC_TLV_profile profile,
                                      const TC_TLV_limits* limits, TC_TLV_frames frames,
                                      size_t* work, TC_CMS_signed_data* out);
TC_TLV_result tc_cms_signed_data_version_check(const TC_CMS_signed_data* input,
                                               TC_TLV_profile profile, const TC_TLV_limits* limits,
                                               const tc_pki_tree_workspace* tree);
TC_TLV_result tc_cms_signer_info_read(TC_bytes encoded, TC_TLV_profile profile,
                                      const TC_TLV_limits* limits, TC_TLV_frames frames,
                                      size_t* work, TC_CMS_signer_info* out);
TC_TLV_result tc_cms_signed_attributes_read(TC_bytes encoded, TC_CMS_verification_policy policy,
                                            const TC_TLV_limits* limits, TC_TLV_frames frames,
                                            size_t* work, TC_CMS_signed_attributes* out);

typedef enum { TC_CMS_VERIFY_DIGEST, TC_CMS_VERIFY_RAW, TC_CMS_VERIFY_BER } tc_cms_verify_input;

/* Signed values compared with each candidate certificate and key. All spans
 * borrow the signed input. */
typedef struct {
  TC_bytes signer_name, signing_certificate, signing_certificate_v2, algorithm_protection;
} tc_cms_bound_attributes;

/* During one signer search, bound borrows the signed input. */
typedef struct {
  uint8_t* digest;
  size_t capacity;
  size_t digest_length;
  TC_hash_algorithm hash;
  tc_cms_bound_attributes bound;
  int valid;
} tc_cms_signed_attrs_cache;

/* Shared with the optional path and revocation layer. */
void tc_cms_signer_spans(const TC_CMS_signer_info* signer, TC_bytes* spans);
TC_TLV_result tc_cms_hash_content(TC_bytes input, TC_CMS_content_encoding encoding,
                                  TC_hash_algorithm algorithm, const TC_TLV_limits* limits,
                                  const tc_pki_tree_workspace* tree, TC_hash_context* scratch,
                                  uint8_t* digest);
TC_TLV_result tc_cms_hash_octets(TC_bytes encoded, TC_TLV_profile profile,
                                 const TC_TLV_limits* limits, const tc_pki_tree_workspace* tree,
                                 TC_hash_algorithm algorithm, TC_hash_context* workspace,
                                 uint8_t* digest);
/* Signed content held as borrowed parts, for signatures over the message
 * (RFC 8419 section 3.2). */
typedef struct {
  const TC_bytes* parts;
  size_t count;
} tc_cms_message;

#if TC_HAS_MESSAGE_SIGNATURES
/* Set *part to the value of encoded, a complete primitive OCTET STRING.
 * Returns UNSUPPORTED for a constructed encoding, whose segments a message
 * signature cannot take without a copy. */
TC_TLV_result tc_cms_primitive_octets(TC_bytes encoded, TC_TLV_profile profile,
                                      const TC_TLV_limits* limits, TC_bytes* part);
#endif

/* Verify request->signer over input, which is a digest or content per kind.
 * signer_name, when set, receives the signed signerName attribute or an empty
 * span. cache, when set, reuses and records the signed-attribute digest. */
TC_X509_signature_result tc_cms_signer_verify(const TC_CMS_signer_verify_request* request,
                                              TC_bytes input, tc_cms_verify_input kind,
                                              const TC_CMS_signature_workspace* workspace,
                                              size_t* work, TC_bytes* signer_name,
                                              tc_cms_signed_attrs_cache* cache);
TC_X509_signature_result tc_cms_signer_verify_hashes(
    const TC_CMS_signer_verify_request* request, TC_bytes input, tc_cms_verify_input kind,
    unsigned hashes, const TC_CMS_signature_workspace* workspace, size_t* work,
    TC_bytes* signer_name, tc_cms_signed_attrs_cache* cache, const tc_cms_message* message);
TC_TLV_result tc_cms_signed_data_check(const TC_CMS_signed_data* input, TC_TLV_profile profile,
                                       const TC_TLV_limits* limits,
                                       const tc_pki_tree_workspace* tree, size_t signer_index,
                                       TC_CMS_signer_info* selected);
TC_TLV_result tc_cms_classify_certificate(const TC_TLV_element* element,
                                          tc_cms_certificate_kind* out);

#endif
