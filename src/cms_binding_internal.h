/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_CMS_BINDING_INTERNAL_H_
#define TC_CMS_BINDING_INTERNAL_H_
/* Signed attributes that name the signer certificate (RFC 2634 section 5.4,
 * RFC 5035 sections 3 and 4) and the signature algorithms (RFC 6211). */
#include "cms_signature_internal.h"
#include "hash_dispatch_internal.h"
#include "pki_hash_internal.h"
#include "pki_octets_internal.h"
#include "pki_tree_internal.h"
#include "string_internal.h"

/* A missing member of a required SEQUENCE is malformed input. */
#define TC_CMS_BIND_TRY(call)                                                                      \
  do {                                                                                             \
    const TC_TLV_result step = (call);                                                             \
    if (step != TC_TLV_OK)                                                                         \
      return step == TC_TLV_END ? TC_TLV_INVALID : step;                                           \
  } while (0)

/* The encoded issuer Name and serialNumber contents of a DER Certificate
 * (RFC 5280 section 4.1). */
static inline TC_TLV_result tc_cms_certificate_issuer_serial(TC_bytes certificate,
                                                             const TC_TLV_limits* limits,
                                                             const tc_pki_tree_workspace* tree,
                                                             TC_bytes* issuer, TC_bytes* serial)
{
  TC_TLV_reader outer, fields;
  TC_TLV_element element;
  TC_CMS_BIND_TRY(
      tc_pki_tree_open(certificate, TC_ASN1_SEQUENCE, TC_TLV_DER, limits, tree, &outer));
  TC_CMS_BIND_TRY(tc_pki_tree_field(&outer, TC_ASN1_SEQUENCE, tree, &element));
  TC_CMS_BIND_TRY(
      tc_pki_tree_open(element.encoded, TC_ASN1_SEQUENCE, TC_TLV_DER, limits, tree, &fields));
  TC_CMS_BIND_TRY(tc_pki_tree_next(&fields, tree, &element));
  if (tc_tlv_tag_is(&element, 0xa0))
    TC_CMS_BIND_TRY(tc_pki_tree_next(&fields, tree, &element));
  if (!tc_tlv_tag_is(&element, 2))
    return TC_TLV_INVALID;
  *serial = element.value;
  TC_CMS_BIND_TRY(tc_pki_tree_field(&fields, TC_ASN1_SEQUENCE, tree, &element));
  TC_CMS_BIND_TRY(tc_pki_tree_field(&fields, TC_ASN1_SEQUENCE, tree, &element));
  *issuer = element.encoded;
  return TC_TLV_OK;
}

/* IssuerSerial (RFC 5035 section 3): one directoryName holding the issuer and
 * the serial number, compared byte for byte with the certificate. */
static inline TC_TLV_result tc_cms_issuer_serial_check(TC_bytes encoded, TC_bytes certificate,
                                                       TC_TLV_profile profile,
                                                       const TC_TLV_limits* limits,
                                                       const tc_pki_tree_workspace* tree,
                                                       int* matched)
{
  TC_TLV_reader fields, names, directory;
  TC_TLV_element general_names, element, name, serial;
  TC_bytes issuer, number;
  TC_CMS_BIND_TRY(tc_pki_tree_open(encoded, TC_ASN1_SEQUENCE, profile, limits, tree, &fields));
  TC_CMS_BIND_TRY(tc_pki_tree_field(&fields, TC_ASN1_SEQUENCE, tree, &general_names));
  TC_CMS_BIND_TRY(tc_pki_tree_field(&fields, 2, tree, &serial));
  if (!tc_pki_end(&fields))
    return TC_TLV_INVALID;
  TC_CMS_BIND_TRY(
      tc_pki_tree_open(general_names.encoded, TC_ASN1_SEQUENCE, profile, limits, tree, &names));
  TC_CMS_BIND_TRY(tc_pki_tree_next(&names, tree, &element));
  /* A second GeneralName, or another choice, cannot name the certificate. */
  if (!tc_pki_end(&names) || !tc_tlv_tag_is(&element, 0xa4)) {
    *matched = 0;
    return TC_TLV_OK;
  }
  TC_CMS_BIND_TRY(tc_pki_tree_open(element.encoded, 0xa4, profile, limits, tree, &directory));
  TC_CMS_BIND_TRY(tc_pki_tree_field(&directory, TC_ASN1_SEQUENCE, tree, &name));
  if (!tc_pki_end(&directory))
    return TC_TLV_INVALID;
  TC_CMS_BIND_TRY(tc_cms_certificate_issuer_serial(certificate, limits, tree, &issuer, &number));
  *matched = tc_pki_equal(name.encoded, issuer) && tc_pki_equal(serial.value, number);
  return TC_TLV_OK;
}

/* Compare the first certificate identifier of a SigningCertificate, or with
 * version2 a SigningCertificateV2, with certificate. Later identifiers and
 * policies restrict path building (RFC 5035 section 4) and stay unread.
 * digest holds the largest enabled hash. matched is written on OK. */
static inline TC_TLV_result
tc_cms_signing_certificate_check(TC_bytes encoded, int version2, TC_bytes certificate,
                                 TC_TLV_profile profile, const TC_TLV_limits* limits,
                                 const tc_pki_tree_workspace* tree, TC_hash_context* hash,
                                 uint8_t* digest, int* matched)
{
  TC_TLV_reader outer, identifiers, fields;
  TC_TLV_element certs, identifier, element;
  TC_hash_algorithm algorithm = version2 ? TC_HASH_SHA256 : TC_HASH_SHA1;
  tc_hash_info info;
  int equal;
  TC_CMS_BIND_TRY(tc_pki_tree_open(encoded, TC_ASN1_SEQUENCE, profile, limits, tree, &outer));
  TC_CMS_BIND_TRY(tc_pki_tree_field(&outer, TC_ASN1_SEQUENCE, tree, &certs));
  TC_CMS_BIND_TRY(
      tc_pki_tree_open(certs.encoded, TC_ASN1_SEQUENCE, profile, limits, tree, &identifiers));
  TC_CMS_BIND_TRY(tc_pki_tree_field(&identifiers, TC_ASN1_SEQUENCE, tree, &identifier));
  TC_CMS_BIND_TRY(
      tc_pki_tree_open(identifier.encoded, TC_ASN1_SEQUENCE, profile, limits, tree, &fields));
  TC_CMS_BIND_TRY(tc_pki_tree_next(&fields, tree, &element));
  /* ESSCertIDv2.hashAlgorithm is a SEQUENCE before the OCTET STRING certHash. */
  if (version2 && tc_tlv_tag_is(&element, TC_ASN1_SEQUENCE)) {
    TC_DER_algorithm identified;
    TC_CMS_BIND_TRY(tc_pki_tree_algorithm(element.encoded, profile, limits, tree, &identified));
    TC_CMS_BIND_TRY(tc_pki_hash_algorithm_profile(&identified, profile, &algorithm));
    TC_CMS_BIND_TRY(tc_pki_tree_next(&fields, tree, &element));
  }
  if (!tc_hash_available(algorithm) || !tc_hash_info_get(algorithm, &info))
    return TC_TLV_UNSUPPORTED;
  if (tc_pki_work_charge(tree->work, certificate.length) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  if (tc_hash_digest_parts(algorithm, &certificate, 1, digest, hash) != TC_OK)
    return TC_TLV_INVALID;
  TC_CMS_BIND_TRY(tc_pki_octets_equal(element.encoded, 4, (TC_bytes){digest, info.digest_length},
                                      profile, limits, tree, &equal));
  if (!tc_pki_end(&fields)) {
    int named;
    TC_CMS_BIND_TRY(tc_pki_tree_field(&fields, TC_ASN1_SEQUENCE, tree, &element));
    if (!tc_pki_end(&fields))
      return TC_TLV_INVALID;
    TC_CMS_BIND_TRY(
        tc_cms_issuer_serial_check(element.encoded, certificate, profile, limits, tree, &named));
    equal = equal && named;
  }
  *matched = equal;
  return TC_TLV_OK;
}

/* RFC 6211 section 3: the protected digestAlgorithm must match SignerInfo. Hash
 * identifiers take absent or NULL parameters. RFC 8419 section 3.1 gives
 * id-shake256-len a length, which must be the SignerInfo one. */
static inline int tc_cms_protected_parameters(const TC_DER_algorithm* digest,
                                              const TC_CMS_signer_info* signer,
                                              const tc_cms_signature_algorithm* resolved,
                                              TC_TLV_profile profile)
{
#if TC_CMS_HAS_MESSAGE_SIGNATURES
  if (resolved->message_signature)
    return tc_pki_equal(digest->parameters, signer->digest_algorithm.parameters);
#else
  (void)signer;
  (void)resolved;
#endif
  return tc_pki_hash_parameters_profile(digest, profile) == TC_TLV_OK;
}

/* RFC 6211 section 3.1: the attribute names SignerInfo's digest and signature
 * algorithms. Digest parameters may be absent or NULL. Signature parameters
 * follow the rules of their algorithm, so rsaEncryption takes either form and
 * both sides must resolve to the same verification, which equates defaulted
 * and explicit RSASSA-PSS fields. matched is written on OK. */
static inline TC_TLV_result tc_cms_algorithm_protection_check(
    TC_bytes encoded, const TC_CMS_signer_info* signer, const TC_X509_public_key* key,
    const tc_cms_signature_algorithm* resolved, TC_TLV_profile profile,
    TC_TLV_profile signer_profile, const TC_TLV_limits* limits, const tc_pki_tree_workspace* tree,
    int* matched)
{
  TC_TLV_reader fields;
  TC_TLV_element element;
  TC_DER_algorithm digest;
  tc_pki_oid_value signature;
  *matched = 0;
  TC_CMS_BIND_TRY(tc_pki_tree_open(encoded, TC_ASN1_SEQUENCE, profile, limits, tree, &fields));
  TC_CMS_BIND_TRY(tc_pki_tree_field(&fields, TC_ASN1_SEQUENCE, tree, &element));
  TC_CMS_BIND_TRY(tc_pki_tree_algorithm(element.encoded, profile, limits, tree, &digest));
  /* SignedData carries signatureAlgorithm [1] and no macAlgorithm [2]. */
  if (tc_pki_end(&fields))
    return TC_TLV_OK;
  TC_CMS_BIND_TRY(tc_pki_tree_next(&fields, tree, &element));
  if (!tc_tlv_tag_is(&element, 0xa1) || !tc_pki_end(&fields))
    return TC_TLV_OK;
  TC_CMS_BIND_TRY(tc_pki_tree_oid_value(element.encoded, 0xa1, profile, limits, tree, &signature));
  if (!tc_pki_equal(digest.oid, signer->digest_algorithm.oid) ||
      !tc_cms_protected_parameters(&digest, signer, resolved, profile) ||
      !tc_pki_equal(signature.oid, signer->signature_algorithm.oid))
    return TC_TLV_OK;
  TC_CMS_signer_info protected_signer = *signer;
  protected_signer.signature_algorithm = (TC_DER_algorithm){signature.oid, signature.value};
  tc_cms_signature_algorithm named;
  const TC_TLV_result result = tc_cms_signature_resolve_policy(
      &protected_signer, key, profile == TC_TLV_BER ? TC_TLV_BER : signer_profile, limits, tree,
      TC_CMS_RSA_PARAMETERS_ALLOW_ABSENT, &named);
  if (result == TC_TLV_LIMIT)
    return result;
  *matched = result == TC_TLV_OK && named.signature.scheme == resolved->signature.scheme &&
             named.signature.hash == resolved->signature.hash &&
             named.signature.mgf_hash == resolved->signature.mgf_hash &&
             named.signature.salt_length == resolved->signature.salt_length;
  return TC_TLV_OK;
}

#undef TC_CMS_BIND_TRY
#endif
