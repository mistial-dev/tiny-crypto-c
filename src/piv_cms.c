/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/piv_cms.h>
#if TC_ENABLE_PIV_OBJECTS
#include "pki_reader_internal.h"
#include "pki_tree_internal.h"
#include "pki_octets_internal.h"
#include "cms_base_internal.h"

static int cms_kind_valid(TC_PIV_CMS_kind kind)
{
  return kind == TC_PIV_CMS_CHUID || kind == TC_PIV_CMS_BIOMETRIC ||
         kind == TC_PIV_CMS_BIOMETRIC_FIPS201_1 || kind == TC_PIV_CMS_SECURITY;
}

static int cms_identifiers_present(TC_PIV_CMS_kind kind, TC_bytes fascn, TC_bytes uuid)
{
  return kind == TC_PIV_CMS_CHUID || kind == TC_PIV_CMS_SECURITY ||
         (fascn.data && (kind == TC_PIV_CMS_BIOMETRIC_FIPS201_1 || uuid.data));
}

TC_TLV_result TC_PIV_CMS_read(TC_bytes encoded, TC_PIV_CMS_kind kind,
                              const TC_CMS_verification_policy* policy, const TC_TLV_limits* limits,
                              TC_TLV_frames frames, size_t* work, TC_PIV_CMS_object* out)
{
  TC_PIV_CMS_object parsed = {0};
  TC_TLV_reader reader;
  TC_TLV_element element;
  TC_TLV_result result;
  if (!cms_kind_valid(kind) || !policy || !tc_cms_verification_policy_valid(*policy) ||
      policy->attribute_oids == TC_CMS_ATTRIBUTE_OIDS_CMS)
    return TC_TLV_ARGUMENT;
  const TC_CMS_verification_policy selected = *policy;
  TC_PIV_oid_profile oids = TC_PIV_OIDS_ONLY;
#if TC_ENABLE_TWIC
  /* TWIC Part 2 v5 section 6: TWIC readers accept either identifier of a pair. */
  if (selected.attribute_oids == TC_CMS_ATTRIBUTE_OIDS_PIV_TWIC)
    oids = TC_PIV_OIDS_TWIC_COMPATIBLE;
#endif
  result = tc_pki_reader_storage(encoded, limits, frames, work, out, sizeof *out);
  if (result != TC_TLV_OK)
    return result;
  const tc_pki_tree_workspace tree = {frames.data, frames.capacity, work};
  result = TC_CMS_signed_data_read(encoded, &selected, limits, frames, work, &parsed.envelope);
  if (result != TC_TLV_OK)
    return result;
  const int security = kind == TC_PIV_CMS_SECURITY;
  if (parsed.envelope.version != 3 || parsed.envelope.has_content != security ||
      parsed.envelope.revocations.data)
    return TC_TLV_INVALID;
  if (security) {
    /* PIV id-icao-ldsSecurityObject, SP 800-85B AS06.04.06. */
    static const uint8_t lds_type[] = {0x2b, 0x1b, 1, 1, 1};
    if (!tc_pki_equal(parsed.envelope.content_type, (TC_bytes){lds_type, sizeof lds_type}) ||
        parsed.envelope.certificates.data)
      return TC_TLV_INVALID;
  } else if (TC_PIV_oid_identify(parsed.envelope.content_type, oids) !=
             (kind == TC_PIV_CMS_CHUID ? TC_PIV_OID_CHUID_CONTENT : TC_PIV_OID_BIOMETRIC_CONTENT))
    return TC_TLV_INVALID;
  if (parsed.envelope.certificates.data) {
    result = tc_pki_tree_open(parsed.envelope.certificates, 0xa0, tc_cms_envelope_profile(selected),
                              limits, &tree, &reader);
    if (result != TC_TLV_OK)
      return result;
    result = tc_pki_tree_field(&reader, 0x30, &tree, &element);
    if (result != TC_TLV_OK)
      return result;
    parsed.certificate = element.encoded;
    result = tc_pki_tree_next(&reader, &tree, &element);
    if (result != TC_TLV_END)
      return result == TC_TLV_OK ? TC_TLV_INVALID : result;
  } else if (kind == TC_PIV_CMS_CHUID)
    return TC_TLV_INVALID;
  result = TC_CMS_signers_init(parsed.envelope.signers, &selected, limits, frames, work, &reader);
  if (result != TC_TLV_OK)
    return result;
  result = TC_CMS_signer_next(&reader, frames, work, &parsed.signer);
  if (result != TC_TLV_OK)
    return result == TC_TLV_END ? TC_TLV_INVALID : result;
  if (!security && parsed.signer.version != 1)
    return TC_TLV_INVALID;
  result = TC_CMS_signer_next(&reader, frames, work, &parsed.signer);
  if (result != TC_TLV_END)
    return result == TC_TLV_OK ? TC_TLV_INVALID : result;
  result = TC_CMS_signed_attributes_read(parsed.signer.signed_attributes, &selected, limits, frames,
                                         work, &parsed.attributes);
  if (result != TC_TLV_OK)
    return result;
  result = tc_cms_digest_algorithms(parsed.envelope.digest_algorithms,
                                    &parsed.signer.digest_algorithm, limits, &tree, NULL);
  if (result != TC_TLV_OK)
    return result;
  if ((!security && !parsed.attributes.signer_name.data) ||
      !tc_pki_equal(parsed.attributes.content_type, parsed.envelope.content_type))
    return TC_TLV_INVALID;
  if (!cms_identifiers_present(kind, parsed.attributes.fascn_octets,
                               parsed.attributes.entry_uuid_octets))
    return TC_TLV_INVALID;
  *out = parsed;
  return TC_TLV_OK;
}

TC_TLV_result TC_PIV_CMS_identifiers_match(const TC_PIV_CMS_object* object, TC_PIV_CMS_kind kind,
                                           TC_bytes fascn, TC_bytes uuid,
                                           const TC_TLV_limits* limits, TC_TLV_frames frames,
                                           size_t* work, int* matched)
{
  enum { FASCN_BYTES = 25, UUID_BYTES = 16 };
  TC_bytes writes[3];
  tc_pki_storage_plan plan;
  int fascn_matches = 1, uuid_matches = 1;
  TC_TLV_result result;
  if (!object || !limits || !work || !matched || !fascn.data || !uuid.data ||
      !cms_kind_valid(kind) || fascn.length != FASCN_BYTES || uuid.length != UUID_BYTES)
    return TC_TLV_ARGUMENT;
  const TC_bytes fascn_octets = object->attributes.fascn_octets;
  const TC_bytes uuid_octets = object->attributes.entry_uuid_octets;
  const TC_bytes fields[] = {fascn, uuid, fascn_octets, uuid_octets, object->envelope.encoded};
  tc_pki_storage_plan_begin(&plan, writes, 3, SIZE_MAX);
  TC_PKI_PLAN_WRITE(&plan, frames.data, frames.capacity);
  TC_PKI_PLAN_WRITE(&plan, work, 1);
  TC_PKI_PLAN_WRITE(&plan, matched, 1);
  tc_pki_storage_plan_seal(&plan);
  TC_PKI_PLAN_INPUT(&plan, object, 1);
  TC_PKI_PLAN_INPUT(&plan, limits, 1);
  tc_pki_storage_plan_input_spans(&plan, fields, sizeof fields / sizeof *fields);
  result = tc_pki_storage_plan_finish(&plan, NULL);
  if (result != TC_TLV_OK)
    return result;
  if (!cms_identifiers_present(kind, fascn_octets, uuid_octets))
    return TC_TLV_INVALID;
  result = tc_pki_work_charge(work, tc_pki_storage_plan_used(&plan));
  if (result != TC_TLV_OK)
    return result;
  if (fascn_octets.data) {
    result = tc_pki_octets_equal(fascn_octets, 4, fascn, TC_TLV_BER, limits,
                                 &(tc_pki_tree_workspace){frames.data, frames.capacity, work},
                                 &fascn_matches);
    if (result != TC_TLV_OK)
      return result;
  }
  if (uuid_octets.data) {
    result = tc_pki_octets_equal(uuid_octets, 4, uuid, TC_TLV_BER, limits,
                                 &(tc_pki_tree_workspace){frames.data, frames.capacity, work},
                                 &uuid_matches);
    if (result != TC_TLV_OK)
      return result;
  }
  *matched = fascn_matches && uuid_matches;
  return TC_TLV_OK;
}
#endif
