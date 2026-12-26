/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * DistributionPointName and CRLDistributionPoints readers (RFC 5280 sections
 * 4.2.1.13 and 5.2.5), shared by certificate paths and CRL scopes. */
#include <tiny_crypto/x509_crl.h>
#if TC_X509_NEEDS_PATH || TC_X509_NEEDS_CRL_EXTENSIONS
#include "pki_distribution_internal.h"

TC_TLV_result tc_pki_distribution_name_read(TC_bytes encoded, const TC_TLV_limits* limits,
                                            const tc_pki_tree_workspace* tree,
                                            TC_X509_distribution_name* out)
{
  enum { FULL_NAME = 0xa0, RELATIVE_NAME = 0xa1 };
  TC_TLV_element element;
  TC_X509_distribution_name parsed;
  TC_TLV_result result;
  if (!out)
    return TC_TLV_ARGUMENT;
  result = tc_pki_tree_read(encoded, TC_TLV_DER, limits, tree, &element);
  if (result != TC_TLV_OK)
    return result;
  if (element.encoded.length != encoded.length ||
      (!tc_tlv_tag_is(&element, FULL_NAME) && !tc_tlv_tag_is(&element, RELATIVE_NAME)))
    return TC_TLV_INVALID;
  parsed.encoded = element.encoded;
  parsed.contents = element.value;
  parsed.relative = tc_tlv_tag_is(&element, RELATIVE_NAME);
  if (!parsed.relative) {
    result = tc_pki_general_names_contents_check(parsed.contents, limits, tree);
  } else {
    result = tc_pki_rdn_contents_check(parsed.contents, limits, tree);
  }
  if (result != TC_TLV_OK)
    return result;
  *out = parsed;
  return TC_TLV_OK;
}

TC_TLV_result tc_pki_distribution_points_init(TC_bytes encoded, const TC_TLV_limits* limits,
                                              const tc_pki_tree_workspace* tree, TC_TLV_reader* out)
{
  TC_TLV_reader parsed;
  TC_TLV_result result;
  if (!out)
    return TC_TLV_ARGUMENT;
  result = tc_pki_tree_open(encoded, TC_ASN1_SEQUENCE, TC_TLV_DER, limits, tree, &parsed);
  if (result != TC_TLV_OK)
    return result;
  if (tc_pki_end(&parsed))
    return TC_TLV_INVALID;
  *out = parsed;
  return TC_TLV_OK;
}

TC_TLV_result tc_pki_distribution_point_next(TC_TLV_reader* reader,
                                             const tc_pki_tree_workspace* tree,
                                             tc_pki_distribution_point* out)
{
  enum { NAME = 0xa0, REASONS = 0x81, ISSUER = 0xa2, FIELD_MASK = 0x1f };
  tc_pki_distribution_point parsed = {0};
  TC_TLV_reader next, fields;
  TC_TLV_element element;
  TC_TLV_result result;
  unsigned previous = 0;
  if (!reader || !out || reader->profile != TC_TLV_DER)
    return TC_TLV_ARGUMENT;
  next = *reader;
  result = tc_pki_tree_next(&next, tree, &element);
  if (result != TC_TLV_OK)
    return result;
  result =
      tc_pki_tree_open(element.encoded, TC_ASN1_SEQUENCE, TC_TLV_DER, &next.limits, tree, &fields);
  if (result != TC_TLV_OK)
    return result;
  while (!tc_pki_end(&fields)) {
    result = tc_pki_tree_next(&fields, tree, &element);
    if (result != TC_TLV_OK)
      return result;
    if (element.header.tag_length != 1)
      return TC_TLV_INVALID;
    const unsigned tag = element.header.tag[0];
    const unsigned field = (tag & FIELD_MASK) + 1;
    if (field <= previous)
      return TC_TLV_INVALID;
    previous = field;
    switch (tag) {
    case NAME:
      result = tc_pki_distribution_name_read(element.value, &next.limits, tree, &parsed.name);
      break;
    case REASONS:
      result = tc_pki_reason_flags(element.value, &parsed.reasons);
      parsed.has_reasons = 1;
      break;
    case ISSUER:
      result = tc_pki_general_names_contents_check(element.value, &next.limits, tree);
      parsed.issuer = element.value;
      break;
    default:
      return TC_TLV_INVALID;
    }
    if (result != TC_TLV_OK)
      return result;
  }
  if (!parsed.name.encoded.length && !parsed.issuer.length)
    return TC_TLV_INVALID;
  *reader = next;
  *out = parsed;
  return TC_TLV_OK;
}

TC_TLV_result tc_pki_distribution_points_check(TC_bytes encoded, const TC_TLV_limits* limits,
                                               const tc_pki_tree_workspace* tree,
                                               TC_TLV_reader* out)
{
  TC_TLV_reader first;
  TC_TLV_result result = tc_pki_distribution_points_init(encoded, limits, tree, &first);
  if (result != TC_TLV_OK)
    return result;
  TC_TLV_reader next = first;
  tc_pki_distribution_point point;
  while ((result = tc_pki_distribution_point_next(&next, tree, &point)) == TC_TLV_OK) {
  }
  if (result != TC_TLV_END)
    return result;
  *out = first;
  return TC_TLV_OK;
}
#endif
