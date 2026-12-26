/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_PKI_DISTRIBUTION_INTERNAL_H_
#define TC_PKI_DISTRIBUTION_INTERNAL_H_
#include "pki_names_internal.h"
#include "tlv_internal.h"
#include "pki_bits_internal.h"

typedef struct {
  TC_X509_distribution_name name;
  TC_bytes issuer;
  uint16_t reasons;
  int has_reasons;
} tc_pki_distribution_point;

/* Nonempty CRLDistributionPoints SEQUENCE. Inputs and scratch are disjoint. */
TC_TLV_result tc_pki_distribution_points_init(TC_bytes encoded, const TC_TLV_limits* limits,
                                              const tc_pki_tree_workspace* tree,
                                              TC_TLV_reader* out);

/* Reader and output change only on OK. Issuer contains GeneralNames contents.
 * PKIX issuer-DN restrictions and relative-name resolution are separate checks. */
TC_TLV_result tc_pki_distribution_point_next(TC_TLV_reader* reader,
                                             const tc_pki_tree_workspace* tree,
                                             tc_pki_distribution_point* out);

/* Parse every point of a CRLDistributionPoints value, so a malformed later
 * point is reported before any point is used. out receives a reader at the
 * first point and changes only on OK. */
TC_TLV_result tc_pki_distribution_points_check(TC_bytes encoded, const TC_TLV_limits* limits,
                                               const tc_pki_tree_workspace* tree,
                                               TC_TLV_reader* out);

/* RFC 5280 4.2.1.13 restricts cRLIssuer to the CRL's issuer DN.
 * Returns the encoded Name for exact comparison with the CRL issuer field. */
static inline TC_TLV_result tc_pki_distribution_issuer_name(TC_bytes issuer,
                                                            const TC_TLV_limits* limits,
                                                            const tc_pki_tree_workspace* tree,
                                                            TC_bytes* out)
{
  TC_bytes name;
  TC_TLV_result result;
  if (!out)
    return TC_TLV_ARGUMENT;
  result = tc_pki_general_names_contents_check(issuer, limits, tree);
  if (result != TC_TLV_OK)
    return result;
  result = tc_pki_directory_name(issuer, TC_TLV_DER, limits, tree, &name);
  if (result != TC_TLV_OK)
    return result;
  if (!name.data)
    return TC_TLV_INVALID;
  *out = name;
  return TC_TLV_OK;
}
#endif
