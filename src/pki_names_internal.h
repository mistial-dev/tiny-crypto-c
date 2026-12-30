/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_PKI_NAMES_INTERNAL_H_
#define TC_PKI_NAMES_INTERNAL_H_
#include "pki_budget_internal.h"
#include "pki_tree_internal.h"
#include "tlv_internal.h"

TC_TLV_result tc_x509_name_init(TC_TLV_reader* reader, TC_bytes encoded,
                                const TC_TLV_limits* limits);
TC_TLV_result tc_x509_name_equal(TC_bytes left, TC_bytes right, const TC_TLV_limits* limits,
                                 const TC_X509_name_workspace* workspace, size_t* work,
                                 int* matched);
/* Hash of the prepared name, independent of attribute order within an RDN.
 * When two names both hash with OK, different hashes prove that
 * tc_x509_name_equal() reports a mismatch. An attribute type without a matching
 * rule contributes its OID alone. UNSUPPORTED marks a name where a type with a
 * matching rule has a value that is only comparable by exact encoding. Such a name, or one that
 * fails with another status, has no hash and needs a full comparison. */
TC_TLV_result tc_x509_name_hash(TC_bytes name, const TC_TLV_limits* limits,
                                const TC_X509_name_workspace* workspace,
                                const tc_pki_tree_workspace* tree, uint32_t* out);
TC_X509_signature_result
tc_x509_issuer_check(const TC_X509_certificate* certificate, TC_bytes issuer_name,
                     const TC_X509_public_key* issuer_key,
                     const TC_X509_signature_provider* provider, const TC_TLV_limits* limits,
                     const TC_X509_name_workspace* workspace, size_t* work);
TC_TLV_result tc_x509_name_within(TC_bytes name, TC_bytes subtree, const TC_TLV_limits* limits,
                                  const TC_X509_name_workspace* workspace, size_t* work,
                                  int* matched);
TC_TLV_result tc_x509_general_subtrees_init(TC_X509_general_subtrees_reader* reader,
                                            TC_bytes contents, const TC_TLV_limits* limits,
                                            TC_TLV_frames frames);
TC_TLV_result tc_x509_general_names_init(TC_X509_general_names_reader* reader, TC_bytes encoded,
                                         const TC_TLV_limits* limits, TC_TLV_frames frames);
/* Charge the encoded bytes, then open a GeneralNames reader. */
static inline TC_TLV_result tc_x509_general_names_open(TC_X509_general_names_reader* reader,
                                                       TC_bytes encoded,
                                                       const TC_TLV_limits* limits,
                                                       TC_TLV_frames frames, size_t* work)
{
  if (tc_pki_work_charge(work, encoded.length) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  return tc_x509_general_names_init(reader, encoded, limits, frames);
}
TC_TLV_result tc_x509_general_subtree_next(TC_X509_general_subtrees_reader* reader,
                                           TC_X509_general_subtree* out);

/* GeneralNames contents, also used by IMPLICIT authorityCertIssuer.
 * Input and writable ranges must be disjoint. */
TC_TLV_result tc_pki_general_names_contents_check(TC_bytes contents, const TC_TLV_limits* limits,
                                                  const tc_pki_tree_workspace* tree);

/* Validate an RDN without its SET wrapper, including nested DER values. */
static inline TC_TLV_result tc_pki_rdn_contents_check(TC_bytes contents,
                                                      const TC_TLV_limits* limits,
                                                      const tc_pki_tree_workspace* tree)
{
  enum { RDN_SCANS = 3 };
  TC_TLV_reader attributes, check;
  TC_TLV_element element;
  TC_TLV_result result;
  if (!tree || !tree->work)
    return TC_TLV_ARGUMENT;
  result = tc_tlv_reader_init(&attributes, contents, TC_TLV_DER, limits);
  if (result != TC_TLV_OK)
    return result;
  check = attributes;
  while (!tc_pki_end(&check)) {
    result = tc_pki_tree_next(&check, tree, &element);
    if (result != TC_TLV_OK)
      return result;
  }
  /* Attribute framing, values and ordering comparisons each scan the input. */
  for (unsigned i = 0; i < RDN_SCANS; ++i)
    if (tc_pki_work_charge(tree->work, contents.length) != TC_TLV_OK)
      return TC_TLV_LIMIT;
  return tc_x509_rdn_contents(&attributes);
}

/* DistributionPointName CHOICE, without the enclosing explicit [0].
 * The relative form borrows RDN contents. Callers resolve it against the issuer Name. */
TC_TLV_result tc_pki_distribution_name_read(TC_bytes encoded, const TC_TLV_limits* limits,
                                            const tc_pki_tree_workspace* tree,
                                            TC_X509_distribution_name* out);

/* Charge two passes over a Name, check that it is a SEQUENCE of RDNs and
 * open reader at its first RDN. The second pass pays for the RDN matching
 * that follows. reader changes only on OK. */
TC_TLV_result tc_x509_name_validate(TC_bytes input, const TC_TLV_limits* limits, size_t* work,
                                    TC_TLV_reader* reader);
/* Read the next AttributeTypeAndValue from an RDN reader. With tree set, the
 * BER-tolerant tree walker reads it and charges tree work. Without tree, each
 * DER element costs one unit plus its encoded length from work. */
TC_TLV_result tc_x509_name_next_attribute(TC_TLV_reader* reader, size_t* work,
                                          TC_X509_name_attribute* attribute,
                                          const tc_pki_tree_workspace* tree);
#endif
