/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_PIV_CHUID_AUTHENTICATION_INTERNAL_H_
#define TC_PIV_CHUID_AUTHENTICATION_INTERNAL_H_
#include <tiny_crypto/piv_card.h>
#include <tiny_crypto/piv_cbeff.h>
#include <tiny_crypto/piv_chuid.h>
#include <tiny_crypto/x509_path.h>

/* The profile rules shared by the composed validators and the bindings. */

/* 1 when a card profile accepts this CHUID form: the SP 800-73-4 form, the
 * signed TWIC form for a TWIC card (TWIC Part 2 v5 4.6.1), or the PIV form for
 * the other cards. */
int tc_piv_chuid_profile_allowed(TC_PIV_card_profile card, TC_PIV_CHUID_profile chuid);

/* The CMS identifier set of a card profile. */
TC_CMS_attribute_oids tc_piv_profile_attribute_oids(TC_PIV_card_profile profile);

/* The biometric checks need the CBEFF readers and a record reader. */
#define TC_PIV_HAS_BIOMETRIC_CONTENTS                                                              \
  (TC_PIV_NEEDS_CBEFF_READ && TC_PIV_NEEDS_CBEFF_METADATA && TC_PIV_NEEDS_CBEFF_FORMAT &&          \
   (TC_PIV_NEEDS_FINGERPRINT || TC_PIV_NEEDS_FACE))
#if TC_PIV_HAS_BIOMETRIC_CONTENTS
/* Check a CBEFF object before its signature: the declared format, the validity
 * window at the given time when require_current is nonzero, the record under
 * the card profile's rules and the FASC-N of the accepted CHUID. An encrypted
 * record and an iris record are unsupported. The outputs borrow encoded. */
TC_TLV_result tc_piv_biometric_contents_check(TC_bytes encoded, TC_PIV_card_profile profile,
                                              TC_PIV_CBEFF_format format, const TC_X509_time* at,
                                              int require_current, TC_bytes fascn,
                                              TC_PIV_CBEFF* cbeff, TC_PIV_CBEFF_metadata* metadata);
#endif

/* Check a CHUID's expiration and bind its identifiers to the card
 * certificate. A TWIC reader can accept a certificate without a UUID. */
TC_TLV_result tc_piv_chuid_binding(TC_bytes expiration, TC_bytes fascn, TC_bytes guid,
                                   const TC_PIV_card_identifiers* card, const TC_X509_time* at,
                                   int allow_missing_uuid, size_t* work);

/* Tighten path options to the content-signing policy of the expected CHUID
 * signer. The policy retains the signer's original EKU bytes or static
 * initial policy OIDs. Keep the pinned DER stable through path validation. */
TC_TLV_result tc_piv_apply_content_signer_policy(TC_bytes signer, TC_PIV_card_profile profile,
                                                 const TC_X509_time* card_expiration,
                                                 TC_X509_path_options* path,
                                                 const TC_X509_path_workspace* workspace,
                                                 size_t* work);
#if TC_PIV_ENABLE_BIOMETRIC_EMBEDDED_SIGNER
TC_TLV_result tc_piv_apply_distinct_biometric_signer_policy(TC_bytes signer, TC_bytes chuid_signer,
                                                            TC_PIV_card_profile profile,
                                                            const TC_X509_time* card_expiration,
                                                            TC_X509_path_options* path,
                                                            const TC_X509_path_workspace* workspace,
                                                            size_t* work);
#endif
#endif
