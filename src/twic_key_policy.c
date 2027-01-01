/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* TWIC key rules for the key proofs and the NEXGEN proof entry points. */
#include <tiny_crypto/piv_key_proof.h>
#if TC_ENABLE_TWIC && TC_PIV_NEEDS_KEY_PROOF
#include "internal.h"
#include "twic_key_policy_internal.h"

const tc_piv_key_profile_rules* tc_twic_key_profile_rules(TC_PIV_card_profile profile)
{
  /* Legacy readers may accept RSA-1024 by explicit policy (Appendix H).
   * NEXGEN V8 and V10 use RSA-2048 (07) or ECC P-384 (14) for 9E. Neither
   * profile has the SP 800-78-5 RSA-2048 end date. */
  static const tc_piv_key_profile_rules legacy = {1, 0, 0},
                                        nexgen = {0, 0,
                                                  (UINT32_C(1) << TC_PIV_ALGORITHM_RSA_2048) |
                                                      (UINT32_C(1) << TC_PIV_ALGORITHM_ECC_P384)};
  if (profile == TC_TWIC_LEGACY_CARD)
    return &legacy;
  if (profile == TC_TWIC_NEXGEN_CARD)
    return &nexgen;
  return NULL;
}

TC_PIV_result tc_twic_proof_allowed(const TC_PIV_link* link, uint8_t key_reference,
                                    TC_PIV_card_profile profile)
{
  /* The TWIC application offers 9E only (5.3 syntax table, TWIC Part 3 v4
   * 4.4.4) and proves under the profile of its SELECT. */
  if (key_reference != TC_PIV_KEY_CARD_AUTHENTICATION || profile != link->profile)
    return TC_PIV_ARGUMENT;
  /* GENERAL AUTHENTICATE is a NEXGEN command of the TWIC application. A
   * Legacy card proves 9E on its PIV application. */
  return link->profile == TC_TWIC_NEXGEN_CARD ? TC_PIV_OK : TC_PIV_UNSUPPORTED;
}

#if TC_ENABLE_TWIC_NEXGEN_KEY_PROOF
static TC_PIV_result nexgen_proof_request(const TC_PIV_link* link,
                                          const TC_TWIC_nexgen_proof_request* request,
                                          const TC_PIV_key_proof_workspace* workspace,
                                          TC_PIV_key_proof_request* proof,
                                          tc_piv_proof_profile* profile)
{
  const unsigned padding = TC_TWIC_NEXGEN_KEY_PROOF_PADDING;
  const unsigned compiled_algorithms =
      (TC_TWIC_NEXGEN_KEY_PROOF_ECDSA_P384 ? TC_PIV_KEY_PROOF_ECDSA_P384 : 0u) |
      ((padding & TC_TWIC_NEXGEN_KEY_PROOF_V15) ? TC_PIV_KEY_PROOF_RSA_V15_2048 : 0u) |
      ((padding & TC_TWIC_NEXGEN_KEY_PROOF_PSS) ? TC_PIV_KEY_PROOF_RSA_PSS_2048 : 0u);
  if (!request || !workspace || !tc_piv_link_ready(link) ||
      !tc_piv_link_disjoint(link, request, sizeof *request) ||
      !tc_internal_ranges_disjoint(workspace, sizeof *workspace, request, sizeof *request))
    return TC_PIV_ARGUMENT;
  TC_PIV_application_id application;
  if (request->route == TC_TWIC_NEXGEN_PROOF_TWIC_APPLICATION)
    application = TC_PIV_APPLICATION_TWIC;
  else if (request->route == TC_TWIC_NEXGEN_PROOF_PIV_ALTERNATE)
    application = TC_PIV_APPLICATION_PIV;
  else
    return TC_PIV_ARGUMENT;
  /* A Legacy TWIC application has no GENERAL AUTHENTICATE (TWIC Part 2 v5
   * 5.3). */
  if (application == TC_PIV_APPLICATION_TWIC && link->application == application &&
      link->profile != TC_TWIC_NEXGEN_CARD)
    return TC_PIV_UNSUPPORTED;
  unsigned algorithms;
  TC_PIV_rsa_padding rsa_padding = TC_PIV_RSA_PKCS1_V15;
  if (request->algorithm == TC_TWIC_NEXGEN_PROOF_ECDSA_P384)
    algorithms = TC_PIV_KEY_PROOF_ECDSA_P384;
  else if (request->algorithm == TC_TWIC_NEXGEN_PROOF_RSA_2048_PKCS1_V15)
    algorithms = TC_PIV_KEY_PROOF_RSA_V15_2048;
  else if (request->algorithm == TC_TWIC_NEXGEN_PROOF_RSA_2048_PSS) {
    algorithms = TC_PIV_KEY_PROOF_RSA_PSS_2048;
    rsa_padding = TC_PIV_RSA_PSS;
  } else
    return TC_PIV_ARGUMENT;
  if (!(compiled_algorithms & algorithms))
    return TC_PIV_UNSUPPORTED;
  /* NEXGEN has no policy-time limit on RSA-2048. Supply a valid date. */
  *proof = (TC_PIV_key_proof_request){request->certificate,
                                      {TC_TWIC_NEXGEN_CARD, {1, 1, 1, 0, 0, 0}, rsa_padding, 0},
                                      TC_PIV_KEY_CARD_AUTHENTICATION};
  *profile = (tc_piv_proof_profile){algorithms, application};
  return TC_PIV_OK;
}

TC_PIV_result TC_TWIC_nexgen_key_prove(TC_PIV_link* link,
                                       const TC_TWIC_nexgen_proof_request* request,
                                       TC_random_source random,
                                       const TC_X509_signature_provider* provider,
                                       TC_PIV_key_proof_workspace* workspace, TC_work_budget* work)
{
  TC_PIV_key_proof_request proof;
  tc_piv_proof_profile profile;
  const TC_PIV_result result = nexgen_proof_request(link, request, workspace, &proof, &profile);
  if (result != TC_PIV_OK)
    return result;
  return tc_piv_prove_key(link, &proof, profile, random, provider, workspace, work);
}

#if TC_APDU_ENABLE_CHANNEL
TC_PIV_result tc_twic_nexgen_key_proof_begin(TC_PIV_link* link,
                                             const TC_TWIC_nexgen_proof_request* request,
                                             TC_random_source random,
                                             const tc_piv_key_proof_call* call,
                                             tc_piv_wire_command* wire, TC_APDU_exchange* exchange,
                                             TC_APDU_transmission* send)
{
  TC_PIV_key_proof_request proof;
  tc_piv_proof_profile profile;
  const TC_PIV_result result =
      nexgen_proof_request(link, request, call->workspace, &proof, &profile);
  if (result != TC_PIV_OK)
    return result;
  return tc_piv_begin_proof(link, &proof, profile, random, call, wire, exchange, send);
}
#endif
#endif
#endif
