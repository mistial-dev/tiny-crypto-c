/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Key proofs over GENERAL AUTHENTICATE (SP 800-73-5 Part 2 3.2.4 and
 * Appendix A.4, TWIC Part 2 v5 5.3). */
#include <tiny_crypto/piv_key_proof.h>
#if TC_PIV_NEEDS_KEY_PROOF
#include "internal.h"
#include "key_challenge_internal.h"
#include "piv_key_proof_internal.h"
#include "piv_link_internal.h"
#include "piv_template_internal.h"
#include "twic_key_policy_internal.h"

enum { GENERAL_AUTHENTICATE = 0x87 };

/* Key references of Part 1 Table 5 that sign challenges on the PIV
 * application. */
static int key_reference_valid(uint8_t key)
{
  return key == TC_PIV_KEY_PIV_AUTHENTICATION || key == TC_PIV_KEY_DIGITAL_SIGNATURE ||
         key == TC_PIV_KEY_CARD_AUTHENTICATION;
}

/* 1 when the inputs stay outside the link storage, which every exchange
 * rewrites, and the workspace is disjoint from every input. */
static int inputs_disjoint(const TC_PIV_link* link, const TC_PIV_key_proof_request* request,
                           const TC_X509_signature_provider* provider,
                           const TC_PIV_key_proof_workspace* workspace, const TC_work_budget* work)
{
  const TC_X509_certificate* certificate = request->certificate;
  const TC_X509_public_key* key = &certificate->public_key;
  const struct {
    const void* data;
    size_t length;
  } inputs[] = {{request, sizeof *request},
                {certificate, sizeof *certificate},
                {certificate->encoded.data, certificate->encoded.length},
                {key->key.data, key->key.length},
                {key->modulus.data, key->modulus.length},
                {key->exponent.data, key->exponent.length},
                {provider, sizeof *provider},
                {work, sizeof *work}};
  const size_t size = sizeof *workspace;
  if (!tc_piv_link_disjoint(link, workspace, size))
    return 0;
  for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i)
    if (!tc_piv_link_disjoint(link, inputs[i].data, inputs[i].length) ||
        !tc_internal_ranges_disjoint(workspace, size, inputs[i].data, inputs[i].length))
      return 0;
  return 1;
}

static int arguments_valid(const TC_PIV_link* link, const TC_PIV_key_proof_request* request,
                           TC_random_source random, const TC_X509_signature_provider* provider,
                           const TC_PIV_key_proof_workspace* workspace, const TC_work_budget* work)
{
  if (!tc_piv_link_ready(link) || !request || !request->certificate || !random.fill || !provider ||
      !workspace || !work)
    return 0;
  return tc_piv_key_policy_valid(&request->policy) &&
         inputs_disjoint(link, request, provider, workspace, work);
}

/* Key and profile rules of the selected application. */
static TC_PIV_result application_allows(const TC_PIV_link* link,
                                        const TC_PIV_key_proof_request* request)
{
#if TC_ENABLE_TWIC
  if (link->application == TC_PIV_APPLICATION_TWIC)
    return tc_twic_proof_allowed(link, request->key_reference, request->policy.profile);
#else
  (void)link;
#endif
  return key_reference_valid(request->key_reference) ? TC_PIV_OK : TC_PIV_ARGUMENT;
}

/* Link state rules checked before any random request or command. */
static TC_PIV_result proof_allowed(const TC_PIV_link* link, const TC_PIV_key_proof_request* request)
{
  if (link->application == TC_PIV_APPLICATION_NONE)
    return TC_PIV_REFUSED;
  const TC_PIV_result allowed = application_allows(link, request);
  if (allowed != TC_PIV_OK)
    return allowed;
  if (link->flags & TC_PIV_LINK_SM_LOST)
    return TC_PIV_REFUSED;
  /* Part 1 Table 5: on contactless, 9A and 9C need the VCI and 9E is
   * Always. */
  if (link->interface == TC_PIV_CONTACTLESS &&
      request->key_reference != TC_PIV_KEY_CARD_AUTHENTICATION && !(link->flags & TC_PIV_LINK_VCI))
    return TC_PIV_REFUSED;
  return TC_PIV_OK;
}

static TC_PIV_result challenge_result(TC_key_challenge_result result)
{
  switch (result) {
  case TC_KEY_CHALLENGE_OK:
    return TC_PIV_OK;
  case TC_KEY_CHALLENGE_INVALID:
    return TC_PIV_INVALID;
  case TC_KEY_CHALLENGE_LIMIT:
    return TC_PIV_LIMIT;
  case TC_KEY_CHALLENGE_UNSUPPORTED:
    return TC_PIV_UNSUPPORTED;
  default:
    return TC_PIV_ERROR;
  }
}

/* Send GENERAL AUTHENTICATE with 7C {82 00, 81 L challenge} in the order of
 * Part 2 A.4.1, and borrow the signature from 7C {82 L signature}. */
static TC_PIV_result sign_challenge(TC_PIV_link* link, uint8_t algorithm, uint8_t key,
                                    TC_bytes challenge, TC_PIV_key_proof_workspace* workspace,
                                    TC_bytes* signature)
{
  const tc_piv_template_item items[] = {{TC_PIV_TEMPLATE_RESPONSE, {{NULL, 0}}},
                                        {TC_PIV_TEMPLATE_CHALLENGE, {challenge}}};
  const size_t request_length = tc_piv_template_size(items, 2);
  if (!request_length || request_length > sizeof workspace->request)
    return TC_PIV_LIMIT;
  (void)tc_piv_template_write(workspace->request, items, 2);
  /* Le 00 (Part 2 A.4.1). A secured link sends it under secure messaging. */
  const TC_APDU_command command = {{workspace->request, request_length},
                                   link->response_ne,
                                   TC_PIV_PLAIN_CLA,
                                   GENERAL_AUTHENTICATE,
                                   algorithm,
                                   key};
  const TC_buffer response = {workspace->response, sizeof workspace->response};
  TC_APDU_response answer;
  const TC_PIV_result result = tc_piv_link_transceive(link, TC_PIV_COMMAND_GENERAL_AUTHENTICATE,
                                                      &command, response, &answer);
  if (result != TC_PIV_OK)
    return result;
  if (answer.sw != TC_PIV_SW_SUCCESS_VALUE)
    return tc_piv_link_fail(link, response, answer.sw, TC_PIV_CARD_STATUS);
  static const uint8_t tags[] = {TC_PIV_TEMPLATE_RESPONSE};
  TC_bytes value = {NULL, 0};
  if (tc_piv_template_read(answer.data, tags, 1, &value) != TC_TLV_OK || !value.length)
    return tc_piv_link_fail(link, response, 0, TC_PIV_INVALID);
  *signature = value;
  return TC_PIV_OK;
}

typedef struct {
  unsigned algorithms;
  TC_PIV_application_id application;
} proof_profile;

static TC_PIV_result prove_key(TC_PIV_link* link, const TC_PIV_key_proof_request* request,
                               proof_profile profile, TC_random_source random,
                               const TC_X509_signature_provider* provider,
                               TC_PIV_key_proof_workspace* workspace, TC_work_budget* work)
{
  if (!arguments_valid(link, request, random, provider, workspace, work))
    return TC_PIV_ARGUMENT;
  if (profile.application != TC_PIV_APPLICATION_NONE && link->application != profile.application)
    return TC_PIV_REFUSED;
  if (profile.application == TC_PIV_APPLICATION_TWIC && link->profile != TC_TWIC_NEXGEN_CARD)
    return TC_PIV_UNSUPPORTED;
  TC_PIV_result result = proof_allowed(link, request);
  if (result != TC_PIV_OK)
    return result;
  if (!provider->verify_digest)
    return TC_PIV_UNSUPPORTED;
  const TC_X509_public_key* key = &request->certificate->public_key;
  TC_PIV_key_parameters parameters;
  TC_bytes challenge = {NULL, 0}, signature = {NULL, 0};
  memset(&parameters, 0, sizeof parameters);
  result = tc_piv_key_parameters_select(request->certificate, &request->policy, profile.algorithms,
                                        &parameters);
  if (result == TC_PIV_OK) {
#if TC_ENABLE_TWIC_NEXGEN_KEY_PROOF
    if (profile.application != TC_PIV_APPLICATION_NONE) {
      enum { CHALLENGE_BYTES = 127 };
      /* The request buffer has room for the seed and is reused for the APDU. */
      const TC_buffer seed = {workspace->request, CHALLENGE_BYTES};
      result = challenge_result(tc_key_challenge_prepare_random_message(
          key, &parameters.challenge, random, seed, &workspace->challenge, work, &challenge));
    } else
#endif
      result = challenge_result(TC_key_challenge_prepare(key, &parameters.challenge, random,
                                                         &workspace->challenge, work, &challenge));
  }
  if (result == TC_PIV_OK)
    result = sign_challenge(link, parameters.algorithm, request->key_reference, challenge,
                            workspace, &signature);
  if (result == TC_PIV_OK)
    result = challenge_result(
        TC_key_challenge_verify(key, signature, provider, &workspace->challenge, work));
  TC_secure_zero(workspace, sizeof *workspace);
  return result;
}
#if TC_ENABLE_PIV_KEY_PROOF
TC_PIV_result TC_PIV_key_prove(TC_PIV_link* link, const TC_PIV_key_proof_request* request,
                               TC_random_source random, const TC_X509_signature_provider* provider,
                               TC_PIV_key_proof_workspace* workspace, TC_work_budget* work)
{
  const proof_profile profile = {TC_PIV_KEY_PROOF_ALGORITHMS, TC_PIV_APPLICATION_NONE};
  return prove_key(link, request, profile, random, provider, workspace, work);
}
#endif

#if TC_ENABLE_TWIC_NEXGEN_KEY_PROOF
TC_PIV_result TC_TWIC_nexgen_key_prove(TC_PIV_link* link,
                                       const TC_TWIC_nexgen_proof_request* request,
                                       TC_random_source random,
                                       const TC_X509_signature_provider* provider,
                                       TC_PIV_key_proof_workspace* workspace, TC_work_budget* work)
{
  const unsigned padding = TC_TWIC_NEXGEN_KEY_PROOF_PADDING;
  const unsigned algorithms =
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
  /* NEXGEN has no policy-time limit on RSA-2048. Supply a valid date. */
  const TC_PIV_key_proof_request proof = {
      request->certificate,
      {TC_TWIC_NEXGEN_CARD, {1, 1, 1, 0, 0, 0}, request->rsa_padding, 0},
      TC_PIV_KEY_CARD_AUTHENTICATION};
  const proof_profile profile = {algorithms, application};
  return prove_key(link, &proof, profile, random, provider, workspace, work);
}
#endif
#endif
