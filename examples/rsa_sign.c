/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "rsa_sign.h"

enum { BLINDING_ATTEMPTS = 4, SHA256_BYTES = EXAMPLE_RSA_PSS_SHA256_BYTES };

TC_RSA_result example_sign_rsa_v15_digest(const TC_RSA_private_key* key, TC_hash_algorithm hash,
                                          TC_bytes digest, TC_buffer signature,
                                          TC_random_source random,
                                          const TC_RSA_workspace* workspace)
{
  const TC_RSA_v15_options options = {hash};
  /* Budget every blinding attempt so a rejected factor can be replaced. A zero
   * cost means the call rejects its arguments and reports that status. */
  const uint32_t work = TC_RSA_sign_v15_work(key, &options, BLINDING_ATTEMPTS);
  TC_RSA_execution execution = {random, BLINDING_ATTEMPTS, {work}};
  return TC_RSA_sign_v15_digest(key, &options, digest, signature, workspace, &execution);
}

TC_RSA_result example_sign_rsa_pss_sha256_digest(const TC_RSA_private_key* key, TC_bytes digest,
                                                 TC_buffer signature, TC_random_source random,
                                                 const TC_RSA_workspace* workspace)
{
  const TC_RSA_pss_options options = {TC_HASH_SHA256, TC_HASH_SHA256, SHA256_BYTES};
  /* The PSS encoding, one salt request and every blinding attempt. */
  const uint32_t work = TC_RSA_sign_pss_work(key, &options, BLINDING_ATTEMPTS);
  TC_RSA_execution execution = {random, BLINDING_ATTEMPTS, {work}};
  return TC_RSA_sign_pss_digest(key, &options, digest, signature, workspace, &execution);
}
