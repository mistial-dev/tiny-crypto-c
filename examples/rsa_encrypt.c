/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "rsa_encrypt.h"

TC_RSA_result example_encrypt_rsa_oaep_sha256(const TC_RSA_public_key* key, TC_bytes label,
                                              TC_bytes plaintext, TC_buffer ciphertext,
                                              TC_random_source random,
                                              const TC_RSA_workspace* workspace)
{
  const TC_RSA_oaep_options options = {TC_HASH_SHA256, TC_HASH_SHA256, label};
  /* One seed request, the OAEP encoding and the public operation. A zero cost
   * means the call rejects its arguments, and a zero budget lets the call
   * report that status before any RNG request. */
  const uint32_t work = TC_RSA_encrypt_oaep_work(key, &options);
  TC_RSA_execution execution = {random, 0, {work}};
  return TC_RSA_encrypt_oaep(key, &options, plaintext, ciphertext, workspace, &execution);
}
