/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef EXAMPLE_PKI_SHARED_H_
#define EXAMPLE_PKI_SHARED_H_
#include <tiny_crypto/hash.h>
#include <tiny_crypto/validation.h>
#include <tiny_crypto/x509_path.h>
#include <string.h>

static inline int example_hex_nibble(char value, uint8_t* out)
{
  if (value >= '0' && value <= '9')
    *out = (uint8_t)(value - '0');
  else if (value >= 'a' && value <= 'f')
    *out = (uint8_t)(value - 'a' + 10);
  else if (value >= 'A' && value <= 'F')
    *out = (uint8_t)(value - 'A' + 10);
  else
    return 0;
  return 1;
}

/* 1 when the SHA-256 of encoded equals the 64 hex digits of expected, as for a
 * pinned certificate fingerprint. */
static inline int example_sha256_matches(TC_bytes encoded, const char* expected)
{
  uint8_t supplied[TC_SHA256_DIGESTLEN], actual[TC_SHA256_DIGESTLEN];
  if (!expected || strlen(expected) != sizeof supplied * 2)
    return 0;
  for (size_t i = 0; i < sizeof supplied; ++i) {
    uint8_t high, low;
    if (!example_hex_nibble(expected[i * 2], &high) ||
        !example_hex_nibble(expected[i * 2 + 1], &low))
      return 0;
    supplied[i] = (uint8_t)((high << 4) | low);
  }
  return TC_SHA256_digest(encoded, actual) == TC_OK && memcmp(actual, supplied, sizeof actual) == 0;
}

/* The certificate policy of a validation context from path options. */
static inline TC_validation_certificate_policy
example_certificate_policy(const TC_X509_path_options* path)
{
  const TC_validation_certificate_policy policy = {
      path->initial_policies, path->initial_policy_count,
      path->anchor_names,     path->purpose,
      path->key_usage,        path->flags,
      path->max_depth,        path->has_max_depth};
  return policy;
}
#endif
