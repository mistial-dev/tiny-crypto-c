/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/common.h>
#if TC_X509_NEEDS_PATH
#include "x509_strength_internal.h"
#include "pki_signature_internal.h"

enum { MINIMUM_MODULUS_BITS = 2048, MINIMUM_CURVE_BITS = 224 };

int tc_x509_key_strength_accepted(const TC_X509_public_key* key, unsigned flags)
{
  if ((flags & TC_X509_PATH_ALLOW_WEAK_KEYS) || !key->bits)
    return 1;
  switch (key->type) {
  case TC_KEY_RSA:
  case TC_KEY_RSA_PSS:
    return key->bits >= MINIMUM_MODULUS_BITS;
  case TC_KEY_EC:
    return key->bits >= MINIMUM_CURVE_BITS;
  default:
    return 1;
  }
}

static int strength_accepted(const tc_x509_strength_guard* guard, TC_hash_algorithm hash,
                             const TC_X509_public_key* key)
{
  return (hash != TC_HASH_SHA1 || (guard->flags & TC_X509_PATH_ALLOW_SHA1)) &&
         tc_x509_key_strength_accepted(key, guard->flags);
}

static TC_X509_signature_result guarded_verify(void* context, const TC_bytes* message, size_t count,
                                               const TC_DER_algorithm* algorithm,
                                               TC_bytes signature, const TC_X509_public_key* key,
                                               size_t* work)
{
  const tc_x509_strength_guard* guard = context;
  TC_signature_algorithm parsed;
  /* The provider reports an algorithm that this reader cannot decode. */
  if (tc_pki_signature_algorithm_read(algorithm, TC_TLV_DER, NULL, NULL, &parsed) != TC_TLV_OK)
    parsed.hash = TC_HASH_UNKNOWN;
  if (!strength_accepted(guard, parsed.hash, key))
    return TC_X509_SIGNATURE_INVALID;
  return guard->provider->verify(guard->provider->context, message, count, algorithm, signature,
                                 key, work);
}

static TC_X509_signature_result guarded_verify_digest(void* context, TC_bytes digest,
                                                      const TC_signature_algorithm* algorithm,
                                                      TC_bytes signature,
                                                      const TC_X509_public_key* key, size_t* work)
{
  const tc_x509_strength_guard* guard = context;
  if (!strength_accepted(guard, algorithm->hash, key))
    return TC_X509_SIGNATURE_INVALID;
  return guard->provider->verify_digest(guard->provider->context, digest, algorithm, signature, key,
                                        work);
}

const TC_X509_signature_provider*
tc_x509_strength_guard_bind(tc_x509_strength_guard* guard,
                            const TC_X509_signature_provider* provider, unsigned flags)
{
  guard->provider = provider;
  guard->flags = flags;
  guard->guarded.context = guard;
  guard->guarded.verify = provider->verify ? guarded_verify : NULL;
  guard->guarded.verify_digest = provider->verify_digest ? guarded_verify_digest : NULL;
  return &guard->guarded;
}
#endif
