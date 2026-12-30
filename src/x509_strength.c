/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/common.h>
#if TC_X509_NEEDS_PATH
#include "x509_strength_internal.h"
#include "pki_signature_internal.h"

enum { MINIMUM_MODULUS_BITS = 2048, MINIMUM_CURVE_BITS = 224 };

/* The size of an EC key's curve. A curve this library cannot name is sized
 * from its encoded coordinates (SEC 1 section 2.3.3), rounded up to a byte. */
static size_t curve_bits(const TC_X509_public_key* key)
{
  enum { UNCOMPRESSED = 4 };
  size_t coordinates;
  if (key->bits || !key->key.length)
    return key->bits;
  coordinates = key->key.length - 1;
  return (key->key.data[0] == UNCOMPRESSED ? coordinates / 2 : coordinates) * 8;
}

int tc_x509_key_strength_accepted(const TC_X509_public_key* key, unsigned flags)
{
  if (flags & TC_X509_PATH_ALLOW_WEAK_KEYS)
    return 1;
  switch (key->type) {
  case TC_KEY_RSA:
  case TC_KEY_RSA_PSS:
    return key->bits >= MINIMUM_MODULUS_BITS;
  case TC_KEY_EC:
    return curve_bits(key) >= MINIMUM_CURVE_BITS;
  case TC_KEY_DSA:
    /* Inherited parameters leave the size unknown (RFC 3279 section 2.3.2),
     * and no DSA signature is supported here. */
    return !key->bits || key->bits >= MINIMUM_MODULUS_BITS;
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
  const tc_pki_signature_oid_info listed = tc_pki_signature_oid_classify(algorithm->oid);
  if (listed.kind == TC_PKI_SIGNATURE_BROKEN_DIGEST)
    return TC_X509_SIGNATURE_INVALID;
  /* The provider reports an algorithm that this reader cannot decode. */
  if (tc_pki_signature_algorithm_read(algorithm, TC_TLV_DER, NULL, NULL, &parsed) != TC_TLV_OK)
    parsed.hash = listed.hash;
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
