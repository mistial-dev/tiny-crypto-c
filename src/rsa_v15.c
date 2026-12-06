/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Encode PKCS #1 v1.5 representatives for software or hardware signers. */
#include <tiny_crypto/rsa.h>

#if TC_ENABLE_RSA && (TC_RSA_ENABLE_USE || TC_RSA_ENCODE_V15_MASK)
#define TC_MP_WORD_BITS TC_RSA_WORD_BITS
#include "rsa_internal.h"

static unsigned v15_encode_widths(TC_hash_algorithm hash)
{
  switch (hash) {
  case TC_HASH_SHA1:
    return TC_RSA_ENCODE_V15_FOR(SHA1);
  case TC_HASH_SHA224:
    return TC_RSA_ENCODE_V15_FOR(SHA224);
  case TC_HASH_SHA256:
    return TC_RSA_ENCODE_V15_FOR(SHA256);
  case TC_HASH_SHA384:
    return TC_RSA_ENCODE_V15_FOR(SHA384);
  case TC_HASH_SHA512:
    return TC_RSA_ENCODE_V15_FOR(SHA512);
  default:
    return 0;
  }
}

uint32_t TC_RSA_encode_v15_work(const TC_RSA_v15_options* options, size_t modulus_bytes)
{
  tc_hash_info info;
  if (!options || !tc_hash_info_get(options->hash, &info) ||
      !((TC_RSA_ENABLE_USE ? TC_RSA_ENABLED_WIDTHS : v15_encode_widths(options->hash)) &
        tc_rsa_modulus_mask(modulus_bytes)))
    return 0;
  return (uint32_t)modulus_bytes;
}

#if TC_RSA_ENCODE_V15_MASK
TC_RSA_result TC_RSA_encode_v15_digest(const TC_RSA_v15_options* options, TC_bytes digest,
                                       TC_buffer encoded, TC_work_budget* work)
{
  tc_hash_info info;
  tc_rsa_storage storage;
  tc_rsa_storage_begin_without_workspace(&storage);
  tc_rsa_storage_output(&storage, encoded);
  tc_rsa_storage_write(&storage, work, sizeof *work);
  tc_rsa_storage_seal(&storage);
  tc_rsa_storage_input(&storage, options, sizeof *options);
  tc_rsa_storage_required(&storage, digest);
  if (tc_rsa_storage_finish(&storage) != TC_RSA_OK)
    return TC_RSA_ARGUMENT;
  if (!tc_hash_info_get(options->hash, &info))
    return TC_RSA_UNSUPPORTED;
  if (digest.length != info.digest_length)
    return TC_RSA_ARGUMENT;
  if (!(v15_encode_widths(options->hash) & tc_rsa_modulus_mask(encoded.capacity)))
    return TC_RSA_UNSUPPORTED;
  if (work->remaining < encoded.capacity)
    return TC_RSA_LIMIT;
  work->remaining -= (uint32_t)encoded.capacity;
  return tc_rsa_v15_encode(encoded.data, encoded.capacity, info.digest_info.data,
                           info.digest_info.length, digest.data, digest.length) == TC_OK
             ? TC_RSA_OK
             : TC_RSA_ARGUMENT;
}
#endif
#endif
