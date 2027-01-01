/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Hash algorithm metadata: digest lengths and DER prefixes. */
#include <tiny_crypto/common.h>
#if TC_ENABLE_DER || TC_ENABLE_RSA || TC_X509_SIG_SELECTED(DIGEST) ||                              \
    TC_ENABLE_X509_OCSP_REQUEST || TC_ENABLE_KEY_CHALLENGE
#include "hash_info_internal.h"
#include "progmem_internal.h"

/* One DigestInfo prefix per SHA algorithm in TC_hash_algorithm order. The
 * SHA-1 prefix is shorter than the SHA-2 prefixes. */
static const uint8_t
    prefixes[TC_HASH_SHA_FAMILY_COUNT][TC_HASH_DIGEST_INFO_PREFIX_BYTES] TC_FLASH_STORAGE = {
        {0x30, 0x21, 0x30, 9, 6, 5, 0x2b, 0x0e, 3, 2, 0x1a, 5, 0, 4, 20},
        {0x30, 0x2d, 0x30, 0x0d, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 4, 5, 0, 4, 28},
        {0x30, 0x31, 0x30, 0x0d, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0, 4, 32},
        {0x30, 0x41, 0x30, 0x0d, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2, 5, 0, 4, 48},
        {0x30, 0x51, 0x30, 0x0d, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3, 5, 0, 4, 64}};

int tc_hash_info_get(TC_hash_algorithm algorithm, tc_hash_info* out)
{
  const unsigned index = tc_hash_sha_index(algorithm);
  if (!out || index == TC_HASH_SHA_FAMILY_COUNT)
    return 0;
  TC_FLASH_COPY(out->prefix, prefixes[index], sizeof out->prefix);
  const size_t length = algorithm == TC_HASH_SHA1 ? 15u : TC_HASH_DIGEST_INFO_PREFIX_BYTES;
  out->oid.data = out->prefix + 6;
  out->oid.length = out->prefix[5];
  out->digest_info.data = out->prefix;
  out->digest_info.length = length;
  out->digest_length = out->prefix[length - 1];
  return 1;
}
#endif
