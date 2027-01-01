/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_HASH_INFO_INTERNAL_H_
#define TC_HASH_INFO_INTERNAL_H_
#include <tiny_crypto/common.h>

enum { TC_HASH_SHA_FAMILY_COUNT = TC_HASH_SHA512 - TC_HASH_SHA1 + 1 };

/* SHA ordinal in configuration masks. The count also marks an unknown hash. */
static inline unsigned tc_hash_sha_index(TC_hash_algorithm hash)
{
  const unsigned value = (unsigned)hash;
  return value >= TC_HASH_SHA1 && value <= TC_HASH_SHA512 ? value - TC_HASH_SHA1
                                                          : TC_HASH_SHA_FAMILY_COUNT;
}

static inline int tc_hash_sha_selected(TC_hash_algorithm hash, unsigned mask)
{
  const unsigned index = tc_hash_sha_index(hash);
  return index < TC_HASH_SHA_FAMILY_COUNT && (mask & (1u << index)) != 0;
}

/* Some profile masks reserve an exact value to select every configured hash. */
static inline int tc_hash_sha_selected_or_all(TC_hash_algorithm hash, unsigned mask, unsigned all)
{
  return mask == all || tc_hash_sha_selected(hash, mask);
}

enum { TC_HASH_DIGEST_INFO_PREFIX_BYTES = 19 };

/* oid and digest_info point into prefix, so they live as long as the object.
 * Fill a tc_hash_info in place and pass it by pointer. A by-value copy would
 * still point into the original. */
typedef struct {
  uint8_t prefix[TC_HASH_DIGEST_INFO_PREFIX_BYTES];
  TC_bytes oid;
  TC_bytes digest_info;
  size_t digest_length;
} tc_hash_info;

/* RFC 8017 section 9.2 DER prefixes, ending before the digest bytes.
 * Metadata is available even when a hash implementation is disabled. The
 * table lives in flash in hash_info.c and each call copies one row into out. */
int tc_hash_info_get(TC_hash_algorithm algorithm, tc_hash_info* out);
#endif
