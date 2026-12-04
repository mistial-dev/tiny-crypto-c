/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_HASH_INFO_INTERNAL_H_
#define TC_HASH_INFO_INTERNAL_H_
#include <tiny_crypto/common.h>

typedef struct {
  TC_bytes oid;
  TC_bytes digest_info;
  size_t digest_length;
} tc_hash_info;

/* RFC 8017 section 9.2 DER prefixes, ending before the digest bytes.
 * Metadata is available even when a hash implementation is disabled. The
 * table lives in hash_info.c, which the hash, DER and RSA features build. */
int tc_hash_info_get(TC_hash_algorithm algorithm, tc_hash_info* out);
#endif
