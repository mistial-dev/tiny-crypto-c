/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/hash.h>
#include <tiny_crypto/md5.h>
#include "internal.h"
#include "internal_ffi.h"

typedef struct {
  uint32_t id;
  size_t size;
  TC_status (*digest)(TC_bytes input, uint8_t* output);
} hash_entry;

static const hash_entry hashes[] = {
#define DIGEST_ENABLED(name) TC_##name##_PUBLIC_ONESHOT
#define DIGEST_ENTRY(name) {TC_FFI_##name, TC_##name##_DIGESTLEN, TC_##name##_digest},
#include "digest_algorithms.inc"
#undef DIGEST_ENTRY
#undef DIGEST_ENABLED
    {0, 0, NULL},
};

static const hash_entry* hash_find(uint32_t algorithm)
{
  for (const hash_entry* entry = hashes; entry->digest; ++entry)
    if (entry->id == algorithm)
      return entry;
  return NULL;
}

size_t TC_FFI_CALL TC_FFI_digest_size(uint32_t algorithm)
{
  const hash_entry* entry = hash_find(algorithm);
  return entry ? entry->size : 0;
}

int32_t TC_FFI_CALL TC_FFI_digest(uint32_t algorithm, TC_FFI_bytes input, TC_FFI_buffer digest)
{
  const hash_entry* entry = hash_find(algorithm);
  if (!entry)
    return TC_FFI_UNSUPPORTED;
  if (!tc_internal_span_valid(input.data, input.length) || !digest.data ||
      !tc_internal_span_valid(digest.data, digest.capacity))
    return TC_FFI_ARGUMENT;
  if (digest.capacity < entry->size)
    return TC_FFI_LIMIT;
  return ffi_result(entry->digest(ffi_bytes(input), digest.data));
}
