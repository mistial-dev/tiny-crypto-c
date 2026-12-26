/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Run-time hash selection by TC_hash_algorithm over the shared hash core.
 * The context is a TC_hash_context, which holds any enabled SHA context. */
#ifndef TC_HASH_DISPATCH_INTERNAL_H_
#define TC_HASH_DISPATCH_INTERNAL_H_
#include <tiny_crypto/common.h>
#include "hash_info_internal.h"
#include "hash_core_internal.h"
#include "internal.h"
#if TC_HAS_SHAKE256_DIGEST
#include "keccak_internal.h"
#endif

/* SHAKE256 with a 512-bit output, a CMS content digest of Ed448 (RFC 8419
 * section 2.3) and ML-DSA (RFC 9882 section 3.3). Only the CMS readers produce this value. It stays outside
 * TC_hash_algorithm, so no signature or KDF API accepts it. */
#define TC_HASH_SHAKE256_512 ((TC_hash_algorithm)(TC_HASH_SHA512 + 1))
enum { TC_HASH_SHAKE256_512_BYTES = 64 };

#define TC_HASH_DISPATCH_ENABLED                                                                   \
  (TC_ENABLE_SHA1 || TC_ENABLE_SHA224 || TC_ENABLE_SHA256 || TC_ENABLE_SHA384 ||                   \
   TC_ENABLE_SHA512 || TC_HAS_SHAKE256_DIGEST)

/* 1 when algorithm is SHAKE256 and this build hashes it. */
static inline int tc_hash_is_shake(TC_hash_algorithm algorithm)
{
  return TC_HAS_SHAKE256_DIGEST && algorithm == TC_HASH_SHAKE256_512;
}

#if TC_HASH_DISPATCH_ENABLED
#include <tiny_crypto/hash.h>

#if !(TC_ENABLE_SHA1 || TC_ENABLE_SHA224 || TC_ENABLE_SHA256 || TC_ENABLE_SHA384 ||                \
      TC_ENABLE_SHA512)
/* hash.h declares nothing without SHA. SHAKE256 is then the only digest. */
typedef union {
  uint8_t unused;
  TC_Keccak_state shake;
} TC_hash_context;

#if !TC_HASH_CORE_ENABLED
/* Without the hash core every lookup finds nothing. */
typedef struct tc_hash_algorithm_info tc_hash_algorithm_info;

static inline const tc_hash_algorithm_info* tc_hash_core_lookup(TC_hash_algorithm algorithm)
{
  (void)algorithm;
  return NULL;
}

static inline TC_status tc_hash_core_init(const tc_hash_algorithm_info* info, void* context)
{
  (void)info;
  (void)context;
  return TC_ERROR;
}

static inline TC_status tc_hash_core_update(const tc_hash_algorithm_info* info, void* context,
                                            const uint8_t* data, size_t length)
{
  (void)info;
  (void)context;
  (void)data;
  (void)length;
  return TC_ERROR;
}

static inline TC_status tc_hash_core_update_parts(const tc_hash_algorithm_info* info, void* context,
                                                  const TC_bytes* parts, size_t count)
{
  (void)info;
  (void)context;
  (void)parts;
  (void)count;
  return TC_ERROR;
}

static inline TC_status tc_hash_core_final(const tc_hash_algorithm_info* info, void* context,
                                           uint8_t* digest)
{
  (void)info;
  (void)context;
  (void)digest;
  return TC_ERROR;
}
#endif
#endif

#if TC_HAS_SHAKE256_DIGEST
/* The SHAKE256 operations on the sponge member of a context. */
static inline void tc_hash_shake_init(TC_hash_context* context)
{
  tc_keccak_init(&context->shake, TC_KECCAK_SHAKE256_RATE);
}

static inline void tc_hash_shake_final(TC_hash_context* context, uint8_t* digest)
{
  tc_keccak_finish(&context->shake, TC_KECCAK_DOMAIN_SHAKE);
  tc_keccak_squeeze(&context->shake, digest, TC_HASH_SHAKE256_512_BYTES);
}
#endif

static inline int tc_hash_available(TC_hash_algorithm algorithm)
{
  return tc_hash_is_shake(algorithm) || tc_hash_core_lookup(algorithm) != NULL;
}

/* Keep the algorithm fixed between init and final. Scratch and input/output
 * storage are disjoint. Callers wipe scratch when a stream is abandoned. */
static inline TC_status tc_hash_init(TC_hash_algorithm algorithm, TC_hash_context* context)
{
#if TC_HAS_SHAKE256_DIGEST
  if (tc_hash_is_shake(algorithm) && context != NULL) {
    tc_hash_shake_init(context);
    return TC_OK;
  }
#endif
  const tc_hash_algorithm_info* info = tc_hash_core_lookup(algorithm);
  return info != NULL && context != NULL ? tc_hash_core_init(info, context) : TC_ERROR;
}

static inline TC_status tc_hash_update(TC_hash_algorithm algorithm, TC_hash_context* context,
                                       TC_bytes bytes)
{
#if TC_HAS_SHAKE256_DIGEST
  if (tc_hash_is_shake(algorithm) && context != NULL) {
    tc_keccak_absorb(&context->shake, bytes.data, bytes.length);
    return TC_OK;
  }
#endif
  const tc_hash_algorithm_info* info = tc_hash_core_lookup(algorithm);
  return info != NULL && context != NULL
             ? tc_hash_core_update(info, context, bytes.data, bytes.length)
             : TC_ERROR;
}

static inline TC_status tc_hash_update_parts(TC_hash_algorithm algorithm, TC_hash_context* context,
                                             const TC_bytes* parts, size_t count)
{
#if TC_HAS_SHAKE256_DIGEST
  if (tc_hash_is_shake(algorithm) && context != NULL && (parts != NULL || !count)) {
    for (size_t i = 0; i < count; ++i)
      tc_keccak_absorb(&context->shake, parts[i].data, parts[i].length);
    return TC_OK;
  }
#endif
  const tc_hash_algorithm_info* info = tc_hash_core_lookup(algorithm);
  return info != NULL && context != NULL ? tc_hash_core_update_parts(info, context, parts, count)
                                         : TC_ERROR;
}

/* The whole context is wiped on success and failure. */
static inline TC_status tc_hash_final(TC_hash_algorithm algorithm, TC_hash_context* context,
                                      uint8_t* digest)
{
  const tc_hash_algorithm_info* info = tc_hash_core_lookup(algorithm);
  TC_status status =
      info != NULL && context != NULL ? tc_hash_core_final(info, context, digest) : TC_ERROR;
#if TC_HAS_SHAKE256_DIGEST
  if (tc_hash_is_shake(algorithm) && context != NULL && digest != NULL) {
    tc_hash_shake_final(context, digest);
    status = TC_OK;
  }
#endif
  if (context != NULL)
    TC_secure_zero(context, sizeof *context);
  return status;
}

/* Hash borrowed parts in order. Caller bounds count/lengths and validates ranges.
 * Context, digest and input storage are disjoint. Digest has the selected
 * hash's full output size. Digest is written only after all updates succeed. */
static inline TC_status tc_hash_digest_parts_with_scratch(TC_hash_algorithm algorithm,
                                                          const TC_bytes* parts, size_t count,
                                                          uint8_t* digest, void* scratch,
                                                          size_t scratch_bytes)
{
  const tc_hash_algorithm_info* info = tc_hash_core_lookup(algorithm);
  TC_status status;
#if TC_HAS_SHAKE256_DIGEST
  if (tc_hash_is_shake(algorithm) && scratch && digest && (parts || !count) &&
      scratch_bytes >= sizeof(TC_hash_context)) {
    tc_hash_shake_init(scratch);
    status = tc_hash_update_parts(algorithm, scratch, parts, count);
    tc_hash_shake_final(scratch, digest);
    TC_secure_zero(scratch, scratch_bytes);
    return status;
  }
#endif
  if (!scratch || !digest || (count && !parts) || !info)
    return TC_ERROR;
  status = tc_hash_core_init(info, scratch);
  if (status == TC_OK)
    status = tc_hash_core_update_parts(info, scratch, parts, count);
  if (status == TC_OK)
    status = tc_hash_core_final(info, scratch, digest);
  TC_secure_zero(scratch, scratch_bytes);
  return status;
}

static inline TC_status tc_hash_digest_parts(TC_hash_algorithm algorithm, const TC_bytes* parts,
                                             size_t count, uint8_t* digest,
                                             TC_hash_context* context)
{
  return tc_hash_digest_parts_with_scratch(algorithm, parts, count, digest, context,
                                           sizeof *context);
}

#else

/* Builds without SHA keep the dispatch interface so shared parsers compile.
 * Every operation reports TC_ERROR and the context is a placeholder. */
typedef union {
  uint8_t unused;
} TC_hash_context;

static inline int tc_hash_available(TC_hash_algorithm algorithm)
{
  (void)algorithm;
  return 0;
}

static inline TC_status tc_hash_init(TC_hash_algorithm algorithm, TC_hash_context* context)
{
  (void)algorithm;
  (void)context;
  return TC_ERROR;
}

static inline TC_status tc_hash_update(TC_hash_algorithm algorithm, TC_hash_context* context,
                                       TC_bytes bytes)
{
  (void)algorithm;
  (void)context;
  (void)bytes;
  return TC_ERROR;
}

static inline TC_status tc_hash_update_parts(TC_hash_algorithm algorithm, TC_hash_context* context,
                                             const TC_bytes* parts, size_t count)
{
  (void)algorithm;
  (void)context;
  (void)parts;
  (void)count;
  return TC_ERROR;
}

static inline TC_status tc_hash_final(TC_hash_algorithm algorithm, TC_hash_context* context,
                                      uint8_t* digest)
{
  (void)algorithm;
  (void)context;
  (void)digest;
  return TC_ERROR;
}

static inline TC_status tc_hash_digest_parts(TC_hash_algorithm algorithm, const TC_bytes* parts,
                                             size_t count, uint8_t* digest,
                                             TC_hash_context* context)
{
  (void)algorithm;
  (void)parts;
  (void)count;
  (void)digest;
  (void)context;
  return TC_ERROR;
}

#endif
#endif
