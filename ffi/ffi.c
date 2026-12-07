/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/ec.h>
#include <tiny_crypto/hash.h>
#include "internal.h"

typedef struct {
  uint32_t id;
  size_t size;
  TC_status (*digest)(TC_bytes input, uint8_t* output);
} hash_entry;

static const hash_entry hashes[] = {
#if TC_SHA1_PUBLIC_ONESHOT
    {TC_FFI_SHA1, TC_SHA1_DIGESTLEN, TC_SHA1_digest},
#endif
#if TC_SHA224_PUBLIC_ONESHOT
    {TC_FFI_SHA224, TC_SHA224_DIGESTLEN, TC_SHA224_digest},
#endif
#if TC_SHA256_PUBLIC_ONESHOT
    {TC_FFI_SHA256, TC_SHA256_DIGESTLEN, TC_SHA256_digest},
#endif
#if TC_SHA384_PUBLIC_ONESHOT
    {TC_FFI_SHA384, TC_SHA384_DIGESTLEN, TC_SHA384_digest},
#endif
#if TC_SHA512_PUBLIC_ONESHOT
    {TC_FFI_SHA512, TC_SHA512_DIGESTLEN, TC_SHA512_digest},
#endif
    {0, 0, NULL},
};

static const hash_entry* hash_find(uint32_t algorithm)
{
  for (const hash_entry* entry = hashes; entry->digest; ++entry)
    if (entry->id == algorithm)
      return entry;
  return NULL;
}

uint32_t TC_FFI_CALL TC_FFI_abi_version(void)
{
  return TC_FFI_ABI_VERSION;
}

uint32_t TC_FFI_CALL TC_FFI_workspace_layout_matches(size_t size, size_t capacity_offset)
{
  return size == sizeof(TC_FFI_workspace) &&
         capacity_offset == offsetof(TC_FFI_workspace, capacity);
}

size_t TC_FFI_CALL TC_FFI_digest_size(uint32_t algorithm)
{
  const hash_entry* entry = hash_find(algorithm);
  return entry ? entry->size : 0;
}

int32_t TC_FFI_CALL TC_FFI_digest(uint32_t algorithm, const uint8_t* input, size_t length,
                                  uint8_t* digest, size_t capacity)
{
  const hash_entry* entry = hash_find(algorithm);
  if (!entry)
    return TC_FFI_UNSUPPORTED;
  if (!tc_internal_span_valid(input, length) || !digest ||
      !tc_internal_span_valid(digest, capacity))
    return TC_FFI_ARGUMENT;
  if (capacity < entry->size)
    return TC_FFI_LIMIT;
  return entry->digest((TC_bytes){input, length}, digest) == TC_OK ? TC_FFI_OK : TC_FFI_ERROR;
}

#if TC_EC_VERIFY_MASK
typedef struct {
  char pad;
  TC_ECDSA_workspace value;
} aligned_ecdsa_workspace;

static TC_EC_curve ec_curve(uint32_t curve)
{
  switch (curve) {
  case TC_FFI_P192:
    return TC_EC_P192;
  case TC_FFI_P256:
    return TC_EC_P256;
  case TC_FFI_P384:
    return TC_EC_P384;
  default:
    return TC_EC_UNKNOWN;
  }
}
#endif

size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_size(uint32_t curve)
{
#if TC_EC_VERIFY_MASK
  return TC_EC_operation_work(ec_curve(curve), TC_EC_OPERATION_VERIFY) ? sizeof(TC_ECDSA_workspace)
                                                                       : 0;
#else
  (void)curve;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_alignment(uint32_t curve)
{
#if TC_EC_VERIFY_MASK
  return TC_EC_operation_work(ec_curve(curve), TC_EC_OPERATION_VERIFY)
             ? offsetof(aligned_ecdsa_workspace, value)
             : 0;
#else
  (void)curve;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_ecdsa_verify(uint32_t curve, const uint8_t* public_key,
                                        size_t public_key_length, const uint8_t* digest,
                                        size_t digest_length, const uint8_t* signature,
                                        size_t signature_length, const TC_FFI_workspace* workspace)
{
#if TC_EC_VERIFY_MASK
  const TC_EC_curve selected = ec_curve(curve);
  const size_t alignment = offsetof(aligned_ecdsa_workspace, value);
  TC_work_budget work = {TC_EC_operation_work(selected, TC_EC_OPERATION_VERIFY)};
  if (!work.remaining)
    return TC_FFI_UNSUPPORTED;
  if (!workspace || !workspace->data || (uintptr_t)workspace->data % alignment || !public_key ||
      !digest || !digest_length || !signature ||
      !tc_internal_span_valid(workspace->data, workspace->capacity))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < sizeof(TC_ECDSA_workspace))
    return TC_FFI_LIMIT;
  const TC_bytes inputs[] = {{public_key, public_key_length},
                             {digest, digest_length},
                             {signature, signature_length},
                             {(const uint8_t*)workspace, sizeof *workspace}};
  const TC_bytes scratch = {workspace->data, sizeof(TC_ECDSA_workspace)};
  if (!tc_internal_writes_disjoint(&scratch, 1, inputs, sizeof inputs / sizeof *inputs))
    return TC_FFI_ARGUMENT;
  const TC_EC_result status =
      TC_ECDSA_verify_digest(selected, inputs[0], inputs[1], inputs[2], workspace->data, &work);
  switch (status) {
  case TC_EC_OK:
    return TC_FFI_OK;
  case TC_EC_INVALID:
    return TC_FFI_INVALID;
  case TC_EC_ARGUMENT:
    return TC_FFI_ARGUMENT;
  case TC_EC_UNSUPPORTED:
    return TC_FFI_UNSUPPORTED;
  case TC_EC_LIMIT:
    return TC_FFI_LIMIT;
  default:
    return TC_FFI_ERROR;
  }
#else
  (void)curve;
  (void)public_key;
  (void)public_key_length;
  (void)digest;
  (void)digest_length;
  (void)signature;
  (void)signature_length;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}
