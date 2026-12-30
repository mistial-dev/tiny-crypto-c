/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/hash.h>
#include <tiny_crypto/hkdf.h>
#include <tiny_crypto/pbkdf2.h>
#include <tiny_crypto/sskdf.h>
#include "internal.h"
#include "internal_ffi.h"

typedef struct {
  uint32_t algorithm;
  size_t size;
  TC_status (*extract)(TC_bytes, const TC_bytes*, size_t, uint8_t*);
  TC_status (*expand)(TC_bytes, TC_bytes, TC_buffer);
  TC_status (*derive)(TC_bytes, const TC_bytes*, size_t, TC_bytes, TC_buffer);
  TC_status (*password)(TC_bytes, TC_bytes, uint32_t, uint32_t, TC_buffer);
  TC_status (*single_step)(TC_bytes, const TC_bytes*, size_t, TC_buffer);
} kdf_entry;

/* The native profile may select each step independently of public hashing.
 * kdf_row.inc emits the row of one hash. */
#define KDF_SELECTED(selector, hash) selector(hash)
#define KDF_NAME_(prefix, hash, suffix) prefix##hash##suffix
#define KDF_NAME(prefix, hash, suffix) KDF_NAME_(prefix, hash, suffix)
static const kdf_entry algorithms[] = {
#define KDF_HASH SHA1
#include "kdf_row.inc"
#define KDF_HASH SHA224
#include "kdf_row.inc"
#define KDF_HASH SHA256
#include "kdf_row.inc"
#define KDF_HASH SHA384
#include "kdf_row.inc"
#define KDF_HASH SHA512
#include "kdf_row.inc"
    {0},
};

static const kdf_entry* find_kdf(uint32_t algorithm)
{
  const kdf_entry* entry = algorithms;
  while (entry->algorithm && entry->algorithm != algorithm)
    ++entry;
  return entry;
}

/* Both derivations number digest blocks from one using a 32-bit counter. */
static int valid_counter_output(const kdf_entry* entry, TC_buffer output, const TC_bytes inputs[2])
{
  const TC_bytes destination = {output.data, output.capacity};
  return output.capacity && (output.capacity - 1) / entry->size < UINT32_MAX &&
         tc_internal_writes_disjoint(&destination, 1, inputs, 2);
}

size_t TC_FFI_CALL TC_FFI_pbkdf2_size(uint32_t algorithm)
{
  const kdf_entry* entry = find_kdf(algorithm);
  return entry->password ? entry->size : 0;
}

int32_t TC_FFI_CALL TC_FFI_pbkdf2_derive_bounded(uint32_t algorithm, const uint8_t* password,
                                                 size_t password_length, const uint8_t* salt,
                                                 size_t salt_length, uint32_t iterations,
                                                 uint32_t max_hmac_calls, uint8_t* output,
                                                 size_t length)
{
  const kdf_entry* entry = find_kdf(algorithm);
  if (!entry->password)
    return TC_FFI_UNSUPPORTED;
  const TC_bytes inputs[] = {{password, password_length}, {salt, salt_length}};
  if (!iterations || !valid_counter_output(entry, (TC_buffer){output, length}, inputs))
    return TC_FFI_ARGUMENT;
  return ffi_result(entry->password(inputs[0], inputs[1], iterations, max_hmac_calls,
                                    (TC_buffer){output, length}));
}

/* The caller bounds count and validates the descriptor array before
 * reading it. Only descriptors are copied. The bytes stay caller-owned. */
static int read_parts(const TC_FFI_bytes* input, size_t count, TC_bytes* parts,
                      TC_bytes destination)
{
  for (size_t i = 0; i < count; ++i)
    parts[i] = ffi_bytes(input[i]);
  return tc_internal_writes_disjoint(&destination, 1, parts, count);
}

size_t TC_FFI_CALL TC_FFI_sskdf_size(uint32_t algorithm)
{
  const kdf_entry* entry = find_kdf(algorithm);
  return entry->single_step ? entry->size : 0;
}

int32_t TC_FFI_CALL TC_FFI_sskdf_derive(uint32_t algorithm, const uint8_t* z, size_t z_length,
                                        const uint8_t* info, size_t info_length, uint8_t* output,
                                        size_t length)
{
  const kdf_entry* entry = find_kdf(algorithm);
  if (!entry->single_step)
    return TC_FFI_UNSUPPORTED;
  const TC_bytes inputs[] = {{z, z_length}, {info, info_length}};
  if (!z_length || !valid_counter_output(entry, (TC_buffer){output, length}, inputs))
    return TC_FFI_ARGUMENT;
  return ffi_result(entry->single_step(inputs[0], &inputs[1], 1, (TC_buffer){output, length}));
}

int32_t TC_FFI_CALL TC_FFI_sskdf_derive_parts(uint32_t algorithm, const uint8_t* z, size_t z_length,
                                              const TC_FFI_bytes* info, size_t count,
                                              uint8_t* output, size_t length)
{
  const kdf_entry* entry = find_kdf(algorithm);
  if (!entry->single_step)
    return TC_FFI_UNSUPPORTED;
  if (count > TC_FFI_KDF_MAX_PARTS)
    return TC_FFI_LIMIT;
  TC_bytes parts[TC_FFI_KDF_MAX_PARTS];
  const TC_bytes inputs[] = {{z, z_length}, {(const uint8_t*)info, count * sizeof *info}};
  if (!z_length || !valid_counter_output(entry, (TC_buffer){output, length}, inputs) ||
      !read_parts(info, count, parts, (TC_bytes){output, length}))
    return TC_FFI_ARGUMENT;
  return ffi_result(entry->single_step(inputs[0], parts, count, (TC_buffer){output, length}));
}

size_t TC_FFI_CALL TC_FFI_hkdf_size(uint32_t algorithm, uint32_t operation)
{
  const kdf_entry* entry = find_kdf(algorithm);
  if ((operation == TC_FFI_HKDF_EXTRACT && entry->extract) ||
      (operation == TC_FFI_HKDF_EXPAND && entry->expand) ||
      (operation == TC_FFI_HKDF_DERIVE && entry->derive))
    return entry->size;
  return 0;
}

static int valid_output(const kdf_entry* entry, TC_buffer output, const TC_bytes* inputs,
                        size_t count)
{
  const TC_bytes destination = {output.data, output.capacity};
  return output.capacity && output.capacity <= 255 * entry->size &&
         tc_internal_writes_disjoint(&destination, 1, inputs, count);
}

int32_t TC_FFI_CALL TC_FFI_hkdf_expand(uint32_t algorithm, const uint8_t* prk, size_t prk_length,
                                       const uint8_t* info, size_t info_length, uint8_t* output,
                                       size_t length)
{
  const kdf_entry* entry = find_kdf(algorithm);
  if (!entry->expand)
    return TC_FFI_UNSUPPORTED;
  const TC_bytes input[] = {{prk, prk_length}, {info, info_length}};
  if (prk_length < entry->size || !valid_output(entry, (TC_buffer){output, length}, input, 2))
    return TC_FFI_ARGUMENT;
  return ffi_result(entry->expand(input[0], input[1], (TC_buffer){output, length}));
}

/* Convert only the descriptors. Keep the larger array off the contiguous
 * call path and check every borrowed region before writing output. */
static int32_t hkdf_input(const kdf_entry* entry, uint32_t operation, TC_bytes salt,
                          const TC_FFI_bytes* ikm, size_t count, TC_bytes info, TC_buffer output,
                          TC_bytes* parts)
{
  const int extract = operation == TC_FFI_HKDF_EXTRACT;
  if (extract ? !entry->extract : !entry->derive)
    return TC_FFI_UNSUPPORTED;
  if (count > TC_FFI_KDF_MAX_PARTS || (extract && output.capacity < entry->size))
    return TC_FFI_LIMIT;
  const size_t length = extract ? entry->size : output.capacity;
  const TC_bytes inputs[] = {salt, info, {(const uint8_t*)ikm, count * sizeof *ikm}};
  if (!valid_output(entry, (TC_buffer){output.data, length}, inputs, 3))
    return TC_FFI_ARGUMENT;
  if (!read_parts(ikm, count, parts, (TC_bytes){output.data, length}))
    return TC_FFI_ARGUMENT;
  if (extract)
    return ffi_result(entry->extract(salt, parts, count, output.data));
  return ffi_result(entry->derive(salt, parts, count, info, output));
}

int32_t TC_FFI_CALL TC_FFI_hkdf_extract(uint32_t algorithm, const uint8_t* salt, size_t salt_length,
                                        const uint8_t* ikm, size_t ikm_length, uint8_t* prk,
                                        size_t capacity)
{
  TC_bytes part;
  const TC_FFI_bytes input = {ikm, ikm_length};
  return hkdf_input(find_kdf(algorithm), TC_FFI_HKDF_EXTRACT, (TC_bytes){salt, salt_length}, &input,
                    1, (TC_bytes){0}, (TC_buffer){prk, capacity}, &part);
}

int32_t TC_FFI_CALL TC_FFI_hkdf_extract_parts(uint32_t algorithm, const uint8_t* salt,
                                              size_t salt_length, const TC_FFI_bytes* ikm,
                                              size_t count, uint8_t* prk, size_t capacity)
{
  TC_bytes parts[TC_FFI_KDF_MAX_PARTS];
  return hkdf_input(find_kdf(algorithm), TC_FFI_HKDF_EXTRACT, (TC_bytes){salt, salt_length}, ikm,
                    count, (TC_bytes){0}, (TC_buffer){prk, capacity}, parts);
}

int32_t TC_FFI_CALL TC_FFI_hkdf_derive(uint32_t algorithm, const uint8_t* salt, size_t salt_length,
                                       const uint8_t* ikm, size_t ikm_length, const uint8_t* info,
                                       size_t info_length, uint8_t* output, size_t length)
{
  TC_bytes part;
  const TC_FFI_bytes input = {ikm, ikm_length};
  return hkdf_input(find_kdf(algorithm), TC_FFI_HKDF_DERIVE, (TC_bytes){salt, salt_length}, &input,
                    1, (TC_bytes){info, info_length}, (TC_buffer){output, length}, &part);
}

int32_t TC_FFI_CALL TC_FFI_hkdf_derive_parts(uint32_t algorithm, const uint8_t* salt,
                                             size_t salt_length, const TC_FFI_bytes* ikm,
                                             size_t count, const uint8_t* info, size_t info_length,
                                             uint8_t* output, size_t length)
{
  TC_bytes parts[TC_FFI_KDF_MAX_PARTS];
  return hkdf_input(find_kdf(algorithm), TC_FFI_HKDF_DERIVE, (TC_bytes){salt, salt_length}, ikm,
                    count, (TC_bytes){info, info_length}, (TC_buffer){output, length}, parts);
}
