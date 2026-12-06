/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * RSA workspace and work sizing, and the storage and key checks that every
 * public entry runs once. */
#include <tiny_crypto/rsa.h>
#if TC_ENABLE_RSA
#define TC_MP_WORD_BITS TC_RSA_WORD_BITS
#include "rsa_internal.h"
#if TC_RSA_ENABLE_USE
#include "rsa_padding_internal.h"
#endif

int TC_RSA_modulus_supported(size_t bits)
{
  return tc_rsa_supported_bits(bits);
}

size_t TC_RSA_workspace_words(TC_RSA_operation operation, size_t bits)
{
  if (!tc_rsa_supported_bits(bits))
    return 0;
  switch (operation) {
  case TC_RSA_OPERATION_VERIFY:
    return TC_RSA_VERIFY_MASK & tc_rsa_modulus_mask(bits / 8) ? TC_RSA_VERIFY_WORKSPACE_WORDS(bits)
                                                              : 0;
  case TC_RSA_OPERATION_ENCRYPT:
    return TC_RSA_ENABLE_USE ? TC_RSA_ENCRYPT_WORKSPACE_WORDS(bits) : 0;
  case TC_RSA_OPERATION_RAW_PUBLIC:
    return TC_RSA_RAW_PUBLIC_MASK & tc_rsa_modulus_mask(bits / 8)
               ? TC_RSA_RAW_PUBLIC_WORKSPACE_WORDS(bits)
               : 0;
  case TC_RSA_OPERATION_VALIDATE:
    return (TC_RSA_VALIDATE_KEY_MASK & tc_rsa_modulus_mask(bits / 8))
               ? TC_RSA_VALIDATE_WORKSPACE_WORDS(bits)
               : 0;
  case TC_RSA_OPERATION_CRT:
    return (TC_RSA_CRT_MASK & tc_rsa_modulus_mask(bits / 8)) ? TC_RSA_CRT_WORKSPACE_WORDS(bits) : 0;
  case TC_RSA_OPERATION_SIGN:
    return (TC_RSA_SIGN_MASK & tc_rsa_modulus_mask(bits / 8)) ? TC_RSA_SIGN_WORKSPACE_WORDS(bits)
                                                              : 0;
  case TC_RSA_OPERATION_DECRYPT:
    return TC_RSA_ENABLE_USE ? TC_RSA_DECRYPT_WORKSPACE_WORDS(bits) : 0;
  case TC_RSA_OPERATION_RAW_PRIVATE:
    return TC_RSA_RAW_PRIVATE_MASK & tc_rsa_modulus_mask(bits / 8)
               ? TC_RSA_RAW_PRIVATE_WORKSPACE_WORDS(bits)
               : 0;
  case TC_RSA_OPERATION_KEYGEN:
    if (TC_RSA_GENERATE_MASK & tc_rsa_modulus_mask(bits / 8))
      return TC_RSA_KEYGEN_WORKSPACE_WORDS(bits);
    return 0;
  }
  return 0;
}

#if TC_RSA_ENABLE_USE
static uint32_t tc_rsa_work_value(TC_RSA_result result, size_t cost)
{
  if (result != TC_RSA_OK)
    return 0;
#if SIZE_MAX > UINT32_MAX
  if (cost > UINT32_MAX)
    return 0;
#endif
  return (uint32_t)cost;
}

uint32_t TC_RSA_encode_pss_work(const TC_RSA_pss_options* options, size_t modulus_bytes)
{
  size_t cost = 0;
  if (!options || !tc_rsa_supported_modulus_size(modulus_bytes))
    return 0;
  /* Sequence the cost call before reading cost: argument order is unspecified. */
  const TC_RSA_result result = tc_rsa_pss_cost(modulus_bytes, modulus_bytes * 8 - 1, options->hash,
                                               options->mgf_hash, options->salt_length, &cost);
  return tc_rsa_work_value(result, cost);
}

uint32_t TC_RSA_oaep_work(const TC_RSA_oaep_options* options, size_t modulus_bytes)
{
  size_t cost = 0;
  if (!options || !tc_rsa_supported_modulus_size(modulus_bytes))
    return 0;
  const TC_RSA_result result = tc_rsa_oaep_cost(modulus_bytes, options->hash, options->mgf_hash,
                                                options->label.length, &cost);
  return tc_rsa_work_value(result, cost);
}

#endif

#if TC_RSA_PUBLIC_EXP_MASK
uint32_t TC_RSA_public_work(const TC_RSA_public_key* key)
{
  if (tc_rsa_public_key_check(key) != TC_RSA_OK)
    return 0;
  if (!(TC_RSA_PUBLIC_EXP_MASK & tc_rsa_modulus_mask(key->modulus.length)))
    return 0;
  return tc_rsa_public_cost(key->modulus.length, key->exponent.length, 0);
}

#endif

#if TC_RSA_PRIVATE_EXP_MASK
uint32_t TC_RSA_private_work(const TC_RSA_private_key* key, size_t attempts)
{
  if (!key || !attempts || tc_rsa_public_key_check(&key->public_key) != TC_RSA_OK)
    return 0;
  const size_t length = key->public_key.modulus.length;
  const unsigned widths = key->crt ? TC_RSA_CRT_PRIVATE_MASK : TC_RSA_FULL_PRIVATE_MASK;
  if (!(widths & tc_rsa_modulus_mask(length)))
    return 0;
  const uint32_t base =
      tc_rsa_private_base_cost(length, key->public_key.exponent.length, key->crt != NULL);
  const uint32_t attempt = tc_rsa_blinding_cost(length);
  if (attempts > (UINT32_MAX - base) / attempt)
    return 0;
  return base + (uint32_t)attempts * attempt;
}

#endif

#if TC_RSA_ENABLE_USE || TC_RSA_SIGN_V15_MASK || TC_RSA_KEY_INSPECTION_MASK
/* Narrow a factor or CRT value to the half-modulus width by dropping its
 * leading octets, which must all be zero. Returns 0 for an empty field, one
 * longer than the modulus, or a value wider than length / 2 octets. The
 * number of octets read depends only on the public lengths. */
static int tc_rsa_half_width_field(TC_bytes* field, size_t length)
{
  const size_t prime_length = length / 2;
  if (!field->length || field->length > length)
    return 0;
  const size_t prefix = field->length > prime_length ? field->length - prime_length : 0;
  uint8_t nonzero = 0;
  for (size_t i = 0; i < prefix; ++i)
    nonzero |= field->data[i];
  if (nonzero)
    return 0;
  field->data += prefix;
  field->length -= prefix;
  return 1;
}

TC_RSA_result tc_rsa_private_view_init(const TC_RSA_private_key* key, const TC_RSA_crt* crt,
                                       tc_rsa_private_view* view)
{
  const TC_RSA_result status = tc_rsa_public_key_check(&key->public_key);
  if (status != TC_RSA_OK)
    return status;
  const size_t length = key->public_key.modulus.length;
  tc_rsa_private_view checked = {&key->public_key, key->d,    key->p,    key->q,
                                 crt != NULL,      {NULL, 0}, {NULL, 0}, {NULL, 0}};
  if (!checked.d.length || checked.d.length > length)
    return TC_RSA_INVALID;
  /* FIPS 186-5 A.1.3: each prime has half the modulus length. */
  if (!tc_rsa_half_width_field(&checked.p, length) || !tc_rsa_half_width_field(&checked.q, length))
    return TC_RSA_INVALID;
  if (crt) {
    /* RFC 8017 section 3.2: dP, dQ and qInv are residues modulo p - 1, q - 1
     * and p, so each fits half the modulus. */
    checked.dp = crt->dp;
    checked.dq = crt->dq;
    checked.q_inverse = crt->q_inverse;
    if (!tc_rsa_half_width_field(&checked.dp, length) ||
        !tc_rsa_half_width_field(&checked.dq, length) ||
        !tc_rsa_half_width_field(&checked.q_inverse, length))
      return TC_RSA_INVALID;
  }
  *view = checked;
  return TC_RSA_OK;
}

#endif

#if TC_RSA_PUBLIC_EXP_MASK || TC_RSA_PRIVATE_EXP_MASK || TC_RSA_ENCODE_V15_MASK ||                 \
    TC_RSA_KEY_INSPECTION_MASK
static void tc_rsa_storage_fail(tc_rsa_storage* storage)
{
  tc_pki_storage_plan_fail(&storage->plan, TC_TLV_ARGUMENT);
}

void tc_rsa_storage_workspace(tc_rsa_storage* storage, const TC_RSA_workspace* workspace)
{
  if (!workspace || (uintptr_t)workspace->words % sizeof(TC_RSA_word)) {
    tc_rsa_storage_fail(storage);
    return;
  }
  TC_PKI_PLAN_WRITE(&storage->plan, workspace->words, workspace->capacity);
}

void tc_rsa_storage_begin_without_workspace(tc_rsa_storage* storage)
{
  storage->workspace = NULL;
  tc_pki_storage_plan_begin(&storage->plan, storage->writes, TC_RSA_STORAGE_WRITES, SIZE_MAX);
}

void tc_rsa_storage_begin(tc_rsa_storage* storage, const TC_RSA_workspace* workspace)
{
  tc_rsa_storage_begin_without_workspace(storage);
  storage->workspace = workspace;
  tc_rsa_storage_workspace(storage, workspace);
}

/* A NULL object fails in the plan because its size is nonzero. */
void tc_rsa_storage_write(tc_rsa_storage* storage, const void* data, size_t size)
{
  tc_pki_storage_plan_write(&storage->plan, data, 1, size);
}

void tc_rsa_storage_output(tc_rsa_storage* storage, TC_buffer output)
{
  if (!output.data)
    tc_rsa_storage_fail(storage);
  tc_pki_storage_plan_write(&storage->plan, output.data, output.capacity, 1);
}

void tc_rsa_storage_seal(tc_rsa_storage* storage)
{
  tc_pki_storage_plan_seal(&storage->plan);
  /* begin failed the plan for a NULL workspace, so NULL here means none. */
  if (storage->workspace)
    tc_rsa_storage_input(storage, storage->workspace, sizeof *storage->workspace);
}

void tc_rsa_storage_input(tc_rsa_storage* storage, const void* data, size_t size)
{
  tc_pki_storage_plan_input(&storage->plan, data, 1, size);
}

void tc_rsa_storage_span(tc_rsa_storage* storage, TC_bytes span)
{
  tc_pki_storage_plan_input_span(&storage->plan, span);
}

void tc_rsa_storage_required(tc_rsa_storage* storage, TC_bytes span)
{
  if (!span.data)
    tc_rsa_storage_fail(storage);
  tc_rsa_storage_span(storage, span);
}

void tc_rsa_storage_public_key(tc_rsa_storage* storage, const TC_RSA_public_key* key)
{
  tc_rsa_storage_input(storage, key, sizeof *key);
  if (!key)
    return;
  tc_rsa_storage_required(storage, key->modulus);
  tc_rsa_storage_required(storage, key->exponent);
}

#if TC_RSA_ENABLE_USE || TC_RSA_SIGN_V15_MASK || TC_RSA_KEY_INSPECTION_MASK
void tc_rsa_storage_private_key(tc_rsa_storage* storage, const TC_RSA_private_key* key)
{
  tc_rsa_storage_input(storage, key, sizeof *key);
  if (!key)
    return;
  tc_rsa_storage_required(storage, key->public_key.modulus);
  tc_rsa_storage_required(storage, key->public_key.exponent);
  tc_rsa_storage_required(storage, key->d);
  tc_rsa_storage_required(storage, key->p);
  tc_rsa_storage_required(storage, key->q);
}

#endif

#if TC_RSA_CRT_PRIVATE_MASK || TC_RSA_VALIDATE_CRT_MASK
void tc_rsa_storage_crt(tc_rsa_storage* storage, const TC_RSA_crt* crt)
{
  tc_rsa_storage_input(storage, crt, sizeof *crt);
  if (!crt)
    return;
  tc_rsa_storage_required(storage, crt->dp);
  tc_rsa_storage_required(storage, crt->dq);
  tc_rsa_storage_required(storage, crt->q_inverse);
}

#endif

TC_RSA_result tc_rsa_storage_finish(const tc_rsa_storage* storage)
{
  return tc_pki_storage_plan_finish(&storage->plan, NULL) == TC_TLV_OK ? TC_RSA_OK
                                                                       : TC_RSA_ARGUMENT;
}

#endif

#if TC_RSA_ENABLE_USE
/* Work charged by tc_rsa_mgf1_xor for a mask of length bytes: the mask bytes,
 * plus the seed, the 4-byte counter and one hash invocation per block. An
 * empty mask costs nothing. Returns LIMIT when the counter would exceed 32
 * bits or the cost exceeds SIZE_MAX. */
TC_RSA_result tc_rsa_mgf1_cost(TC_hash_algorithm hash, size_t seed_length, size_t length,
                               size_t* cost)
{
  tc_hash_info info;
  if (!tc_hash_info_get(hash, &info) || !tc_hash_available(hash))
    return TC_RSA_UNSUPPORTED;
  const size_t blocks = length / info.digest_length + (length % info.digest_length != 0);
  *cost = 0;
  if (!blocks)
    return TC_RSA_OK;
#if SIZE_MAX > UINT32_MAX
  if (blocks - 1 > UINT32_MAX)
    return TC_RSA_LIMIT;
#endif
  if (seed_length > SIZE_MAX - 5)
    return TC_RSA_LIMIT;
  const size_t per_block = seed_length + 5;
  if (blocks > (SIZE_MAX - length) / per_block)
    return TC_RSA_LIMIT;
  *cost = length + blocks * per_block;
  return TC_RSA_OK;
}

/* RFC 8017 B.2.1. XOR into an existing mask buffer. Seed, output, block,
 * workspace and work are disjoint. block holds the selected digest size.
 * Caller validates address ranges. Preflight failures leave output unchanged.
 * An unexpected hash failure may leave a partially masked buffer. */
TC_RSA_result tc_rsa_mgf1_xor(TC_hash_algorithm hash, TC_bytes seed, uint8_t* output, size_t length,
                              uint8_t* block, TC_hash_context* workspace, uint32_t* work)
{
  tc_hash_info info;
  size_t cost, blocks, offset = 0;
  if ((seed.length && !seed.data) || (length && !output) || !block || !workspace || !work)
    return TC_RSA_ARGUMENT;
  TC_RSA_result result = tc_rsa_mgf1_cost(hash, seed.length, length, &cost);
  if (result != TC_RSA_OK)
    return result;
  if (!cost)
    return TC_RSA_OK;
  if (cost > *work)
    return TC_RSA_LIMIT;
  *work -= (uint32_t)cost;             /* cost <= *work, checked above. */
  (void)tc_hash_info_get(hash, &info); /* tc_rsa_mgf1_cost accepted hash. */
  blocks = length / info.digest_length + (length % info.digest_length != 0);
  for (size_t i = 0; i < blocks; ++i) {
    uint32_t counter = (uint32_t)i;
    uint8_t encoded[4];
    tc_internal_store_be32(encoded, counter);
    TC_bytes parts[] = {seed, {encoded, sizeof encoded}};
    size_t take = length - offset;
    if (take > info.digest_length)
      take = info.digest_length;
    if (tc_hash_digest_parts(hash, parts, 2, block, workspace) != TC_OK) {
      TC_secure_zero(block, info.digest_length);
      return TC_RSA_ERROR;
    }
    tc_internal_xor(output + offset, block, take);
    offset += take;
  }
  TC_secure_zero(block, info.digest_length);
  return TC_RSA_OK;
}

/* Validate EMSA-PSS parameters (RFC 8017 section 9.1) and return the work
 * charged before MGF1: the encoded message, salt, digest and the fixed
 * 8-byte prefix plus one hash invocation. */
TC_RSA_result tc_rsa_pss_parameters(size_t length, size_t bits, TC_hash_algorithm hash,
                                    TC_hash_algorithm mgf_hash, size_t salt_length,
                                    tc_hash_info* info, size_t* cost)
{
  if (!tc_hash_info_get(hash, info) || !tc_hash_available(hash) || !tc_hash_available(mgf_hash))
    return TC_RSA_UNSUPPORTED;
  if (!bits || length != bits / 8 + (bits % 8 != 0) || length < info->digest_length + 2 ||
      salt_length > length - info->digest_length - 2)
    return TC_RSA_INVALID;
  if (salt_length > SIZE_MAX - info->digest_length - 9 ||
      length > SIZE_MAX - salt_length - info->digest_length - 9)
    return TC_RSA_LIMIT;
  *cost = length + salt_length + info->digest_length + 9;
  return TC_RSA_OK;
}

/* Total work of a successful tc_rsa_pss_encode or tc_rsa_pss_check. */
TC_RSA_result tc_rsa_pss_cost(size_t length, size_t bits, TC_hash_algorithm hash,
                              TC_hash_algorithm mgf_hash, size_t salt_length, size_t* cost)
{
  tc_hash_info info;
  size_t mask_cost;
  TC_RSA_result result =
      tc_rsa_pss_parameters(length, bits, hash, mgf_hash, salt_length, &info, cost);
  if (result != TC_RSA_OK)
    return result;
  result =
      tc_rsa_mgf1_cost(mgf_hash, info.digest_length, length - info.digest_length - 1, &mask_cost);
  if (result != TC_RSA_OK)
    return result;
  if (mask_cost > SIZE_MAX - *cost)
    return TC_RSA_LIMIT;
  *cost += mask_cost;
  return TC_RSA_OK;
}

/* Check PSS arguments and report the encode or verify cost without charging
 * it. info and cost are valid on OK. */
TC_RSA_result tc_rsa_pss_plan(size_t length, size_t bits, TC_hash_algorithm hash,
                              TC_hash_algorithm mgf_hash, size_t digest_length, size_t salt_length,
                              tc_hash_info* info, size_t* cost)
{
  TC_RSA_result result =
      tc_rsa_pss_parameters(length, bits, hash, mgf_hash, salt_length, info, cost);
  if (result != TC_RSA_UNSUPPORTED && digest_length != info->digest_length)
    return TC_RSA_ARGUMENT;
  return result;
}

TC_RSA_result tc_rsa_pss_prepare(size_t length, size_t bits, TC_hash_algorithm hash,
                                 TC_hash_algorithm mgf_hash, size_t digest_length,
                                 size_t salt_length, uint32_t* work, tc_hash_info* info)
{
  size_t cost;
  TC_RSA_result result =
      tc_rsa_pss_plan(length, bits, hash, mgf_hash, digest_length, salt_length, info, &cost);
  if (result != TC_RSA_OK)
    return result;
  if (cost > *work)
    return TC_RSA_LIMIT;
  *work -= (uint32_t)cost; /* cost <= *work, checked above. */
  return TC_RSA_OK;
}

static TC_status tc_rsa_pss_hash(TC_hash_algorithm hash, TC_bytes digest, TC_bytes salt,
                                 uint8_t* output, TC_hash_context* workspace)
{
  static const uint8_t zeros[8] = {0};
  TC_bytes parts[] = {{zeros, sizeof zeros}, digest, salt};
  return tc_hash_digest_parts(hash, parts, 3, output, workspace);
}

TC_RSA_result tc_rsa_pss_encode(const TC_RSA_pss_options* options, TC_buffer output, size_t bits,
                                TC_bytes digest, TC_bytes salt, tc_rsa_hash_scratch hashes,
                                uint32_t* work)
{
  uint8_t* const encoded = output.data;
  const size_t length = output.capacity;
  const TC_hash_algorithm hash = options->hash, mgf_hash = options->mgf_hash;
  uint8_t* const block = hashes.block;
  TC_hash_context* const workspace = hashes.context;
  tc_hash_info info;
  TC_bytes h;
  TC_RSA_result result;
  size_t db_length, padding;
  if (!encoded || !digest.data || (salt.length && !salt.data) || !block || !workspace || !work)
    return TC_RSA_ARGUMENT;
  result =
      tc_rsa_pss_prepare(length, bits, hash, mgf_hash, digest.length, salt.length, work, &info);
  if (result != TC_RSA_OK)
    return result;
  db_length = length - info.digest_length - 1;
  padding = db_length - salt.length - 1;
  if (tc_rsa_pss_hash(hash, digest, salt, encoded + db_length, workspace) != TC_OK)
    return TC_RSA_ERROR;
  memset(encoded, 0, padding);
  encoded[padding] = 1;
  if (salt.length)
    memcpy(encoded + padding + 1, salt.data, salt.length);
  h = (TC_bytes){encoded + db_length, info.digest_length};
  result = tc_rsa_mgf1_xor(mgf_hash, h, encoded, db_length, block, workspace, work);
  if (result != TC_RSA_OK)
    return result;
  encoded[0] &= (uint8_t)(0xffu >> ((8 - bits % 8) % 8));
  encoded[length - 1] = 0xbc;
  return TC_RSA_OK;
}

TC_RSA_result tc_rsa_pss_check(const TC_RSA_pss_options* options, TC_buffer message, size_t bits,
                               TC_bytes digest, tc_rsa_hash_scratch hashes, uint32_t* work)
{
  uint8_t* const encoded = message.data;
  const size_t length = message.capacity, salt_length = options->salt_length;
  const TC_hash_algorithm hash = options->hash, mgf_hash = options->mgf_hash;
  uint8_t* const block = hashes.block;
  TC_hash_context* const workspace = hashes.context;
  tc_hash_info info;
  TC_RSA_result result;
  size_t db_length, padding;
  unsigned difference = 0, unused;
  uint8_t allowed;
  TC_bytes h;
  if (!encoded || !digest.data || !block || !workspace || !work)
    return TC_RSA_ARGUMENT;
  result =
      tc_rsa_pss_prepare(length, bits, hash, mgf_hash, digest.length, salt_length, work, &info);
  if (result != TC_RSA_OK)
    return result;
  unused = (unsigned)((8 - bits % 8) % 8);
  allowed = (uint8_t)(0xffu >> unused);
  difference |= encoded[length - 1] ^ 0xbcu;
  difference |= encoded[0] & (uint8_t)~allowed;
  db_length = length - info.digest_length - 1;
  h = (TC_bytes){encoded + db_length, info.digest_length};
  result = tc_rsa_mgf1_xor(mgf_hash, h, encoded, db_length, block, workspace, work);
  if (result != TC_RSA_OK)
    return result;
  encoded[0] &= allowed;
  padding = db_length - salt_length - 1;
  for (size_t i = 0; i < padding; ++i)
    difference |= encoded[i];
  difference |= encoded[padding] ^ 1u;
  if (tc_rsa_pss_hash(hash, digest, (TC_bytes){encoded + padding + 1, salt_length}, block,
                      workspace) != TC_OK) {
    TC_secure_zero(block, info.digest_length);
    return TC_RSA_ERROR;
  }
  for (size_t i = 0; i < info.digest_length; ++i)
    difference |= block[i] ^ h.data[i];
  TC_secure_zero(block, info.digest_length);
  return difference ? TC_RSA_INVALID : TC_RSA_OK;
}

TC_RSA_result tc_rsa_oaep_parameters(size_t length, TC_hash_algorithm hash,
                                     TC_hash_algorithm mgf_hash, size_t label_length,
                                     tc_hash_info* info, size_t* cost)
{
  if (!tc_hash_info_get(hash, info) || !tc_hash_available(hash) || !tc_hash_available(mgf_hash))
    return TC_RSA_UNSUPPORTED;
  if (length < 2 * info->digest_length + 2)
    return TC_RSA_INVALID;
  if (length == SIZE_MAX || label_length > SIZE_MAX - length - 1)
    return TC_RSA_LIMIT;
  *cost = length + label_length + 1;
  return TC_RSA_OK;
}

TC_RSA_result tc_rsa_oaep_cost(size_t length, TC_hash_algorithm hash, TC_hash_algorithm mgf_hash,
                               size_t label_length, size_t* cost)
{
  tc_hash_info info;
  size_t db_mask = 0, seed_mask = 0;
  TC_RSA_result result = tc_rsa_oaep_parameters(length, hash, mgf_hash, label_length, &info, cost);
  if (result != TC_RSA_OK)
    return result;
  const size_t h = info.digest_length, db_length = length - h - 1;
  result = tc_rsa_mgf1_cost(mgf_hash, h, db_length, &db_mask);
  if (result == TC_RSA_OK)
    result = tc_rsa_mgf1_cost(mgf_hash, db_length, h, &seed_mask);
  if (result != TC_RSA_OK)
    return result;
  if (db_mask > SIZE_MAX - *cost || seed_mask > SIZE_MAX - *cost - db_mask)
    return TC_RSA_LIMIT;
  *cost += db_mask + seed_mask;
  return TC_RSA_OK;
}

TC_RSA_result tc_rsa_oaep_prepare(size_t length, TC_hash_algorithm hash, TC_hash_algorithm mgf_hash,
                                  TC_bytes label, uint32_t* work, tc_hash_info* info)
{
  size_t cost;
  TC_RSA_result result = tc_rsa_oaep_parameters(length, hash, mgf_hash, label.length, info, &cost);
  if (result != TC_RSA_OK)
    return result;
  if (cost > *work)
    return TC_RSA_LIMIT;
  *work -= (uint32_t)cost; /* cost <= *work, checked above. */
  return TC_RSA_OK;
}

TC_RSA_result tc_rsa_oaep_encode(const TC_RSA_oaep_options* options, TC_buffer output,
                                 TC_bytes message, TC_bytes seed, tc_rsa_hash_scratch hashes,
                                 uint32_t* work)
{
  uint8_t* const encoded = output.data;
  const size_t length = output.capacity;
  const TC_bytes label = options->label;
  const TC_hash_algorithm hash = options->hash, mgf_hash = options->mgf_hash;
  uint8_t* const block = hashes.block;
  TC_hash_context* const workspace = hashes.context;
  tc_hash_info info;
  if (!encoded || (label.length && !label.data) || (message.length && !message.data) ||
      !seed.data || !block || !workspace || !work)
    return TC_RSA_ARGUMENT;
  TC_RSA_result result = tc_rsa_oaep_prepare(length, hash, mgf_hash, label, work, &info);
  if (result != TC_RSA_OK)
    return result;
  const size_t h = info.digest_length, db_length = length - h - 1;
  if (seed.length != h)
    return TC_RSA_ARGUMENT;
  if (message.length > db_length - h - 1)
    return TC_RSA_INVALID;
  uint8_t* db = encoded + h + 1;
  if (tc_hash_digest_parts(hash, &label, 1, db, workspace) != TC_OK)
    return TC_RSA_ERROR;
  const size_t padding = db_length - h - message.length - 1;
  memset(db + h, 0, padding);
  db[h + padding] = 1;
  if (message.length)
    memcpy(db + h + padding + 1, message.data, message.length);
  encoded[0] = 0;
  memcpy(encoded + 1, seed.data, h);
  result =
      tc_rsa_mgf1_xor(mgf_hash, (TC_bytes){encoded + 1, h}, db, db_length, block, workspace, work);
  if (result != TC_RSA_OK)
    return result;
  return tc_rsa_mgf1_xor(mgf_hash, (TC_bytes){db, db_length}, encoded + 1, h, block, workspace,
                         work);
}

TC_RSA_result tc_rsa_oaep_decode(const TC_RSA_oaep_options* options, TC_buffer input,
                                 tc_rsa_hash_scratch hashes, uint32_t* work, TC_bytes* message)
{
  uint8_t* const encoded = input.data;
  const size_t length = input.capacity;
  const TC_bytes label = options->label;
  const TC_hash_algorithm hash = options->hash, mgf_hash = options->mgf_hash;
  uint8_t* const block = hashes.block;
  TC_hash_context* const workspace = hashes.context;
  tc_hash_info info;
  if (!encoded || (label.length && !label.data) || !block || !workspace || !work || !message)
    return TC_RSA_ARGUMENT;
  TC_RSA_result result = tc_rsa_oaep_prepare(length, hash, mgf_hash, label, work, &info);
  if (result != TC_RSA_OK)
    return result;
  const size_t h = info.digest_length, db_length = length - h - 1;
  uint8_t* db = encoded + h + 1;
  result =
      tc_rsa_mgf1_xor(mgf_hash, (TC_bytes){db, db_length}, encoded + 1, h, block, workspace, work);
  if (result != TC_RSA_OK)
    return result;
  result =
      tc_rsa_mgf1_xor(mgf_hash, (TC_bytes){encoded + 1, h}, db, db_length, block, workspace, work);
  if (result != TC_RSA_OK)
    return result;
  if (tc_hash_digest_parts(hash, &label, 1, block, workspace) != TC_OK)
    return TC_RSA_ERROR;
  unsigned difference = encoded[0];
  for (size_t i = 0; i < h; ++i)
    difference |= db[i] ^ block[i];
  TC_secure_zero(block, h);
  size_t start = 0;
  unsigned searching = 1;
  for (size_t i = h; i < db_length; ++i) {
    const unsigned zero = (unsigned)(((uint32_t)db[i] - 1u) >> 31);
    const unsigned one = (unsigned)(((uint32_t)(db[i] ^ 1u) - 1u) >> 31);
    const size_t take = (size_t)0 - (size_t)(searching & one);
    start = (start & ~take) | ((i + 1) & take);
    difference |= searching & ((zero | one) ^ 1u);
    searching &= one ^ 1u;
  }
  if (difference | searching)
    return TC_RSA_INVALID;
  *message = (TC_bytes){db + start, db_length - start};
  return TC_RSA_OK;
}
#endif
#endif
