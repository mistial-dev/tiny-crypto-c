/* SPDX-FileCopyrightText: Mistial Dev */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include <tiny_crypto/lrp.h>

#if TC_ENABLE_LRP
#include "aes_internal.h"
#include "byte_order_internal.h"
#include "mac_core_internal.h"

enum { BLOCK_SIZE = 16, AES128_SCHEDULE_SIZE = 176, AES128_ROUNDS = 10 };

/* One AES-128 block in place under a key used for this block only. */
static TC_result aes_block(const uint8_t* key, uint8_t* block, int decrypt)
{
  uint8_t schedule[AES128_SCHEDULE_SIZE];
  TC_result status = tc_aes_expand_variable(schedule, (TC_bytes){key, BLOCK_SIZE});
  if (status == TC_OK)
    status = decrypt ? tc_aes_inverse_rounds((state_t*)block, schedule, AES128_ROUNDS)
                     : tc_aes_cipher_rounds((state_t*)block, schedule, AES128_ROUNDS);
  TC_secure_zero(schedule, sizeof schedule);
  return status;
}

/* AES-128 of the constant block fill..fill, the step AN12304 algorithms 1 to 3
 * build on. block may alias key and changes only on success. */
static TC_result derive(const uint8_t* key, uint8_t fill, uint8_t block[BLOCK_SIZE])
{
  uint8_t value[BLOCK_SIZE];
  memset(value, fill, sizeof value);
  const TC_result status = aes_block(key, value, 0);
  if (status == TC_OK)
    memcpy(block, value, sizeof value);
  TC_secure_zero(value, sizeof value);
  return status;
}

void TC_LRP_clear(struct TC_LRP_ctx* ctx)
{
  if (ctx)
    TC_secure_zero(ctx, sizeof *ctx);
}

TC_result TC_LRP_init(struct TC_LRP_ctx* ctx, TC_bytes key, unsigned updated_key)
{
  if (!ctx || tc_internal_init_input_inside(ctx, sizeof *ctx, key.data, key.length))
    return TC_RESULT_ARGUMENT;
  TC_LRP_clear(ctx);
  if (key.length != BLOCK_SIZE || !tc_internal_span_valid(key.data, key.length) || updated_key >= 4)
    return TC_RESULT_ARGUMENT;

  /* AN12304 algorithms 1 and 2 share the 55-chain, with different seeds. */
  uint8_t seed[BLOCK_SIZE];
  TC_result status = derive(key.data, 0x55, seed);
  for (unsigned i = 0; i < 16 && status == TC_OK; ++i) {
    status = derive(seed, 0xaa, ctx->plaintexts[i]);
    if (status == TC_OK && i != 15)
      status = derive(seed, 0x55, seed);
  }
  if (status == TC_OK)
    status = derive(key.data, 0xaa, seed);
  for (unsigned i = 0; i < updated_key && status == TC_OK; ++i)
    status = derive(seed, 0x55, seed);
  if (status == TC_OK)
    status = derive(seed, 0xaa, ctx->updated_key);
  TC_secure_zero(seed, sizeof seed);
  if (status == TC_OK)
    ctx->active = 1;
  else
    TC_LRP_clear(ctx);
  return status;
}

/* CMAC can feed secret nibbles into evaluation. Read every row in order. */
static void select_plaintext(const struct TC_LRP_ctx* ctx, unsigned index, uint8_t* block)
{
  memset(block, 0, BLOCK_SIZE);
  for (unsigned row = 0; row < 16; ++row) {
    const uint32_t difference = row ^ index;
    const uint8_t mask = (uint8_t)((difference - 1u) >> 8);
    const volatile uint8_t* entry = ctx->plaintexts[row];
    for (unsigned byte = 0; byte < BLOCK_SIZE; ++byte)
      block[byte] |= entry[byte] & mask;
  }
}

/* Algorithm 3: each nibble selects the plaintext that becomes the next key. */
static TC_result evaluate(const struct TC_LRP_ctx* ctx, const uint8_t* input, size_t nibbles,
                          int finalize, uint8_t* output)
{
  uint8_t key[BLOCK_SIZE];
  uint8_t block[BLOCK_SIZE];
  memcpy(key, ctx->updated_key, sizeof key);
  TC_result status = TC_OK;
  for (size_t i = 0; i < nibbles && status == TC_OK; ++i) {
    const unsigned index = (input[i / 2] >> (i % 2 == 0 ? 4 : 0)) & 15u;
    select_plaintext(ctx, index, block);
    status = aes_block(key, block, 0);
    memcpy(key, block, sizeof key);
  }
  if (status == TC_OK && finalize)
    status = derive(key, 0, key);
  if (status == TC_OK)
    memcpy(output, key, sizeof key);
  TC_secure_zero(block, sizeof block);
  TC_secure_zero(key, sizeof key);
  return status;
}

/* A live context and a usable span outside it, a multiple of multiple bytes. */
static int args(const struct TC_LRP_ctx* ctx, const void* span, size_t length, size_t multiple)
{
  return tc_block_mode_args(ctx, sizeof *ctx, span, length, multiple) && ctx->active == 1;
}

TC_result TC_LRP_eval(const struct TC_LRP_ctx* ctx, TC_bytes input, size_t nibbles, int finalize,
                      TC_buffer output)
{
  if (nibbles > 32 || input.length != (nibbles + 1) / 2 || output.capacity != BLOCK_SIZE ||
      (finalize != 0 && finalize != 1) || !args(ctx, input.data, input.length, 1) ||
      !args(ctx, output.data, output.capacity, BLOCK_SIZE) ||
      !tc_internal_ranges_disjoint(input.data, input.length, output.data, output.capacity))
    return TC_RESULT_ARGUMENT;
  return evaluate(ctx, input.data, nibbles, finalize, output.data);
}

TC_result TC_LRP_LRICB_crypt(const struct TC_LRP_ctx* ctx, uint32_t counter, int decrypt,
                             TC_buffer payload)
{
  if ((decrypt != 0 && decrypt != 1) || !args(ctx, payload.data, payload.capacity, BLOCK_SIZE))
    return TC_RESULT_ARGUMENT;
  const size_t blocks = payload.capacity / BLOCK_SIZE;
  if (blocks && blocks - 1 > UINT32_MAX - counter)
    return TC_RESULT_LIMIT;

  uint8_t key[BLOCK_SIZE];
  TC_result status = TC_OK;
  for (size_t i = 0; i < blocks && status == TC_OK; ++i) {
    uint8_t input[4];
    tc_internal_store_be32(input, counter + (uint32_t)i);
    status = evaluate(ctx, input, 8, 1, key);
    if (status == TC_OK)
      status = aes_block(key, payload.data + i * BLOCK_SIZE, decrypt);
  }
  TC_secure_zero(key, sizeof key);
  if (status != TC_OK)
    TC_secure_zero(payload.data, payload.capacity);
  return status;
}

static TC_status mac_block(const void* key, uint8_t* block)
{
  return evaluate(key, block, 32, 1, block);
}

TC_result TC_LRP_CMAC(const struct TC_LRP_ctx* ctx, TC_bytes message, TC_buffer output)
{
  if (output.capacity != BLOCK_SIZE || !args(ctx, message.data, message.length, 1) ||
      !args(ctx, output.data, output.capacity, BLOCK_SIZE) ||
      !tc_internal_ranges_disjoint(message.data, message.length, output.data, output.capacity))
    return TC_RESULT_ARGUMENT;
  const tc_block_cipher cipher = {BLOCK_SIZE, ctx, mac_block, NULL};
  return tc_mac_cmac_oneshot(&cipher, TC_CMAC_RB_128, message, output, 0);
}
#endif
