/* SPDX-FileCopyrightText: Mistial Dev */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include <tiny_crypto/blowfish.h>

#if TC_ENABLE_BLOWFISH
#include "block_cipher_internal.h"
#include "byte_order_internal.h"

enum { BLOCK_SIZE = 8, P_WORDS = 18 };
#if defined(__AVR__) && TC_AVR_PROGMEM
#include <avr/pgmspace.h>
#define TC_BLOWFISH_CONSTANT_STORAGE PROGMEM
#else
#define TC_BLOWFISH_CONSTANT_STORAGE
#endif
static const uint32_t initial_words[] TC_BLOWFISH_CONSTANT_STORAGE = {
#include "blowfish_pi.inc"
};

/* F from the paper: the four bytes of word, high first, index the four
 * S-boxes, combined by add, XOR, add modulo 2^32. */
static uint32_t round_function(const uint32_t* s, uint32_t word)
{
  return ((s[word >> 24] + s[256 + ((word >> 16) & 255u)]) ^ s[512 + ((word >> 8) & 255u)]) +
         s[768 + (word & 255u)];
}

/* Sixteen Feistel rounds and the final two subkeys. Decryption is encryption
 * with the subkeys P in reverse order. */
static void transform(const struct TC_Blowfish_ctx* ctx, uint32_t block[2], int decrypt)
{
  uint32_t left = block[0], right = block[1];
  const uint32_t* words = ctx->words;
  for (unsigned round = 0; round < 16; ++round) {
    left ^= words[decrypt ? 17 - round : round];
    const uint32_t next = right ^ round_function(words + P_WORDS, left);
    right = left;
    left = next;
  }
  block[0] = right ^ words[decrypt ? 0 : 17];
  block[1] = left ^ words[decrypt ? 1 : 16];
}

void TC_Blowfish_clear(struct TC_Blowfish_ctx* ctx)
{
  if (ctx)
    TC_secure_zero(ctx, sizeof *ctx);
}

TC_result TC_Blowfish_init(struct TC_Blowfish_ctx* ctx, TC_bytes key)
{
  if (!ctx || tc_internal_init_input_inside(ctx, sizeof *ctx, key.data, key.length))
    return TC_RESULT_ARGUMENT;
  TC_Blowfish_clear(ctx);
  if (key.length == 0 || key.length > 56 || !tc_internal_span_valid(key.data, key.length))
    return TC_RESULT_ARGUMENT;

#if defined(__AVR__) && TC_AVR_PROGMEM
  /* Read the constant schedule from flash without reserving a second RAM copy. */
  for (size_t i = 0; i < sizeof initial_words / sizeof *initial_words; ++i)
    ctx->words[i] = pgm_read_dword(&initial_words[i]);
#else
  memcpy(ctx->words, initial_words, sizeof ctx->words);
#endif
  /* XOR the key, repeated as often as needed, into the 18 subkeys. */
  size_t offset = 0;
  for (unsigned i = 0; i < P_WORDS; ++i) {
    uint32_t word = 0;
    for (unsigned byte = 0; byte < 4; ++byte) {
      word = (word << 8) | key.data[offset];
      if (++offset == key.length)
        offset = 0;
    }
    ctx->words[i] ^= word;
  }
  /* The evolving schedule encrypts the previous result for each pair. */
  uint32_t block[2] = {0, 0};
  for (size_t i = 0; i < sizeof initial_words / sizeof *initial_words; i += 2) {
    transform(ctx, block, 0);
    ctx->words[i] = block[0];
    ctx->words[i + 1] = block[1];
  }
  TC_secure_zero(block, sizeof block);
  ctx->active = 1;
  return TC_OK;
}

static void crypt(const struct TC_Blowfish_ctx* ctx, uint8_t* bytes, int decrypt)
{
  uint32_t block[2] = {tc_internal_load_be32(bytes), tc_internal_load_be32(bytes + 4)};
  transform(ctx, block, decrypt);
  tc_internal_store_be32(bytes, block[0]);
  tc_internal_store_be32(bytes + 4, block[1]);
  TC_secure_zero(block, sizeof block);
}

static TC_result block_mode(const struct TC_Blowfish_ctx* ctx, TC_buffer block, int decrypt)
{
  if (block.capacity != BLOCK_SIZE ||
      !tc_block_mode_args(ctx, sizeof *ctx, block.data, block.capacity, BLOCK_SIZE) ||
      ctx->active != 1)
    return TC_RESULT_ARGUMENT;
  crypt(ctx, block.data, decrypt);
  return TC_OK;
}

TC_result TC_Blowfish_encrypt(const struct TC_Blowfish_ctx* ctx, TC_buffer block)
{
  return block_mode(ctx, block, 0);
}

TC_result TC_Blowfish_decrypt(const struct TC_Blowfish_ctx* ctx, TC_buffer block)
{
  return block_mode(ctx, block, 1);
}

static TC_status decipher(const void* ctx, uint8_t* block)
{
  crypt(ctx, block, 1);
  return TC_OK;
}

TC_result TC_Blowfish_CBC_decrypt(const struct TC_Blowfish_ctx* ctx, TC_buffer iv, TC_buffer data)
{
  if (iv.capacity != BLOCK_SIZE ||
      !tc_block_mode_args(ctx, sizeof *ctx, iv.data, iv.capacity, BLOCK_SIZE) ||
      !tc_block_mode_args(ctx, sizeof *ctx, data.data, data.capacity, BLOCK_SIZE) ||
      !tc_internal_ranges_disjoint(iv.data, iv.capacity, data.data, data.capacity) ||
      ctx->active != 1)
    return TC_RESULT_ARGUMENT;
  const tc_block_cipher cipher = {BLOCK_SIZE, ctx, NULL, decipher};
  return tc_block_cbc_decrypt(&cipher, iv.data, data.data, data.capacity);
}
#endif
