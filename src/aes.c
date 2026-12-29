/*
 * SPDX-FileCopyrightText: Mistial Dev
 * SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * AES block cipher (FIPS 197): S-box modes, key expansion, encryption and
 * decryption rounds, and dynamic-length keys. Modes live in aes_modes.c.
 */

/*****************************************************************************/
/* Includes:                                                                 */
/*****************************************************************************/
#include <string.h> /* memcpy, memset */
#include <tiny_crypto/aes.h>
#if TC_ENABLE_AES
#include "aes_internal.h"
#if TC_AES_HARDWARE_BLOCK || TC_AES_HARDWARE_DECRYPT_BLOCK
#include <tiny_crypto/crypto_hal.h>
#endif
#include "progmem_internal.h"

/* Fixed S-boxes stay in AVR flash. Runtime S-box mode keeps a writable SRAM
 * table and bypasses the flash reads. */

/*****************************************************************************/
/* Integer width note (MCU / AVR-oriented):                                  */
/*   Use size_t only for API buffer lengths that may exceed 255.             */
/*   Prefer uint8_t for block offsets (0..15), rounds, and similar counters. */
/*****************************************************************************/

/*****************************************************************************/
/* Defines:                                                                  */
/*****************************************************************************/
/* Number of columns in the AES state (constant for AES: 4). */
#define Nb 4

#if TC_AES_KEY_BITS == 256
#define Nk 8
#define Nr 14
#elif TC_AES_KEY_BITS == 192
#define Nk 6
#define Nr 12
#else
#define Nk 4
#define Nr 10
#endif

/*****************************************************************************/
/* Private variables:                                                        */
/*****************************************************************************/
/* The runtime S-box modes trade read-only table storage for a fixed RAM
 * table. The word-scanned variant holds four entries per word, entry i at
 * bits 8*(i%4) of word i/4. */
#if TC_AES_SBOX_RUNTIME_TABLES
static uint8_t sbox_ready;
#endif
#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME
static uint8_t sbox[256];
#elif TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME_WORDS
static uint32_t sbox[64];
#elif TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_FAST
static const uint8_t sbox[256] TC_FLASH_STORAGE = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};
#endif

#if TC_AES_NEED_INVERSE
#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME
static uint8_t rsbox[256];
#elif TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME_WORDS
static uint32_t rsbox[64];
#elif TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_FAST
static const uint8_t rsbox[256] TC_FLASH_STORAGE = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d};
#endif
#endif

/*****************************************************************************/
/* Private functions:                                                        */
/*****************************************************************************/
static uint8_t tc_aes_xtime(uint8_t x);
#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_CONSTANT_TIME || TC_AES_SBOX_RUNTIME_TABLES
static uint8_t tc_aes_sbox_multiply(uint8_t a, uint8_t b)
{
  uint8_t result = 0;
  unsigned i;

  for (i = 0; i < 8; ++i) {
    result ^= (uint8_t)(0u - (uint8_t)(b & 1u)) & a;
    a = (uint8_t)((uint8_t)(a << 1) ^ (0x1bu & (uint8_t)(0u - (uint8_t)(a >> 7))));
    b >>= 1;
  }

  return result;
}

static uint8_t tc_aes_sbox_inverse(uint8_t value)
{
#if TC_RESOURCE_PROFILE != TC_RESOURCE_MICRO && !defined(__AVR__)
  /* Addition chain for x^254 in GF(2^8): 7 squarings + 4 multiplies (maps 0 -> 0). */
  const uint8_t x2 = tc_aes_sbox_multiply(value, value);
  const uint8_t x3 = tc_aes_sbox_multiply(x2, value);
  const uint8_t x6 = tc_aes_sbox_multiply(x3, x3);
  const uint8_t x12 = tc_aes_sbox_multiply(x6, x6);
  const uint8_t x15 = tc_aes_sbox_multiply(x12, x3);
  const uint8_t x30 = tc_aes_sbox_multiply(x15, x15);
  const uint8_t x60 = tc_aes_sbox_multiply(x30, x30);
  const uint8_t x120 = tc_aes_sbox_multiply(x60, x60);
  const uint8_t x240 = tc_aes_sbox_multiply(x120, x120);
  const uint8_t x252 = tc_aes_sbox_multiply(x240, x12);
  return tc_aes_sbox_multiply(x252, x2);
#else
  uint8_t result = 1;
  uint8_t factor = value;
  unsigned exponent = 254;
  while (exponent != 0) {
    if (exponent & 1u)
      result = tc_aes_sbox_multiply(result, factor);
    factor = tc_aes_sbox_multiply(factor, factor);
    exponent >>= 1;
  }
  return result;
#endif
}

static uint8_t tc_aes_sbox_rotate_left(uint8_t value, unsigned count)
{
  return (uint8_t)((value << count) | (value >> (8u - count)));
}

#endif

#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_PACKED
/* The same field algebra over four bytes at once, one in each lane of a
 * 32-bit word. Lane masks keep every carry and shift inside its byte. */
#define TC_AES_LANES(byte) ((uint32_t)(byte) * UINT32_C(0x01010101))

static uint32_t tc_aes_lanes_multiply(uint32_t a, uint32_t b)
{
  uint32_t result = 0;
  unsigned i;

  for (i = 0; i < 8; ++i) {
    result ^= ((b & TC_AES_LANES(0x01)) * 0xffu) & a;
    a = ((a << 1) & TC_AES_LANES(0xfe)) ^ (((a >> 7) & TC_AES_LANES(0x01)) * 0x1bu);
    b = (b >> 1) & TC_AES_LANES(0x7f);
  }

  return result;
}

static uint32_t tc_aes_lanes_inverse(uint32_t value)
{
  /* Addition chain for x^254 in GF(2^8): 7 squarings + 4 multiplies (maps 0 -> 0). */
  const uint32_t x2 = tc_aes_lanes_multiply(value, value);
  const uint32_t x3 = tc_aes_lanes_multiply(x2, value);
  const uint32_t x6 = tc_aes_lanes_multiply(x3, x3);
  const uint32_t x12 = tc_aes_lanes_multiply(x6, x6);
  const uint32_t x15 = tc_aes_lanes_multiply(x12, x3);
  const uint32_t x30 = tc_aes_lanes_multiply(x15, x15);
  const uint32_t x60 = tc_aes_lanes_multiply(x30, x30);
  const uint32_t x120 = tc_aes_lanes_multiply(x60, x60);
  const uint32_t x240 = tc_aes_lanes_multiply(x120, x120);
  const uint32_t x252 = tc_aes_lanes_multiply(x240, x12);
  return tc_aes_lanes_multiply(x252, x2);
}

static uint32_t tc_aes_lanes_rotate_left(uint32_t value, unsigned count)
{
  return ((value << count) & TC_AES_LANES((0xffu << count) & 0xffu)) |
         ((value >> (8u - count)) & TC_AES_LANES(0xffu >> (8u - count)));
}

static uint32_t tc_aes_lanes_sbox(uint32_t value)
{
  const uint32_t inverse = tc_aes_lanes_inverse(value);
  return inverse ^ tc_aes_lanes_rotate_left(inverse, 1) ^ tc_aes_lanes_rotate_left(inverse, 2) ^
         tc_aes_lanes_rotate_left(inverse, 3) ^ tc_aes_lanes_rotate_left(inverse, 4) ^
         TC_AES_LANES(0x63);
}

#if TC_AES_NEED_INVERSE
static uint32_t tc_aes_lanes_inverse_sbox(uint32_t value)
{
  return tc_aes_lanes_inverse(tc_aes_lanes_rotate_left(value, 1) ^
                              tc_aes_lanes_rotate_left(value, 3) ^
                              tc_aes_lanes_rotate_left(value, 6) ^ TC_AES_LANES(0x05));
}
#endif
#endif

#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME
static void tc_aes_table_store(uint8_t* table, unsigned index, uint8_t value)
{
  table[index] = value;
}
#elif TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME_WORDS
static void tc_aes_table_store(uint32_t* table, unsigned index, uint8_t value)
{
  table[index >> 2] |= (uint32_t)value << (8u * (index & 3u));
}
#endif

#if TC_AES_SBOX_RUNTIME_TABLES
void TC_AES_init_sbox(void)
{
  unsigned i;

  memset(sbox, 0, sizeof sbox);
#if TC_AES_NEED_INVERSE
  memset(rsbox, 0, sizeof rsbox);
#endif
  for (i = 0; i < 256; ++i) {
    const uint8_t inverse = tc_aes_sbox_inverse((uint8_t)i);
    const uint8_t value =
        (uint8_t)(inverse ^ tc_aes_sbox_rotate_left(inverse, 1) ^
                  tc_aes_sbox_rotate_left(inverse, 2) ^ tc_aes_sbox_rotate_left(inverse, 3) ^
                  tc_aes_sbox_rotate_left(inverse, 4) ^ 0x63);
    tc_aes_table_store(sbox, i, value);
#if TC_AES_NEED_INVERSE
    tc_aes_table_store(rsbox, value, (uint8_t)i);
#endif
  }
  sbox_ready = 1;
}

static uint8_t tc_aes_ct_eq_mask_u8(uint8_t a, uint8_t b)
{
  const uint16_t difference = (uint16_t)(a ^ b);
  return (uint8_t)((difference - 1U) >> 8);
}
#endif

#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME
/* Read table[index] by scanning all 256 entries under a mask, so the access
 * pattern does not depend on index. Runtime-mode tables live in SRAM on
 * every target, so the scan reads them directly. */
static uint8_t tc_aes_table_scan(const uint8_t table[256], uint8_t index)
{
  const volatile uint8_t* entries = table;
  uint8_t value = 0;
  for (unsigned i = 0; i < 256; ++i)
    value |= entries[i] & tc_aes_ct_eq_mask_u8((uint8_t)i, index);
  return value;
}
#elif TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_RUNTIME_WORDS
/* All ones when a equals b. Both are below 2^31. */
static uint32_t tc_aes_ct_eq_mask_u32(unsigned a, unsigned b)
{
  const uint32_t difference = (uint32_t)(a ^ b);
  return (uint32_t)(0u - ((difference - 1u) >> 31));
}

/* Read entry index by scanning the 64 words under a mask, then pick its byte
 * out of the selected word under four more masks, so the access pattern does
 * not depend on index. */
static uint8_t tc_aes_table_scan(const uint32_t table[64], uint8_t index)
{
  const volatile uint32_t* entries = table;
  const unsigned word = index >> 2;
  uint32_t selected = 0;
  uint8_t value = 0;
  for (unsigned i = 0; i < 64; ++i)
    selected |= entries[i] & tc_aes_ct_eq_mask_u32(i, word);
  for (unsigned lane = 0; lane < 4; ++lane)
    value |= (uint8_t)(selected >> (8u * lane)) & tc_aes_ct_eq_mask_u8((uint8_t)lane, index & 3u);
  return value;
}
#endif

void TC_AES_ctx_clear(struct TC_AES_ctx* ctx)
{
  if (ctx == NULL)
    return;
  TC_secure_zero(ctx, sizeof(*ctx));
}

void TC_AES_key_ctx_clear(struct TC_AES_key_ctx* ctx)
{
  if (ctx == NULL)
    return;
  TC_secure_zero(ctx, sizeof(*ctx));
}

static uint8_t tc_aes_xtime(uint8_t x)
{
  return (uint8_t)((uint8_t)(x << 1) ^ (((x >> 7) & 1u) * 0x1bu));
}

/* Constant-time mode computes the S-box. The runtime modes scan their
 * generated RAM tables. Fast mode opts into a secret-indexed lookup. The
 * packed mode substitutes four bytes at once in tc_aes_sub_word. */
#if TC_AES_SBOX_MODE != TC_AES_SBOX_MODE_PACKED
static uint8_t tc_aes_sbox_value(uint8_t num)
{
#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_FAST
  return TC_FLASH_BYTE(&sbox[num]);
#elif TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_CONSTANT_TIME
  const uint8_t inverse = tc_aes_sbox_inverse(num);
  return (uint8_t)(inverse ^ tc_aes_sbox_rotate_left(inverse, 1) ^
                   tc_aes_sbox_rotate_left(inverse, 2) ^ tc_aes_sbox_rotate_left(inverse, 3) ^
                   tc_aes_sbox_rotate_left(inverse, 4) ^ 0x63u);
#else
  return tc_aes_table_scan(sbox, num);
#endif
}
#endif

/* Substitute four consecutive bytes in place. */
static void tc_aes_sub_word(uint8_t* bytes)
{
#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_PACKED
  uint32_t lanes;
  memcpy(&lanes, bytes, sizeof lanes);
  lanes = tc_aes_lanes_sbox(lanes);
  memcpy(bytes, &lanes, sizeof lanes);
#else
  uint8_t i;
  for (i = 0; i < 4; ++i)
    bytes[i] = tc_aes_sbox_value(bytes[i]);
#endif
}

static void tc_aes_key_expansion(uint8_t* round_key, const uint8_t* key, uint8_t words)
{
  unsigned i, j, k;
  /* FIPS 197 Algorithm 2. Track i mod Nk without linking a software
   * divide on small cores. The position depends only on the key width. */
  const uint8_t expanded_words = (uint8_t)(Nb * (words + 7)); /* 44, 52 or 60 words. */
  uint8_t position = 0;
  uint8_t tempa[4];
  uint8_t rcon = 0x01;

  memcpy(round_key, key, words * 4);

  for (i = words; i < expanded_words; ++i) {
    {
      k = (i - 1) * 4;
      tempa[0] = round_key[k + 0];
      tempa[1] = round_key[k + 1];
      tempa[2] = round_key[k + 2];
      tempa[3] = round_key[k + 3];
    }

    if (position == 0) {
      {
        const uint8_t u8tmp = tempa[0];
        tempa[0] = tempa[1];
        tempa[1] = tempa[2];
        tempa[2] = tempa[3];
        tempa[3] = u8tmp;
      }

      tc_aes_sub_word(tempa);

      tempa[0] = tempa[0] ^ rcon;
      rcon = tc_aes_xtime(rcon);
    }
#if TC_AES_KEY_BITS == 256 || (TC_AES_ENABLE_DYNAMIC && (TC_AES_DYNAMIC_WIDTHS & 4)) ||            \
    ((TC_AES_GCM_WIDTH_MASK | TC_AES_KW_WIDTH_MASK | TC_AES_CMAC_WIDTH_MASK |                      \
      TC_AES_CMAC_KDF_MASK | TC_AES_CCM_WIDTH_MASK | TC_AES_EAX_WIDTH_MASK |                       \
      TC_AES_EAX_PRIME_WIDTH_MASK | TC_AES_SIV_WIDTH_MASK | TC_AES_BINDING_KEY_MASK |              \
      TC_DRBG_CTR_WIDTH_MASK) &                                                                    \
     4)
    if (words == 8 && position == 4) {
      tc_aes_sub_word(tempa);
    }
#endif
    if (++position == words)
      position = 0;
    j = i * 4;
    k = (i - words) * 4;
    round_key[j + 0] = round_key[k + 0] ^ tempa[0];
    round_key[j + 1] = round_key[k + 1] ^ tempa[1];
    round_key[j + 2] = round_key[k + 2] ^ tempa[2];
    round_key[j + 3] = round_key[k + 3] ^ tempa[3];
  }
  TC_secure_zero(tempa, sizeof(tempa));
}

#if TC_AES_NEED_VARIABLE_EXPANSION
TC_status tc_aes_expand_variable(uint8_t* schedule, TC_bytes key)
{
#if TC_AES_SBOX_RUNTIME_TABLES
  if (!sbox_ready)
    return TC_ERROR;
#endif
  tc_aes_key_expansion(schedule, key.data, (uint8_t)(key.length / 4));
  return TC_OK;
}
#endif

TC_status TC_AES_key_init(struct TC_AES_key_ctx* ctx, TC_bytes key)
{
  if (ctx == NULL || tc_internal_init_input_inside(ctx, sizeof *ctx, key.data, key.length))
    return TC_ERROR;
  TC_AES_key_ctx_clear(ctx);
  if (key.length != TC_AES_KEYLEN || !tc_internal_span_valid(key.data, key.length))
    return TC_ERROR;
#if TC_AES_SBOX_RUNTIME_TABLES
  if (!sbox_ready)
    return TC_ERROR;
#endif
  tc_aes_key_expansion(ctx->round_key, key.data, Nk);
  ctx->active = 1;
  return TC_OK;
}

TC_status TC_AES_init(struct TC_AES_ctx* ctx, TC_bytes key)
{
  if (ctx == NULL || tc_internal_init_input_inside(ctx, sizeof *ctx, key.data, key.length))
    return TC_ERROR;
  /* The clear also leaves iv_loaded at 0, so the IV modes fail until
   * TC_AES_set_iv starts a message. */
  TC_AES_ctx_clear(ctx);
  return TC_AES_key_init(&ctx->key, key);
}
#if TC_AES_HAVE_IV
TC_status TC_AES_set_iv(struct TC_AES_ctx* ctx, TC_bytes iv)
{
  /* An IV inside the context would be an overlapping copy. */
  if (iv.length != TC_AES_BLOCKLEN ||
      !tc_block_mode_args(ctx, sizeof *ctx, iv.data, iv.length, 1) || ctx->key.active != 1)
    return TC_ERROR;
  memcpy(ctx->iv, iv.data, TC_AES_BLOCKLEN);
  ctx->iv_loaded = 1;
#if TC_AES_ENABLE_CTR
  ctx->ctr_pos = TC_AES_BLOCKLEN;
  ctx->ctr_exhausted = 0;
#endif
#if TC_AES_ENABLE_OFB
  ctx->ofb_pos = TC_AES_BLOCKLEN;
#endif
  return TC_OK;
}
#endif

/* Fast mode on a little-endian 32-bit core: the state is four column words,
 * row r in bits 8r. The S-box stays the 256-octet table that fast mode already
 * indexes with secrets; no further tables are added. */
#if TC_AES_WIDE_OPS && TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_FAST && !defined(__AVR__) &&           \
    defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) &&                                 \
    __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ && UINTPTR_MAX >= 0xffffffffu
#define TC_AES_WORD_ROUNDS 1
#else
#define TC_AES_WORD_ROUNDS 0
#endif

#if TC_AES_NEED_FORWARD || TC_AES_NEED_INVERSE

#if !TC_AES_WORD_ROUNDS
/* Add the selected round key to the state. */
static void tc_aes_add_round_key(uint8_t round, state_t* state, const uint8_t* round_key)
{
  /* Address the whole 16-byte state so GCC bounds the write by it, not by
   * its first row. */
  tc_internal_xor((uint8_t*)state, round_key + (size_t)round * Nb * 4u, 16u);
}

static void tc_aes_mix_columns(state_t* state)
{
  uint8_t i;
  uint8_t Tmp, Tm, t;
  for (i = 0; i < 4; ++i) {
    t = (*state)[i][0];
    Tmp = (*state)[i][0] ^ (*state)[i][1] ^ (*state)[i][2] ^ (*state)[i][3];
    Tm = (*state)[i][0] ^ (*state)[i][1];
    Tm = tc_aes_xtime(Tm);
    (*state)[i][0] ^= Tm ^ Tmp;
    Tm = (*state)[i][1] ^ (*state)[i][2];
    Tm = tc_aes_xtime(Tm);
    (*state)[i][1] ^= Tm ^ Tmp;
    Tm = (*state)[i][2] ^ (*state)[i][3];
    Tm = tc_aes_xtime(Tm);
    (*state)[i][2] ^= Tm ^ Tmp;
    Tm = (*state)[i][3] ^ t;
    Tm = tc_aes_xtime(Tm);
    (*state)[i][3] ^= Tm ^ Tmp;
  }
}
#else
/* Keep the four columns in registers even when building with -Os. */
#if defined(__GNUC__)
#define TC_AES_INLINE static inline __attribute__((always_inline))
#else
#define TC_AES_INLINE static inline
#endif

TC_AES_INLINE uint32_t tc_aes_load(const void* bytes)
{
  uint32_t word;
  memcpy(&word, bytes, 4);
  return word;
}

TC_AES_INLINE uint32_t tc_aes_ror(uint32_t word, unsigned count)
{
  return (word >> count) | (word << (32u - count));
}

TC_AES_INLINE uint32_t tc_aes_xtime_word(uint32_t word)
{
  return ((word & 0x7f7f7f7fu) << 1) ^ (((word >> 7) & 0x01010101u) * 0x1bu);
}

TC_AES_INLINE uint32_t tc_aes_mix_word(uint32_t word)
{
  const uint32_t next = tc_aes_ror(word, 8);
  const uint32_t pair = word ^ next;
  return tc_aes_xtime_word(pair) ^ next ^ tc_aes_ror(pair, 16);
}

/* Byte substitution and row shift together: rows 0..3 of one output column
 * come from the four input columns a, b, c and d. */
TC_AES_INLINE uint32_t tc_aes_sub_column(const uint8_t* table, uint32_t a, uint32_t b, uint32_t c,
                                         uint32_t d)
{
  return (uint32_t)table[a & 0xffu] | ((uint32_t)table[(b >> 8) & 0xffu] << 8) |
         ((uint32_t)table[(c >> 16) & 0xffu] << 16) | ((uint32_t)table[d >> 24] << 24);
}
#undef TC_AES_INLINE
#endif
#endif

#if TC_AES_NEED_FORWARD
#if !TC_AES_WORD_ROUNDS
static void tc_aes_sub_bytes(state_t* state)
{
  uint8_t row;
  for (row = 0; row < 4; ++row)
    tc_aes_sub_word((*state)[row]);
}

static void tc_aes_shift_rows(state_t* state)
{
  uint8_t temp;

  /* Rotate rows left by their row index. */
  temp = (*state)[0][1];
  (*state)[0][1] = (*state)[1][1];
  (*state)[1][1] = (*state)[2][1];
  (*state)[2][1] = (*state)[3][1];
  (*state)[3][1] = temp;

  temp = (*state)[0][2];
  (*state)[0][2] = (*state)[2][2];
  (*state)[2][2] = temp;

  temp = (*state)[1][2];
  (*state)[1][2] = (*state)[3][2];
  (*state)[3][2] = temp;

  temp = (*state)[0][3];
  (*state)[0][3] = (*state)[3][3];
  (*state)[3][3] = (*state)[2][3];
  (*state)[2][3] = (*state)[1][3];
  (*state)[1][3] = temp;
}

#endif

TC_status tc_aes_cipher_rounds(state_t* state, const uint8_t* round_key, uint8_t rounds)
{
#if TC_AES_HARDWARE_BLOCK
  TC_status hardware_status =
      TC_crypto_hal_aes_encrypt_block(round_key, (size_t)(rounds - 6u) * 4u, (uint8_t*)state);
  if (hardware_status != TC_RESULT_UNSUPPORTED)
    return hardware_status == TC_OK ? TC_OK : TC_ERROR;
#endif
#if TC_AES_WORD_ROUNDS
  uint8_t* bytes = (uint8_t*)state;
  uint32_t a = tc_aes_load(bytes) ^ tc_aes_load(round_key);
  uint32_t b = tc_aes_load(bytes + 4) ^ tc_aes_load(round_key + 4);
  uint32_t c = tc_aes_load(bytes + 8) ^ tc_aes_load(round_key + 8);
  uint32_t d = tc_aes_load(bytes + 12) ^ tc_aes_load(round_key + 12);
  unsigned round;

  for (round = 1;; ++round) {
    const uint32_t e = tc_aes_sub_column(sbox, a, b, c, d);
    const uint32_t f = tc_aes_sub_column(sbox, b, c, d, a);
    const uint32_t g = tc_aes_sub_column(sbox, c, d, a, b);
    const uint32_t h = tc_aes_sub_column(sbox, d, a, b, c);
    round_key += 16;
    if (round == rounds) {
      a = e ^ tc_aes_load(round_key);
      b = f ^ tc_aes_load(round_key + 4);
      c = g ^ tc_aes_load(round_key + 8);
      d = h ^ tc_aes_load(round_key + 12);
      break;
    }
    a = tc_aes_mix_word(e) ^ tc_aes_load(round_key);
    b = tc_aes_mix_word(f) ^ tc_aes_load(round_key + 4);
    c = tc_aes_mix_word(g) ^ tc_aes_load(round_key + 8);
    d = tc_aes_mix_word(h) ^ tc_aes_load(round_key + 12);
  }
  memcpy(bytes, &a, 4);
  memcpy(bytes + 4, &b, 4);
  memcpy(bytes + 8, &c, 4);
  memcpy(bytes + 12, &d, 4);
#else
  uint8_t round = 0;
  tc_aes_add_round_key(0, state, round_key);

  for (round = 1;; ++round) {
    tc_aes_sub_bytes(state);
    tc_aes_shift_rows(state);
    if (round == rounds) {
      break;
    }
    tc_aes_mix_columns(state);
    tc_aes_add_round_key(round, state, round_key);
  }
  tc_aes_add_round_key(rounds, state, round_key);
#endif
  return TC_OK;
}

TC_status tc_aes_cipher(state_t* state, const uint8_t* round_key)
{
  return tc_aes_cipher_rounds(state, round_key, Nr);
}
#endif

#if TC_AES_NEED_INVERSE
#if !TC_AES_WORD_ROUNDS
#if TC_AES_SBOX_MODE != TC_AES_SBOX_MODE_PACKED
static uint8_t tc_aes_inverse_sbox_value(uint8_t num)
{
#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_FAST
  return TC_FLASH_BYTE(&rsbox[num]);
#elif TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_CONSTANT_TIME
  const uint8_t affine_inverse =
      (uint8_t)(tc_aes_sbox_rotate_left(num, 1) ^ tc_aes_sbox_rotate_left(num, 3) ^
                tc_aes_sbox_rotate_left(num, 6) ^ 0x05u);
  return tc_aes_sbox_inverse(affine_inverse);
#else
  return tc_aes_table_scan(rsbox, num);
#endif
}
#endif

static void tc_aes_inverse_sub_word(uint8_t* bytes)
{
#if TC_AES_SBOX_MODE == TC_AES_SBOX_MODE_PACKED
  uint32_t lanes;
  memcpy(&lanes, bytes, sizeof lanes);
  lanes = tc_aes_lanes_inverse_sbox(lanes);
  memcpy(bytes, &lanes, sizeof lanes);
#else
  uint8_t i;
  for (i = 0; i < 4; ++i)
    bytes[i] = tc_aes_inverse_sbox_value(bytes[i]);
#endif
}

static void tc_aes_inverse_mix_columns(state_t* state)
{
  uint8_t i;
  for (i = 0; i < 4; ++i) {
    const uint8_t ac4 = tc_aes_xtime(tc_aes_xtime((uint8_t)((*state)[i][0] ^ (*state)[i][2])));
    const uint8_t bd4 = tc_aes_xtime(tc_aes_xtime((uint8_t)((*state)[i][1] ^ (*state)[i][3])));

    /* Pre-whitening by 4*(a^c) and 4*(b^d), then applying the forward
     * transform, is algebraically equal to InvMixColumns. */
    (*state)[i][0] ^= ac4;
    (*state)[i][2] ^= ac4;
    (*state)[i][1] ^= bd4;
    (*state)[i][3] ^= bd4;
  }
  tc_aes_mix_columns(state);
}

static void tc_aes_inverse_sub_bytes(state_t* state)
{
  uint8_t row;
  for (row = 0; row < 4; ++row)
    tc_aes_inverse_sub_word((*state)[row]);
}

static void tc_aes_inverse_shift_rows(state_t* state)
{
  uint8_t temp;

  /* Rotate rows right by their row index. */
  temp = (*state)[3][1];
  (*state)[3][1] = (*state)[2][1];
  (*state)[2][1] = (*state)[1][1];
  (*state)[1][1] = (*state)[0][1];
  (*state)[0][1] = temp;

  temp = (*state)[0][2];
  (*state)[0][2] = (*state)[2][2];
  (*state)[2][2] = temp;

  temp = (*state)[1][2];
  (*state)[1][2] = (*state)[3][2];
  (*state)[3][2] = temp;

  temp = (*state)[0][3];
  (*state)[0][3] = (*state)[1][3];
  (*state)[1][3] = (*state)[2][3];
  (*state)[2][3] = (*state)[3][3];
  (*state)[3][3] = temp;
}

#endif
TC_status tc_aes_inverse_rounds(state_t* state, const uint8_t* round_key, uint8_t rounds)
{
#if TC_AES_HARDWARE_DECRYPT_BLOCK
  TC_status hardware_status =
      TC_crypto_hal_aes_decrypt_block(round_key, (size_t)(rounds - 6u) * 4u, (uint8_t*)state);
  if (hardware_status != TC_RESULT_UNSUPPORTED)
    return hardware_status == TC_OK ? TC_OK : TC_ERROR;
#endif
#if TC_AES_WORD_ROUNDS
  uint8_t* bytes = (uint8_t*)state;
  const uint8_t* key = round_key + 16u * rounds;
  uint32_t a = tc_aes_load(bytes) ^ tc_aes_load(key);
  uint32_t b = tc_aes_load(bytes + 4) ^ tc_aes_load(key + 4);
  uint32_t c = tc_aes_load(bytes + 8) ^ tc_aes_load(key + 8);
  uint32_t d = tc_aes_load(bytes + 12) ^ tc_aes_load(key + 12);
  unsigned round;

  for (round = rounds - 1u;; --round) {
    uint32_t e = tc_aes_sub_column(rsbox, a, d, c, b);
    uint32_t f = tc_aes_sub_column(rsbox, b, a, d, c);
    uint32_t g = tc_aes_sub_column(rsbox, c, b, a, d);
    uint32_t h = tc_aes_sub_column(rsbox, d, c, b, a);
    key -= 16;
    e ^= tc_aes_load(key);
    f ^= tc_aes_load(key + 4);
    g ^= tc_aes_load(key + 8);
    h ^= tc_aes_load(key + 12);
    if (round == 0) {
      a = e;
      b = f;
      c = g;
      d = h;
      break;
    }
    /* InvMixColumns: whiten by 4*(a^c) and 4*(b^d), then MixColumns. */
    e ^= tc_aes_xtime_word(tc_aes_xtime_word(e ^ tc_aes_ror(e, 16)));
    f ^= tc_aes_xtime_word(tc_aes_xtime_word(f ^ tc_aes_ror(f, 16)));
    g ^= tc_aes_xtime_word(tc_aes_xtime_word(g ^ tc_aes_ror(g, 16)));
    h ^= tc_aes_xtime_word(tc_aes_xtime_word(h ^ tc_aes_ror(h, 16)));
    a = tc_aes_mix_word(e);
    b = tc_aes_mix_word(f);
    c = tc_aes_mix_word(g);
    d = tc_aes_mix_word(h);
  }
  memcpy(bytes, &a, 4);
  memcpy(bytes + 4, &b, 4);
  memcpy(bytes + 8, &c, 4);
  memcpy(bytes + 12, &d, 4);
#else
  uint8_t round = 0;
  tc_aes_add_round_key(rounds, state, round_key);

  for (round = (rounds - 1);; --round) {
    tc_aes_inverse_shift_rows(state);
    tc_aes_inverse_sub_bytes(state);
    tc_aes_add_round_key(round, state, round_key);
    if (round == 0) {
      break;
    }
    tc_aes_inverse_mix_columns(state);
  }
#endif
  return TC_OK;
}
#endif

#if TC_AES_CAVP
/* Check the AESAVS key and block sizes before the single block operation. */
static TC_status tc_aes_cavp_block(TC_bytes key, TC_buffer block, int decrypt)
{
  if (block.data == NULL || block.capacity != TC_AES_BLOCKLEN || key.length != TC_AES_KEYLEN ||
      !tc_internal_span_valid(key.data, key.length))
    return TC_ERROR;
  return tc_aes_single_block(key, block.data, decrypt);
}

TC_status TC_AES_CAVP_encrypt_block(TC_bytes key, TC_buffer block)
{
  return tc_aes_cavp_block(key, block, 0);
}

TC_status TC_AES_CAVP_decrypt_block(TC_bytes key, TC_buffer block)
{
  return tc_aes_cavp_block(key, block, 1);
}
#endif
#if TC_AES_DYNAMIC_KEY_MASK || TC_AES_DYNAMIC_CMAC_PROVIDER
TC_status tc_aes_dynamic_key_init(TC_AES_dynamic_key* ctx, TC_bytes key, unsigned widths)
{
  if (!ctx || tc_internal_init_input_inside(ctx, sizeof *ctx, key.data, key.length))
    return TC_ERROR;
  tc_aes_dynamic_key_clear(ctx);
  if (!TC_AES_WIDTH_ALLOWED(widths, key.length) || !tc_internal_span_valid(key.data, key.length))
    return TC_ERROR;
#if TC_AES_SBOX_RUNTIME_TABLES
  if (!sbox_ready)
    return TC_ERROR;
#endif
  tc_aes_key_expansion(ctx->round_key, key.data, (uint8_t)(key.length / 4));
  ctx->rounds = tc_aes_round_count(key.length);
  memset(ctx->round_key + 16 * (ctx->rounds + 1), 0,
         sizeof ctx->round_key - 16 * (ctx->rounds + 1));
  ctx->active = 1;
  return TC_OK;
}

void tc_aes_dynamic_key_clear(TC_AES_dynamic_key* ctx)
{
  if (ctx)
    TC_secure_zero(ctx, sizeof *ctx);
}

#endif

#if TC_AES_DYNAMIC_KEY_MASK
TC_status TC_AES_dynamic_key_init(TC_AES_dynamic_key* ctx, TC_bytes key)
{
  return tc_aes_dynamic_key_init(ctx, key, TC_AES_DYNAMIC_KEY_MASK);
}

void TC_AES_dynamic_key_clear(TC_AES_dynamic_key* ctx)
{
  tc_aes_dynamic_key_clear(ctx);
}
#endif
#endif
