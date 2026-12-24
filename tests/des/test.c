/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Unit tests for tiny-crypto-c using µunit (munit)
 * https://nemequ.github.io/munit/
 */

#include <stdio.h>
#include <string.h>
#include "munit.h"
#include "test_util.h"
#include <tiny_crypto/des.h>
#include "../../src/mac_core_internal.h"
#include "test_vectors.h"

#if TC_DES_NEEDS_IV
/* Key the context, then start a message with iv. */
static TC_status des_init_with_iv(struct TC_DES_ctx* ctx, const uint8_t* key, size_t keylen,
                                  const uint8_t* iv)
{
  TC_status status = TC_DES_init(ctx, (TC_bytes){key, keylen});
  return status == TC_OK ? TC_DES_set_iv(ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}) : status;
}
#endif

MunitResult test_edge_vectors_suite(const MunitParameter params[], void* data);

/* ========================================================================= */
/* Matrix 1: Single DES                                                      */
/* ========================================================================= */

/* 1A. Single DES ECB (KAT Encrypt, KAT Decrypt) */
#if TC_DES_ENABLE_ECB
TC_TEST(test_des_ecb)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[8];

  TC_DES_init(&ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN});

  /* KAT Encrypt */
  memcpy(buffer, des_test_pt, 8);
  TC_DES_ECB_encrypt(&ctx, (TC_buffer){buffer, TC_DES_BLOCKLEN});
  munit_assert_memory_equal(8, buffer, des_test_ct);

  /* KAT Decrypt */
  memcpy(buffer, des_test_ct, 8);
  TC_DES_ECB_decrypt(&ctx, (TC_buffer){buffer, TC_DES_BLOCKLEN});
  munit_assert_memory_equal(8, buffer, des_test_pt);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_ECB */

/* 1B. Single DES CBC (KAT Encrypt, KAT Decrypt) */
#if TC_DES_ENABLE_CBC
TC_TEST(test_des_cbc)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[8];

  /* KAT Encrypt */
  des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, des_cbc_iv);
  memcpy(buffer, des_test_pt, 8);
  TC_DES_CBC_encrypt(&ctx, (TC_buffer){buffer, 8});
  munit_assert_memory_equal(8, buffer, des_cbc_ct);

  /* KAT Decrypt */
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  memcpy(buffer, des_cbc_ct, 8);
  TC_DES_CBC_decrypt(&ctx, (TC_buffer){buffer, 8});
  munit_assert_memory_equal(8, buffer, des_test_pt);

  return MUNIT_OK;
}

TC_TEST(test_desfire_d40_capture)
{
  /* dfc-core 65d1e412, hardware_genuine_ev3_4k_handshakes.vec, D40 exchange.
   * The all-zero lab key lets single DES reproduce the default TDEA bundle. */
  static const uint8_t key[8] = {0};
  static const uint8_t iv[8] = {0};
  static const uint8_t reader_input[16] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
                                           0x6d, 0x1a, 0x50, 0x78, 0x08, 0xdc, 0x3e, 0xd5};
  static const uint8_t reader_token[16] = {0x05, 0xee, 0xc3, 0x1f, 0x1e, 0x6a, 0x0c, 0xc3,
                                           0xbe, 0x18, 0xa2, 0x28, 0x4e, 0x3d, 0xb3, 0x64};
  static const uint8_t card_token[8] = {0x26, 0xac, 0xed, 0x3c, 0x77, 0x1e, 0xf9, 0xa0};
  static const uint8_t card_output[8] = {0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa0};
  struct TC_DES_ctx ctx;
  uint8_t buffer[16];

  munit_assert_int(des_init_with_iv(&ctx, key, sizeof key, iv), ==, TC_OK);
  memcpy(buffer, reader_input, sizeof buffer);
  munit_assert_int(TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){buffer, 8}), ==, TC_OK);
  munit_assert_int(TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){buffer + 8, 8}), ==, TC_OK);
  munit_assert_memory_equal(sizeof buffer, buffer, reader_token);
  munit_assert_memory_equal(sizeof iv, ctx.iv, reader_token + 8);

  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  munit_assert_int(TC_DES_CBC_decrypt_inverse(&ctx, (TC_buffer){buffer, sizeof buffer}), ==, TC_OK);
  munit_assert_memory_equal(sizeof buffer, buffer, reader_input);

  memcpy(buffer, card_token, sizeof card_token);
  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  munit_assert_int(TC_DES_CBC_decrypt(&ctx, (TC_buffer){buffer, sizeof card_token}), ==, TC_OK);
  munit_assert_memory_equal(sizeof card_output, buffer, card_output);
  TC_DES_ctx_clear(&ctx);
  return MUNIT_OK;
}

/* CBC with the block primitive swapped: C_i = D_K(P_i XOR C_{i-1}). */
TC_TEST(test_des_cbc_inverse)
{
  static const uint8_t iv[TC_DES_BLOCKLEN] = {0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef};
  uint8_t plain[3 * TC_DES_BLOCKLEN];
  uint8_t buffer[3 * TC_DES_BLOCKLEN];
  uint8_t split[3 * TC_DES_BLOCKLEN];
  uint8_t saved[3 * TC_DES_BLOCKLEN];
  struct TC_DES_ctx ctx;
  struct TC_DES_ctx saved_ctx;
  size_t i;

  for (i = 0; i < sizeof plain; ++i)
    plain[i] = (uint8_t)(i * 13u + 7u);

  /* Round trip, and the chaining value ends on the last ciphertext block. */
  munit_assert_int(TC_OK, ==, des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, iv));
  memcpy(buffer, plain, sizeof buffer);
  munit_assert_int(TC_OK, ==, TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){buffer, sizeof buffer}));
  munit_assert_memory_not_equal(sizeof buffer, buffer, plain);
  munit_assert_memory_equal(TC_DES_BLOCKLEN, ctx.iv, buffer + 2 * TC_DES_BLOCKLEN);
  munit_assert_int(TC_OK, ==, TC_DES_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
  memcpy(split, buffer, sizeof split);
  munit_assert_int(TC_OK, ==, TC_DES_CBC_decrypt_inverse(&ctx, (TC_buffer){split, sizeof split}));
  munit_assert_memory_equal(sizeof plain, split, plain);
  munit_assert_memory_equal(TC_DES_BLOCKLEN, ctx.iv, buffer + 2 * TC_DES_BLOCKLEN);

#if TC_DES_ENABLE_ECB
  /* Each block equals ECB decryption of the plaintext XOR the previous
   * ciphertext block. */
  {
    uint8_t block[TC_DES_BLOCKLEN];
    const uint8_t* previous = iv;
    for (i = 0; i < sizeof plain; i += TC_DES_BLOCKLEN) {
      size_t j;
      for (j = 0; j < TC_DES_BLOCKLEN; ++j)
        block[j] = (uint8_t)(plain[i + j] ^ previous[j]);
      munit_assert_int(TC_OK, ==, TC_DES_ECB_decrypt(&ctx, (TC_buffer){block, TC_DES_BLOCKLEN}));
      munit_assert_memory_equal(TC_DES_BLOCKLEN, block, buffer + i);
      previous = buffer + i;
    }
  }
#endif

  /* Two calls chain like one. */
  munit_assert_int(TC_OK, ==, TC_DES_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
  memcpy(split, plain, sizeof split);
  munit_assert_int(TC_OK, ==,
                   TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){split, TC_DES_BLOCKLEN}));
  munit_assert_int(
      TC_OK, ==,
      TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){split + TC_DES_BLOCKLEN, 2 * TC_DES_BLOCKLEN}));
  munit_assert_memory_equal(sizeof buffer, split, buffer);

  /* An unaligned length is an argument error, and an empty buffer is a
   * no-op. */
  memcpy(&saved_ctx, &ctx, sizeof saved_ctx);
  memcpy(saved, split, sizeof saved);
  munit_assert_int(TC_ERROR, ==, TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){split, 7}));
  munit_assert_int(TC_ERROR, ==, TC_DES_CBC_decrypt_inverse(&ctx, (TC_buffer){split, 9}));
  munit_assert_int(TC_OK, ==, TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){NULL, 0}));
  munit_assert_int(TC_OK, ==, TC_DES_CBC_decrypt_inverse(&ctx, (TC_buffer){split, 0}));
  munit_assert_memory_equal(sizeof saved, split, saved);
  munit_assert_memory_equal(sizeof saved_ctx, &ctx, &saved_ctx);

#if TC_DES_ENABLE_TDES
  /* A K1 || K1 bundle equals single DES. */
  {
    uint8_t bundle[TC_DES_KEYLEN_2KEY];
    memcpy(bundle, des_test_key, TC_DES_KEYLEN);
    memcpy(bundle + TC_DES_KEYLEN, des_test_key, TC_DES_KEYLEN);
    munit_assert_int(TC_OK, ==, des_init_with_iv(&ctx, bundle, sizeof bundle, iv));
    memcpy(split, plain, sizeof split);
    munit_assert_int(TC_OK, ==, TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){split, sizeof split}));
    munit_assert_memory_equal(sizeof buffer, split, buffer);
    munit_assert_int(TC_OK, ==, des_init_with_iv(&ctx, tdes2_key, TC_DES_KEYLEN_2KEY, iv));
    munit_assert_int(TC_OK, ==, TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){split, sizeof split}));
    munit_assert_int(TC_OK, ==, TC_DES_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
    munit_assert_int(TC_OK, ==, TC_DES_CBC_decrypt_inverse(&ctx, (TC_buffer){split, sizeof split}));
    munit_assert_memory_equal(sizeof buffer, split, buffer);
  }
#endif

  TC_DES_ctx_clear(&ctx);
  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_CBC */

/* 1C. Single DES CTR Stream Mode */
#if TC_DES_ENABLE_CTR
/* A counter that wraps past 2^64 is exhausted until a new IV is set. */
TC_TEST(test_des_ctr_exhaustion)
{
  uint8_t iv[TC_DES_BLOCKLEN], buffer[2 * TC_DES_BLOCKLEN], saved[sizeof buffer];
  struct TC_DES_ctx ctx;
  memset(iv, 0xff, sizeof iv);
  memset(buffer, 0x11, sizeof buffer);
  munit_assert_int(des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, iv), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, sizeof buffer}), ==, TC_ERROR);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, 4}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer + 4, 4}), ==, TC_OK);
  memcpy(saved, buffer, sizeof saved);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, 1}), ==, TC_ERROR);
  munit_assert_memory_equal(sizeof buffer, buffer, saved);
  memset(iv, 0, sizeof iv);
  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, sizeof buffer}), ==, TC_OK);
  TC_DES_ctx_clear(&ctx);
#if TC_DES_ENABLE_TDES
  {
    struct TC_DES_ctx ctx3;
    uint8_t key3[24];
    memset(key3, 0x5a, sizeof key3);
    key3[8] = 0xa5;
    key3[16] = 0x3c;
    memset(iv, 0xff, sizeof iv);
    munit_assert_int(des_init_with_iv(&ctx3, key3, sizeof key3, iv), ==, TC_OK);
    munit_assert_int(TC_DES_CTR_crypt(&ctx3, (TC_buffer){buffer, TC_DES_BLOCKLEN}), ==, TC_OK);
    munit_assert_int(TC_DES_CTR_crypt(&ctx3, (TC_buffer){buffer, 1}), ==, TC_ERROR);
    TC_DES_ctx_clear(&ctx3);
  }
#endif
  return MUNIT_OK;
}

TC_TEST(test_des_ctr)
{
  struct TC_DES_ctx ctx;
  uint8_t original[20] = "Hello DES CTR Mode!";
  uint8_t buffer[20];
  uint8_t known[sizeof(des_ctr_pt)];

  memcpy(known, des_ctr_pt, sizeof(known));
  munit_assert_int(des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, des_ctr_iv), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){known, 5}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){known + 5, sizeof(known) - 5}), ==, TC_OK);
  munit_assert_memory_equal(sizeof(known), known, des_ctr_ct);

  memcpy(buffer, original, 20);

  /* Encrypt */
  des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, des_ctr_iv);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, 5}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer + 5, 15}), ==, TC_OK);
  munit_assert_memory_not_equal(20, buffer, original);

  /* Decrypt */
  TC_DES_set_iv(&ctx, (TC_bytes){des_ctr_iv, TC_DES_BLOCKLEN});
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, 7}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer + 7, 13}), ==, TC_OK);
  munit_assert_memory_equal(20, buffer, original);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_CTR */

/* ========================================================================= */
/* Matrix 2: 2-Key 3DES (Triple DES)                                         */
/* ========================================================================= */

/* 2A. 2-Key 3DES ECB (KAT Encrypt, KAT Decrypt) */
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_ECB
TC_TEST(test_tdes2_ecb)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[16];

  TC_DES_init(&ctx, (TC_bytes){tdes2_key, 16});

  /* KAT Encrypt (2 blocks) */
  memcpy(buffer, tdes2_pt, 16);
  TC_DES_ECB_encrypt(&ctx, (TC_buffer){buffer, TC_DES_BLOCKLEN});
  TC_DES_ECB_encrypt(&ctx, (TC_buffer){buffer + 8, TC_DES_BLOCKLEN});
  munit_assert_memory_equal(16, buffer, tdes2_ecb_ct);

  /* KAT Decrypt (2 blocks) */
  memcpy(buffer, tdes2_ecb_ct, 16);
  TC_DES_ECB_decrypt(&ctx, (TC_buffer){buffer, TC_DES_BLOCKLEN});
  TC_DES_ECB_decrypt(&ctx, (TC_buffer){buffer + 8, TC_DES_BLOCKLEN});
  munit_assert_memory_equal(16, buffer, tdes2_pt);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_TDES && TC_DES_ENABLE_ECB */

/* 2B. 2-Key 3DES CBC (KAT Encrypt, KAT Decrypt) */
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_CBC
TC_TEST(test_tdes2_cbc)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[16];

  /* KAT Encrypt */
  des_init_with_iv(&ctx, tdes2_key, 16, des_cbc_iv);
  memcpy(buffer, tdes2_pt, 16);
  TC_DES_CBC_encrypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes2_cbc_ct);

  /* KAT Decrypt */
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  memcpy(buffer, tdes2_cbc_ct, 16);
  TC_DES_CBC_decrypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes2_pt);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_TDES && TC_DES_ENABLE_CBC */

/* 2C. 2-Key 3DES CTR Stream Mode */
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_CTR
TC_TEST(test_tdes2_ctr)
{
  struct TC_DES_ctx ctx;
  uint8_t original[24] = "Stream 2-Key 3DES Test!";
  uint8_t buffer[24];

  memcpy(buffer, original, 24);

  des_init_with_iv(&ctx, tdes2_key, 16, des_ctr_iv);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, 5}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer + 5, 19}), ==, TC_OK);
  munit_assert_memory_not_equal(24, buffer, original);

  TC_DES_set_iv(&ctx, (TC_bytes){des_ctr_iv, TC_DES_BLOCKLEN});
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, 7}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer + 7, 17}), ==, TC_OK);
  munit_assert_memory_equal(24, buffer, original);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_TDES && TC_DES_ENABLE_CTR */

/* ========================================================================= */
/* Matrix 3: 3-Key 3DES (Triple DES)                                         */
/* ========================================================================= */

/* 3A. 3-Key 3DES ECB (KAT Encrypt, KAT Decrypt) */
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_ECB
TC_TEST(test_tdes3_ecb)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[16];

  TC_DES_init(&ctx, (TC_bytes){tdes3_key, 24});

  /* KAT Encrypt (2 blocks) */
  memcpy(buffer, tdes3_pt, 16);
  TC_DES_ECB_encrypt(&ctx, (TC_buffer){buffer, TC_DES_BLOCKLEN});
  TC_DES_ECB_encrypt(&ctx, (TC_buffer){buffer + 8, TC_DES_BLOCKLEN});
  munit_assert_memory_equal(16, buffer, tdes3_ecb_ct);

  /* KAT Decrypt (2 blocks) */
  memcpy(buffer, tdes3_ecb_ct, 16);
  TC_DES_ECB_decrypt(&ctx, (TC_buffer){buffer, TC_DES_BLOCKLEN});
  TC_DES_ECB_decrypt(&ctx, (TC_buffer){buffer + 8, TC_DES_BLOCKLEN});
  munit_assert_memory_equal(16, buffer, tdes3_pt);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_TDES && TC_DES_ENABLE_ECB */

/* 3B. 3-Key 3DES CBC (KAT Encrypt, KAT Decrypt) */
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_CBC
TC_TEST(test_tdes3_cbc)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[16];

  /* KAT Encrypt */
  des_init_with_iv(&ctx, tdes3_key, 24, des_cbc_iv);
  memcpy(buffer, tdes3_pt, 16);
  TC_DES_CBC_encrypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes3_cbc_ct);

  /* KAT Decrypt */
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  memcpy(buffer, tdes3_cbc_ct, 16);
  TC_DES_CBC_decrypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes3_pt);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_TDES && TC_DES_ENABLE_CBC */

/* 3C. 3-Key 3DES CTR Stream Mode */
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_CTR
TC_TEST(test_tdes3_ctr)
{
  struct TC_DES_ctx ctx;
  uint8_t original[32] = "Stream 3-Key Triple-DES Test!12";
  uint8_t buffer[32];
  uint8_t known[sizeof(des_ctr_pt)];

  memcpy(known, des_ctr_pt, sizeof(known));
  munit_assert_int(des_init_with_iv(&ctx, tdes3_key, sizeof(tdes3_key), des_ctr_iv), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){known, sizeof(known)}), ==, TC_OK);
  munit_assert_memory_equal(sizeof(known), known, tdes3_ctr_ct);

  memcpy(buffer, original, 32);

  des_init_with_iv(&ctx, tdes3_key, 24, des_ctr_iv);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, 5}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer + 5, 27}), ==, TC_OK);
  munit_assert_memory_not_equal(32, buffer, original);

  TC_DES_set_iv(&ctx, (TC_bytes){des_ctr_iv, TC_DES_BLOCKLEN});
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer, 7}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buffer + 7, 25}), ==, TC_OK);
  munit_assert_memory_equal(32, buffer, original);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_TDES && TC_DES_ENABLE_CTR */

/* ========================================================================= */
/* Matrix 4: CFB / OFB Feedback Modes                                        */
/* ========================================================================= */

/* 4A. Single DES OFB (KAT, Decrypt symmetry, Cross-call chaining) */
#if TC_DES_ENABLE_OFB
TC_TEST(test_des_ofb)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[8];

  /* KAT Encrypt */
  des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, des_cbc_iv);
  memcpy(buffer, des_test_pt, 8);
  munit_assert_int(TC_DES_OFB_crypt(&ctx, (TC_buffer){buffer, 3}), ==, TC_OK);
  munit_assert_int(TC_DES_OFB_crypt(&ctx, (TC_buffer){buffer + 3, 5}), ==, TC_OK);
  munit_assert_memory_equal(8, buffer, des_ofb_ct);

  /* Decrypt is the same operation */
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  munit_assert_int(TC_DES_OFB_crypt(&ctx, (TC_buffer){buffer, 5}), ==, TC_OK);
  munit_assert_int(TC_DES_OFB_crypt(&ctx, (TC_buffer){buffer + 5, 3}), ==, TC_OK);
  munit_assert_memory_equal(8, buffer, des_test_pt);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_OFB */

/* 4B. Single DES CFB64 (KAT Encrypt, KAT Decrypt) */
#if TC_DES_ENABLE_CFB64
TC_TEST(test_des_cfb64)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[8];

  des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, des_cbc_iv);
  memcpy(buffer, des_test_pt, 8);
  TC_DES_CFB64_encrypt(&ctx, (TC_buffer){buffer, 8});
  munit_assert_memory_equal(8, buffer, des_cfb64_ct);

  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB64_decrypt(&ctx, (TC_buffer){buffer, 8});
  munit_assert_memory_equal(8, buffer, des_test_pt);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_CFB64 */

#if TC_DES_ENABLE_CFB64
/* SP 800-38A section 5.2: CFB64 messages are whole 8-byte segments. A short
 * segment ends the message until a new IV is set. Splitting at multiples of 8
 * matches one call, for single DES and TDEA. */
TC_TEST(test_des_cfb64_short_segment)
{
  const uint8_t* keys[3] = {des_test_key, tdes2_key, tdes3_key};
  const size_t keylens[3] = {TC_DES_KEYLEN, TC_DES_KEYLEN_2KEY, TC_DES_KEYLEN_3KEY};
  const size_t key_count = TC_DES_ENABLE_TDES ? 3 : 1;
  size_t k;

  for (k = 0; k < key_count; ++k) {
    struct TC_DES_ctx ctx;
    uint8_t oneshot[19];
    uint8_t split[19];
    uint8_t saved[19];
    uint8_t saved_iv[TC_DES_BLOCKLEN];
    size_t i;
    for (i = 0; i < sizeof oneshot; ++i)
      oneshot[i] = split[i] = (uint8_t)(0x30u + i);

    munit_assert_int(des_init_with_iv(&ctx, keys[k], keylens[k], des_cbc_iv), ==, TC_OK);
    munit_assert_int(TC_DES_CFB64_encrypt(&ctx, (TC_buffer){oneshot, sizeof oneshot}), ==, TC_OK);
    munit_assert_uint8(ctx.cfb64_finished, ==, 1);

    /* Aligned splits followed by a short final segment match one call. */
    munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN}), ==, TC_OK);
    munit_assert_uint8(ctx.cfb64_finished, ==, 0);
    munit_assert_int(TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split, 8}), ==, TC_OK);
    munit_assert_int(TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split + 8, 8}), ==, TC_OK);
    munit_assert_int(TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split + 16, 3}), ==, TC_OK);
    munit_assert_memory_equal(sizeof split, split, oneshot);

    /* After a short segment every CFB64 call fails and changes nothing. */
    memcpy(saved, split, sizeof saved);
    memcpy(saved_iv, ctx.iv, sizeof saved_iv);
    munit_assert_int(TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split, 8}), ==, TC_ERROR);
    munit_assert_int(TC_DES_CFB64_decrypt(&ctx, (TC_buffer){split, 8}), ==, TC_ERROR);
    munit_assert_int(TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split, 0}), ==, TC_ERROR);
    munit_assert_memory_equal(sizeof split, split, saved);
    munit_assert_memory_equal(sizeof saved_iv, ctx.iv, saved_iv);

    /* A non-aligned split (3 + 5) is rejected at the second call. */
    munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN}), ==, TC_OK);
    munit_assert_int(TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split, 3}), ==, TC_OK);
    munit_assert_int(TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split + 3, 5}), ==, TC_ERROR);

    /* Decryption follows the same rule and inverts the one-call ciphertext. */
    munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN}), ==, TC_OK);
    munit_assert_int(TC_DES_CFB64_decrypt(&ctx, (TC_buffer){oneshot, 16}), ==, TC_OK);
    munit_assert_int(TC_DES_CFB64_decrypt(&ctx, (TC_buffer){oneshot + 16, 3}), ==, TC_OK);
    munit_assert_int(TC_DES_CFB64_decrypt(&ctx, (TC_buffer){oneshot, 1}), ==, TC_ERROR);
    for (i = 0; i < sizeof oneshot; ++i)
      munit_assert_uint8(oneshot[i], ==, (uint8_t)(0x30u + i));

    /* A fresh init also starts a new message. */
    munit_assert_int(des_init_with_iv(&ctx, keys[k], keylens[k], des_cbc_iv), ==, TC_OK);
    munit_assert_int(TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split, 8}), ==, TC_OK);
    TC_DES_ctx_clear(&ctx);
  }
  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_CFB64 */

/* 4C. Single DES CFB8 (KAT Encrypt, KAT Decrypt) */
#if TC_DES_ENABLE_CFB8
TC_TEST(test_des_cfb8)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[8];

  des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, des_cbc_iv);
  memcpy(buffer, des_test_pt, 8);
  TC_DES_CFB8_encrypt(&ctx, (TC_buffer){buffer, 8});
  munit_assert_memory_equal(8, buffer, des_cfb8_ct);

  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB8_decrypt(&ctx, (TC_buffer){buffer, 8});
  munit_assert_memory_equal(8, buffer, des_test_pt);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_CFB8 */

/* 4D. Single DES CFB1: NIST CAVP TCFB1vartext.rsp single-bit cases + roundtrip */
#if TC_DES_ENABLE_CFB1
TC_TEST(test_des_cfb1)
{
  struct TC_DES_ctx ctx;

  /* TCFB1vartext.rsp COUNT 0: KEYs=0101010101010101 IV=8000000000000000 PT=0 -> CT=1 */
  const uint8_t weak_key[8] = {0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};
  const uint8_t iv0[8] = {0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  const uint8_t iv2[8] = {0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  uint8_t bits[1];

  bits[0] = 0x00;
  des_init_with_iv(&ctx, weak_key, TC_DES_KEYLEN, iv0);
  TC_DES_CFB1_encrypt(&ctx, (TC_buffer){bits, ((1) / 8u + ((1) % 8u != 0))}, 1);
  munit_assert_uint8(bits[0] >> 7, ==, 1);

  /* COUNT 2: IV=2000000000000000 PT=0 -> CT=0 */
  bits[0] = 0x00;
  TC_DES_set_iv(&ctx, (TC_bytes){iv2, TC_DES_BLOCKLEN});
  TC_DES_CFB1_encrypt(&ctx, (TC_buffer){bits, ((1) / 8u + ((1) % 8u != 0))}, 1);
  munit_assert_uint8(bits[0] >> 7, ==, 0);

  /* Multi-bit roundtrip with an arbitrary key */
  uint8_t stream[3] = {0xa5, 0x3c, 0x80};
  uint8_t original[3];
  memcpy(original, stream, 3);
  des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, des_cbc_iv);
  TC_DES_CFB1_encrypt(&ctx, (TC_buffer){stream, ((17) / 8u + ((17) % 8u != 0))}, 17);
  munit_assert_memory_not_equal(3, stream, original);
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB1_decrypt(&ctx, (TC_buffer){stream, ((17) / 8u + ((17) % 8u != 0))}, 17);
  munit_assert_memory_equal(3, stream, original);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_CFB1 */

/* 4E. 3-Key 3DES OFB / CFB64 / CFB8 (KAT + Decrypt) */
#if TC_DES_ENABLE_TDES &&                                                                          \
    (TC_DES_ENABLE_OFB || TC_DES_ENABLE_CFB64 || TC_DES_ENABLE_CFB8 || TC_DES_ENABLE_CFB1)
TC_TEST(test_tdes3_feedback_modes)
{
  struct TC_DES_ctx ctx;
  uint8_t buffer[16];

  /* OFB */
  des_init_with_iv(&ctx, tdes3_key, 24, des_cbc_iv);
  memcpy(buffer, tdes3_pt, 16);
  TC_DES_OFB_crypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes3_ofb_ct);
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_OFB_crypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes3_pt);

  /* CFB64 */
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB64_encrypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes3_cfb64_ct);
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB64_decrypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes3_pt);

  /* CFB8 */
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB8_encrypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes3_cfb8_ct);
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB8_decrypt(&ctx, (TC_buffer){buffer, 16});
  munit_assert_memory_equal(16, buffer, tdes3_pt);

  /* CFB1 roundtrip. The CAVP files cover the CFB1 KAT. */
  uint8_t stream[2] = {0x5a, 0xc0};
  uint8_t original[2];
  memcpy(original, stream, 2);
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB1_encrypt(&ctx, (TC_buffer){stream, ((10) / 8u + ((10) % 8u != 0))}, 10);
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB1_decrypt(&ctx, (TC_buffer){stream, ((10) / 8u + ((10) % 8u != 0))}, 10);
  munit_assert_memory_equal(2, stream, original);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_TDES && (TC_DES_ENABLE_OFB || TC_DES_ENABLE_CFB64 || TC_DES_ENABLE_CFB8 || TC_DES_ENABLE_CFB1) */

/* 4F. Cross-call chaining: split calls must equal one-shot output */
#if TC_DES_ENABLE_TDES &&                                                                          \
    (TC_DES_ENABLE_OFB || TC_DES_ENABLE_CFB64 || TC_DES_ENABLE_CFB8 || TC_DES_ENABLE_CFB1)
TC_TEST(test_feedback_mode_chaining)
{
  struct TC_DES_ctx ctx;
  uint8_t oneshot[16];
  uint8_t split[16];

  /* CFB64 */
  memcpy(oneshot, tdes3_pt, 16);
  memcpy(split, tdes3_pt, 16);
  des_init_with_iv(&ctx, tdes3_key, 24, des_cbc_iv);
  TC_DES_CFB64_encrypt(&ctx, (TC_buffer){oneshot, 16});
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split, 8});
  TC_DES_CFB64_encrypt(&ctx, (TC_buffer){split + 8, 8});
  munit_assert_memory_equal(16, split, oneshot);

  /* CFB8 */
  memcpy(oneshot, tdes3_pt, 16);
  memcpy(split, tdes3_pt, 16);
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB8_encrypt(&ctx, (TC_buffer){oneshot, 16});
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB8_encrypt(&ctx, (TC_buffer){split, 5});
  TC_DES_CFB8_encrypt(&ctx, (TC_buffer){split + 5, 11});
  munit_assert_memory_equal(16, split, oneshot);

  /* OFB */
  memcpy(oneshot, tdes3_pt, 16);
  memcpy(split, tdes3_pt, 16);
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_OFB_crypt(&ctx, (TC_buffer){oneshot, 16});
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_OFB_crypt(&ctx, (TC_buffer){split, 3});
  TC_DES_OFB_crypt(&ctx, (TC_buffer){split + 3, 13});
  munit_assert_memory_equal(16, split, oneshot);

  /* CFB1: 16 bits one-shot vs two 8-bit calls (split only on byte boundaries) */
  uint8_t bits_oneshot[2] = {0x96, 0x3d};
  uint8_t bits_split[2] = {0x96, 0x3d};
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB1_encrypt(&ctx, (TC_buffer){bits_oneshot, ((16) / 8u + ((16) % 8u != 0))}, 16);
  TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN});
  TC_DES_CFB1_encrypt(&ctx, (TC_buffer){bits_split, ((8) / 8u + ((8) % 8u != 0))}, 8);
  TC_DES_CFB1_encrypt(&ctx, (TC_buffer){bits_split + 1, ((8) / 8u + ((8) % 8u != 0))}, 8);
  munit_assert_memory_equal(2, bits_split, bits_oneshot);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_TDES && (TC_DES_ENABLE_OFB || TC_DES_ENABLE_CFB64 || TC_DES_ENABLE_CFB8 || TC_DES_ENABLE_CFB1) */

/* ========================================================================= */
/* Additional Cryptographic & Protocol Tests                                 */
/* ========================================================================= */

/* Equivalence Test: 3DES with K1=K2=K3 equals Single DES */
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_ECB
TC_TEST(test_tdes_single_des_equivalence)
{
  struct TC_DES_ctx single_ctx;
  struct TC_DES_ctx tdes_ctx;

  uint8_t key3[24];
  memcpy(key3, des_test_key, 8);
  memcpy(key3 + 8, des_test_key, 8);
  memcpy(key3 + 16, des_test_key, 8);

  TC_DES_init(&single_ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN});
  TC_DES_init(&tdes_ctx, (TC_bytes){key3, 24});

  uint8_t buf_single[8];
  uint8_t buf_tdes[8];

  memcpy(buf_single, des_test_pt, 8);
  memcpy(buf_tdes, des_test_pt, 8);

  TC_DES_ECB_encrypt(&single_ctx, (TC_buffer){buf_single, TC_DES_BLOCKLEN});
  TC_DES_ECB_encrypt(&tdes_ctx, (TC_buffer){buf_tdes, TC_DES_BLOCKLEN});

  munit_assert_memory_equal(8, buf_single, buf_tdes);
  munit_assert_memory_equal(8, buf_single, des_test_ct);

  /* Decryption Equivalence */
  TC_DES_ECB_decrypt(&single_ctx, (TC_buffer){buf_single, TC_DES_BLOCKLEN});
  TC_DES_ECB_decrypt(&tdes_ctx, (TC_buffer){buf_tdes, TC_DES_BLOCKLEN});
  munit_assert_memory_equal(8, buf_single, buf_tdes);
  munit_assert_memory_equal(8, buf_single, des_test_pt);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_TDES && TC_DES_ENABLE_ECB */

#if TC_DES_ENABLE_CMAC
/* OpenSSL-cross-checked KATs (des-cbc / des-ede-cbc / des-ede3-cbc from the OpenSSL legacy provider). */
/* Keep this exact message paired with the checked-in known-answer tag. */
static const uint8_t cmac_kat_msg[] = "tiny-DES-c CMAC Test!";
static const uint8_t cmac_kat_des[8] = {0x0a, 0xa5, 0xf5, 0xff, 0x35, 0xe8, 0x9f, 0x6a};
static const uint8_t cmac_kat_tdes2[8] = {0x3c, 0xc1, 0x01, 0x09, 0xae, 0x58, 0xa5, 0xa6};
static const uint8_t cmac_kat_tdes3[8] = {0xea, 0x5e, 0x07, 0x9a, 0xac, 0x25, 0x18, 0xe9};
static const uint8_t cmac_kat_des_empty[8] = {0x86, 0xf7, 0x9c, 0x13, 0xfd, 0x30, 0x6e, 0x67};
static const uint8_t cmac_kat_tdes2_empty[8] = {0x79, 0xce, 0x52, 0xa7, 0xf7, 0x86, 0xa9, 0x60};
static const uint8_t cmac_kat_tdes3_empty[8] = {0x7d, 0xb0, 0xd3, 0x7d, 0xf9, 0x36, 0xc5, 0x50};

/* CMAC Tests (NIST SP 800-38B) */
TC_TEST(test_des_cmac)
{
  uint8_t cmac1[8], cmac2[8], cmac3[8], cmac_empty[8], bad[8];
  size_t msglen = sizeof(cmac_kat_msg) - 1;

  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC((TC_bytes){des_test_key, 8}, (TC_bytes){cmac_kat_msg, msglen},
                               (TC_buffer){cmac1, 8}));
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC((TC_bytes){tdes2_key, 16}, (TC_bytes){cmac_kat_msg, msglen},
                               (TC_buffer){cmac2, 8}));
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC((TC_bytes){tdes3_key, 24}, (TC_bytes){cmac_kat_msg, msglen},
                               (TC_buffer){cmac3, 8}));
  munit_assert_memory_equal(8, cmac1, cmac_kat_des);
  munit_assert_memory_equal(8, cmac2, cmac_kat_tdes2);
  munit_assert_memory_equal(8, cmac3, cmac_kat_tdes3);

  munit_assert_int(
      TC_OK, ==,
      TC_DES_CMAC((TC_bytes){des_test_key, 8}, (TC_bytes){NULL, 0}, (TC_buffer){cmac_empty, 8}));
  munit_assert_memory_equal(8, cmac_empty, cmac_kat_des_empty);
  munit_assert_int(
      TC_OK, ==,
      TC_DES_CMAC((TC_bytes){tdes2_key, 16}, (TC_bytes){NULL, 0}, (TC_buffer){cmac_empty, 8}));
  munit_assert_memory_equal(8, cmac_empty, cmac_kat_tdes2_empty);
  munit_assert_int(
      TC_OK, ==,
      TC_DES_CMAC((TC_bytes){tdes3_key, 24}, (TC_bytes){NULL, 0}, (TC_buffer){cmac_empty, 8}));
  munit_assert_memory_equal(8, cmac_empty, cmac_kat_tdes3_empty);

  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC_verify((TC_bytes){tdes2_key, 16}, (TC_bytes){cmac_kat_msg, msglen},
                                      (TC_bytes){cmac2, 8}));
  memcpy(bad, cmac2, 8);
  bad[0] ^= 0x01U;
  munit_assert_int(TC_MISMATCH, ==,
                   TC_DES_CMAC_verify((TC_bytes){tdes2_key, 16}, (TC_bytes){cmac_kat_msg, msglen},
                                      (TC_bytes){bad, 8}));

  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC((TC_bytes){des_test_key, 10}, (TC_bytes){cmac_kat_msg, msglen},
                               (TC_buffer){cmac1, 8}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC((TC_bytes){des_test_key, 8}, (TC_bytes){cmac_kat_msg, msglen},
                               (TC_buffer){cmac1, 0}));

  return MUNIT_OK;
}

/* The default entry points take TC_MIN_TAG_LEN..8 bytes and the _short_tag
 * forms take 1..TC_MIN_TAG_LEN - 1 (SP 800-38B Appendix A.2). A rejected
 * length leaves the tag buffer unchanged. */
TC_TEST(test_des_cmac_tag_policy)
{
  const size_t msglen = sizeof(cmac_kat_msg) - 1;
  const size_t below = TC_MIN_TAG_LEN - 1u;
  uint8_t tag[8], bad[8];

  /* Default entry: min - 1 is rejected, min is accepted. */
  memset(tag, 0xa5, sizeof(tag));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC((TC_bytes){tdes2_key, 16}, (TC_bytes){cmac_kat_msg, msglen},
                               (TC_buffer){tag, below}));
  munit_assert_true(tc_test_all_value(tag, sizeof(tag), 0xa5));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_verify((TC_bytes){tdes2_key, 16}, (TC_bytes){cmac_kat_msg, msglen},
                                      (TC_bytes){cmac_kat_tdes2, below}));
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC((TC_bytes){tdes2_key, 16}, (TC_bytes){cmac_kat_msg, msglen},
                               (TC_buffer){tag, TC_MIN_TAG_LEN}));
  munit_assert_memory_equal(TC_MIN_TAG_LEN, tag, cmac_kat_tdes2);
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC_verify((TC_bytes){tdes2_key, 16}, (TC_bytes){cmac_kat_msg, msglen},
                                      (TC_bytes){cmac_kat_tdes2, TC_MIN_TAG_LEN}));

  /* Short-tag entry: 0 and min are rejected with the tag unchanged. */
  memset(tag, 0xa5, sizeof(tag));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_short_tag((TC_bytes){tdes2_key, 16},
                                         (TC_bytes){cmac_kat_msg, msglen}, (TC_buffer){tag, 0}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_short_tag((TC_bytes){tdes2_key, 16},
                                         (TC_bytes){cmac_kat_msg, msglen},
                                         (TC_buffer){tag, TC_MIN_TAG_LEN}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_short_tag((TC_bytes){tdes2_key, 10},
                                         (TC_bytes){cmac_kat_msg, msglen},
                                         (TC_buffer){tag, below}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_short_tag((TC_bytes){NULL, 16}, (TC_bytes){cmac_kat_msg, msglen},
                                         (TC_buffer){tag, below}));
  munit_assert_true(tc_test_all_value(tag, sizeof(tag), 0xa5));

  /* A NULL tag with an accepted length is rejected before the MAC runs. */
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC((TC_bytes){tdes2_key, 16}, (TC_bytes){cmac_kat_msg, msglen},
                               (TC_buffer){NULL, TC_MIN_TAG_LEN}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_short_tag((TC_bytes){tdes2_key, 16},
                                         (TC_bytes){cmac_kat_msg, msglen}, (TC_buffer){NULL, 1}));

  /* Short-tag entry: 1 and min - 1 give the leading bytes of the full tag. */
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC_short_tag((TC_bytes){tdes2_key, 16},
                                         (TC_bytes){cmac_kat_msg, msglen}, (TC_buffer){tag, 1}));
  munit_assert_uint8(tag[0], ==, cmac_kat_tdes2[0]);
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC_short_tag((TC_bytes){tdes2_key, 16},
                                         (TC_bytes){cmac_kat_msg, msglen},
                                         (TC_buffer){tag, below}));
  munit_assert_memory_equal(below, tag, cmac_kat_tdes2);
  munit_assert_true(tc_test_all_value(tag + below, sizeof(tag) - below, 0xa5));

  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC_verify_short_tag((TC_bytes){tdes2_key, 16},
                                                (TC_bytes){cmac_kat_msg, msglen},
                                                (TC_bytes){cmac_kat_tdes2, below}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_verify_short_tag((TC_bytes){tdes2_key, 16},
                                                (TC_bytes){cmac_kat_msg, msglen},
                                                (TC_bytes){cmac_kat_tdes2, TC_MIN_TAG_LEN}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_verify_short_tag((TC_bytes){tdes2_key, 16},
                                                (TC_bytes){cmac_kat_msg, msglen},
                                                (TC_bytes){NULL, below}));
  memcpy(bad, cmac_kat_tdes2, sizeof(bad));
  bad[below - 1u] ^= 0x01u;
  munit_assert_int(TC_MISMATCH, ==,
                   TC_DES_CMAC_verify_short_tag((TC_bytes){tdes2_key, 16},
                                                (TC_bytes){cmac_kat_msg, msglen},
                                                (TC_bytes){bad, below}));
  return MUNIT_OK;
}

/* Streaming context must match the one-shot for every split pattern and
   key length, including an empty message and block-aligned messages. */
TC_TEST(test_des_cmac_streaming)
{
  static const size_t lengths[] = {0, 1, 7, 8, 9, 16, 21, 24, 50};
  static const size_t splits[] = {1, 7, 8, 9, 20};
  const uint8_t* keys[3];
  size_t keylens[3];
  uint8_t msg[50];
  uint8_t expected[8], tag[8];
  struct TC_DES_CMAC_ctx ctx;
  size_t ki, li, si, i;

  keys[0] = des_test_key;
  keylens[0] = 8;
  keys[1] = tdes2_key;
  keylens[1] = 16;
  keys[2] = tdes3_key;
  keylens[2] = 24;
  for (i = 0; i < sizeof(msg); ++i)
    msg[i] = (uint8_t)(i * 13u + 5u);

  for (ki = 0; ki < 3; ++ki) {
    for (li = 0; li < sizeof(lengths) / sizeof(lengths[0]); ++li) {
      const size_t len = lengths[li];
      munit_assert_int(TC_OK, ==,
                       TC_DES_CMAC((TC_bytes){keys[ki], keylens[ki]}, (TC_bytes){msg, len},
                                   (TC_buffer){expected, 8}));

      munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){keys[ki], keylens[ki]}));
      munit_assert_int(TC_OK, ==, TC_DES_CMAC_update(&ctx, (TC_bytes){msg, len}));
      munit_assert_int(TC_OK, ==, TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}));
      munit_assert_memory_equal(8, tag, expected);

      for (si = 0; si < sizeof(splits) / sizeof(splits[0]); ++si) {
        size_t pos = 0;
        munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){keys[ki], keylens[ki]}));
        while (pos < len) {
          const size_t take = (len - pos) < splits[si] ? (len - pos) : splits[si];
          munit_assert_int(TC_OK, ==, TC_DES_CMAC_update(&ctx, (TC_bytes){msg + pos, take}));
          pos += take;
        }
        munit_assert_int(TC_OK, ==, TC_DES_CMAC_update(&ctx, (TC_bytes){NULL, 0}));
        munit_assert_int(TC_OK, ==, TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}));
        munit_assert_memory_equal(8, tag, expected);
      }
    }
  }

  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_init(NULL, (TC_bytes){des_test_key, 8}));
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){NULL, 8}));
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){des_test_key, 12}));
  memset(&ctx, 0, sizeof ctx);
  munit_assert_int(TC_DES_CMAC_update(&ctx, (TC_bytes){msg, 1}), ==, TC_ERROR);
  munit_assert_int(TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}), ==, TC_ERROR);
  munit_assert_int(TC_DES_CMAC_init(&ctx, (TC_bytes){des_test_key, 8}), ==, TC_OK);
  munit_assert_int(TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}), ==, TC_OK);
  munit_assert_int(TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}), ==, TC_ERROR);
  TC_DES_CMAC_ctx_clear(&ctx);
  munit_assert_int(TC_DES_CMAC_update(&ctx, (TC_bytes){msg, 1}), ==, TC_ERROR);
  TC_DES_CMAC_ctx_clear(NULL);

  return MUNIT_OK;
}

/* Degenerate Single-DES key (8 bytes) == 2-Key 3DES key with K1=K2 */
TC_TEST(test_des_cmac_single_des_matches_2k3des_degenerate)
{
  uint8_t key8[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
  uint8_t key16[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                       0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
  uint8_t message[8] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33};
  static const uint8_t expected[8] = {0x25, 0xf8, 0xaf, 0xb2, 0x45, 0xd1, 0x53, 0x88};

  uint8_t mac8[8], mac16[8];
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC((TC_bytes){key8, sizeof(key8)}, (TC_bytes){message, sizeof(message)},
                               (TC_buffer){mac8, 8}));
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC((TC_bytes){key16, sizeof(key16)},
                               (TC_bytes){message, sizeof(message)}, (TC_buffer){mac16, 8}));
  munit_assert_memory_equal(8, mac8, mac16);
  munit_assert_memory_equal(8, mac8, expected);

  return MUNIT_OK;
}
#endif /* TC_DES_ENABLE_CMAC */

/* Negative classical API cases */
TC_TEST(test_des_api_errors)
{
  {
    struct TC_DES_ctx ctx = {0};
    uint8_t block[TC_DES_BLOCKLEN] = {1};
    uint8_t saved[TC_DES_BLOCKLEN];
    memcpy(saved, block, sizeof block);
#if TC_DES_ENABLE_ECB
    munit_assert_int(TC_DES_ECB_encrypt(&ctx, (TC_buffer){block, TC_DES_BLOCKLEN}), ==, TC_ERROR);
#endif
#if TC_DES_ENABLE_CBC
    munit_assert_int(TC_DES_CBC_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_ERROR);
#endif
#if TC_DES_ENABLE_CTR
    munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_ERROR);
#endif
#if TC_DES_ENABLE_OFB
    munit_assert_int(TC_DES_OFB_crypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_ERROR);
#endif
    munit_assert_memory_equal(sizeof block, block, saved);
    munit_assert_int(TC_DES_init(&ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN}), ==, TC_OK);
    TC_DES_ctx_clear(&ctx);
#if TC_DES_ENABLE_ECB
    munit_assert_int(TC_DES_ECB_encrypt(&ctx, (TC_buffer){block, TC_DES_BLOCKLEN}), ==, TC_ERROR);
#endif
    munit_assert_int(TC_DES_init(&ctx, (TC_bytes){NULL, TC_DES_KEYLEN}), ==, TC_ERROR);
  }

#if TC_DES_ENABLE_CBC
  {
    struct TC_DES_ctx ctx;
    uint8_t buf[16] = {0};
    des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, des_cbc_iv);
    munit_assert_int(TC_ERROR, ==, TC_DES_CBC_encrypt(&ctx, (TC_buffer){buf, 7}));
    munit_assert_int(TC_ERROR, ==, TC_DES_CBC_decrypt(&ctx, (TC_buffer){buf, 1}));
    munit_assert_int(TC_OK, ==, TC_DES_CBC_encrypt(&ctx, (TC_buffer){buf, 0}));
  }
#endif

#if TC_DES_ENABLE_CTR
  {
    struct TC_DES_ctx ctx;
    uint8_t buf[16];
    uint8_t iv_max[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    uint8_t iv_saved[8];
    memset(buf, 0x5a, sizeof(buf));
    des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, iv_max);
    memcpy(iv_saved, ctx.iv, 8);
    /* One block from all-ones wraps the counter after the block; one block OK. */
    munit_assert_int(TC_OK, ==, TC_DES_CTR_crypt(&ctx, (TC_buffer){buf, 8}));
    /* Restore max IV and request two blocks: wrap mid-request. */
    TC_DES_set_iv(&ctx, (TC_bytes){iv_max, TC_DES_BLOCKLEN});
    munit_assert_int(TC_ERROR, ==, TC_DES_CTR_crypt(&ctx, (TC_buffer){buf, 16}));
    munit_assert_memory_equal(8, ctx.iv, iv_max);
  }
#endif

  {
    /* The key length selects the cipher. A failed re-init wipes the old key. */
    static const size_t bad_lengths[] = {0, 7, 9, 12, 15, 17, 23, 25, 32};
    struct TC_DES_ctx ctx;
    uint8_t junk[32] = {0};
    size_t i;
    for (i = 0; i < sizeof bad_lengths / sizeof bad_lengths[0]; ++i) {
      munit_assert_int(TC_OK, ==, TC_DES_init(&ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN}));
      munit_assert_int(TC_ERROR, ==, TC_DES_init(&ctx, (TC_bytes){junk, bad_lengths[i]}));
      munit_assert_uint8(ctx.active, ==, 0);
    }
#if TC_DES_ENABLE_TDES
    munit_assert_int(TC_OK, ==, TC_DES_init(&ctx, (TC_bytes){tdes2_key, TC_DES_KEYLEN_2KEY}));
    munit_assert_uint8(ctx.triple, ==, 1);
    munit_assert_int(TC_OK, ==, TC_DES_init(&ctx, (TC_bytes){tdes3_key, TC_DES_KEYLEN_3KEY}));
    munit_assert_uint8(ctx.triple, ==, 1);
#else
    munit_assert_int(TC_ERROR, ==, TC_DES_init(&ctx, (TC_bytes){tdes2_key, TC_DES_KEYLEN_2KEY}));
    munit_assert_int(TC_ERROR, ==, TC_DES_init(&ctx, (TC_bytes){tdes3_key, TC_DES_KEYLEN_3KEY}));
#endif
    munit_assert_int(TC_OK, ==, TC_DES_init(&ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN}));
    munit_assert_uint8(ctx.triple, ==, 0);
    munit_assert_int(TC_ERROR, ==, TC_DES_init(NULL, (TC_bytes){des_test_key, TC_DES_KEYLEN}));
#if TC_DES_NEEDS_IV
    munit_assert_int(TC_ERROR, ==, TC_DES_set_iv(&ctx, (TC_bytes){NULL, TC_DES_BLOCKLEN}));
    munit_assert_uint8(ctx.active, ==, 1);
    TC_DES_ctx_clear(&ctx);
    munit_assert_int(TC_ERROR, ==, TC_DES_set_iv(&ctx, (TC_bytes){des_cbc_iv, TC_DES_BLOCKLEN}));
#endif
    TC_DES_ctx_clear(&ctx);
  }

  return MUNIT_OK;
}

/* Every mode entry rejects a NULL buffer with a nonzero length and leaves the
 * context unchanged. A NULL buffer with length 0 is an empty request. */
#if TC_DES_ENABLE_CBC || TC_DES_ENABLE_CTR || TC_DES_ENABLE_OFB || TC_DES_ENABLE_CFB1 ||           \
    TC_DES_ENABLE_CFB8 || TC_DES_ENABLE_CFB64
/* Compare every context field. */
static void assert_des_ctx_equal(const struct TC_DES_ctx* a, const struct TC_DES_ctx* b)
{
  munit_assert_memory_equal(sizeof a->schedule, a->schedule, b->schedule);
  munit_assert_uint8(a->triple, ==, b->triple);
  munit_assert_uint8(a->active, ==, b->active);
  munit_assert_memory_equal(sizeof a->iv, a->iv, b->iv);
  munit_assert_uint8(a->iv_loaded, ==, b->iv_loaded);
#if TC_DES_ENABLE_CTR
  munit_assert_memory_equal(sizeof a->ctr_stream, a->ctr_stream, b->ctr_stream);
  munit_assert_uint8(a->ctr_pos, ==, b->ctr_pos);
  munit_assert_uint8(a->ctr_exhausted, ==, b->ctr_exhausted);
#endif
#if TC_DES_ENABLE_OFB
  munit_assert_uint8(a->ofb_pos, ==, b->ofb_pos);
#endif
#if TC_DES_ENABLE_CFB64
  munit_assert_uint8(a->cfb64_finished, ==, b->cfb64_finished);
#endif
}

TC_TEST(test_des_null_buffers)
{
  static const uint8_t iv[TC_DES_BLOCKLEN] = {1, 2, 3, 4, 5, 6, 7, 8};
  const uint8_t* keys[3] = {des_test_key, tdes2_key, tdes3_key};
  const size_t keylens[3] = {TC_DES_KEYLEN, TC_DES_KEYLEN_2KEY, TC_DES_KEYLEN_3KEY};
  const size_t key_count = TC_DES_ENABLE_TDES ? 3 : 1;
  size_t k;

  for (k = 0; k < key_count; ++k) {
    struct TC_DES_ctx ctx;
    struct TC_DES_ctx saved;
    munit_assert_int(TC_OK, ==, des_init_with_iv(&ctx, keys[k], keylens[k], iv));
    memcpy(&saved, &ctx, sizeof ctx);
#if TC_DES_ENABLE_CBC
    munit_assert_int(TC_ERROR, ==, TC_DES_CBC_encrypt(&ctx, (TC_buffer){NULL, 8}));
    munit_assert_int(TC_ERROR, ==, TC_DES_CBC_decrypt(&ctx, (TC_buffer){NULL, 8}));
    munit_assert_int(TC_OK, ==, TC_DES_CBC_encrypt(&ctx, (TC_buffer){NULL, 0}));
#endif
#if TC_DES_ENABLE_CTR
    munit_assert_int(TC_ERROR, ==, TC_DES_CTR_crypt(&ctx, (TC_buffer){NULL, 1}));
    munit_assert_int(TC_OK, ==, TC_DES_CTR_crypt(&ctx, (TC_buffer){NULL, 0}));
#endif
#if TC_DES_ENABLE_CFB64
    munit_assert_int(TC_ERROR, ==, TC_DES_CFB64_encrypt(&ctx, (TC_buffer){NULL, 8}));
    munit_assert_int(TC_ERROR, ==, TC_DES_CFB64_decrypt(&ctx, (TC_buffer){NULL, 3}));
    munit_assert_int(TC_OK, ==, TC_DES_CFB64_encrypt(&ctx, (TC_buffer){NULL, 0}));
#endif
#if TC_DES_ENABLE_CFB8
    munit_assert_int(TC_ERROR, ==, TC_DES_CFB8_encrypt(&ctx, (TC_buffer){NULL, 1}));
    munit_assert_int(TC_ERROR, ==, TC_DES_CFB8_decrypt(&ctx, (TC_buffer){NULL, 1}));
    munit_assert_int(TC_OK, ==, TC_DES_CFB8_decrypt(&ctx, (TC_buffer){NULL, 0}));
#endif
#if TC_DES_ENABLE_CFB1
    munit_assert_int(TC_ERROR, ==,
                     TC_DES_CFB1_encrypt(&ctx, (TC_buffer){NULL, ((1) / 8u + ((1) % 8u != 0))}, 1));
    munit_assert_int(TC_ERROR, ==,
                     TC_DES_CFB1_decrypt(&ctx, (TC_buffer){NULL, ((1) / 8u + ((1) % 8u != 0))}, 1));
    munit_assert_int(TC_OK, ==,
                     TC_DES_CFB1_encrypt(&ctx, (TC_buffer){NULL, ((0) / 8u + ((0) % 8u != 0))}, 0));
#endif
#if TC_DES_ENABLE_OFB
    munit_assert_int(TC_ERROR, ==, TC_DES_OFB_crypt(&ctx, (TC_buffer){NULL, 1}));
    munit_assert_int(TC_OK, ==, TC_DES_OFB_crypt(&ctx, (TC_buffer){NULL, 0}));
#endif
    assert_des_ctx_equal(&ctx, &saved);
    TC_DES_ctx_clear(&ctx);
  }
  return MUNIT_OK;
}

typedef TC_status (*des_mode_fn)(struct TC_DES_ctx* ctx, TC_buffer buf, size_t length);

#define DES_BYTE_MODE_ADAPTER(adapter, mode)                                                       \
  static TC_status adapter(struct TC_DES_ctx* ctx, TC_buffer buf, size_t length)                   \
  {                                                                                                \
    (void)length;                                                                                  \
    return mode(ctx, buf);                                                                         \
  }

#if TC_DES_ENABLE_CBC
DES_BYTE_MODE_ADAPTER(des_cbc_encrypt, TC_DES_CBC_encrypt)
DES_BYTE_MODE_ADAPTER(des_cbc_decrypt, TC_DES_CBC_decrypt)
DES_BYTE_MODE_ADAPTER(des_cbc_encrypt_inverse, TC_DES_CBC_encrypt_inverse)
DES_BYTE_MODE_ADAPTER(des_cbc_decrypt_inverse, TC_DES_CBC_decrypt_inverse)
#endif
#if TC_DES_ENABLE_CTR
DES_BYTE_MODE_ADAPTER(des_ctr_crypt, TC_DES_CTR_crypt)
#endif
#if TC_DES_ENABLE_CFB64
DES_BYTE_MODE_ADAPTER(des_cfb64_encrypt, TC_DES_CFB64_encrypt)
DES_BYTE_MODE_ADAPTER(des_cfb64_decrypt, TC_DES_CFB64_decrypt)
#endif
#if TC_DES_ENABLE_CFB8
DES_BYTE_MODE_ADAPTER(des_cfb8_encrypt, TC_DES_CFB8_encrypt)
DES_BYTE_MODE_ADAPTER(des_cfb8_decrypt, TC_DES_CFB8_decrypt)
#endif
#if TC_DES_ENABLE_CFB1
static TC_status des_cfb1_encrypt(struct TC_DES_ctx* ctx, TC_buffer buf, size_t bits)
{
  return TC_DES_CFB1_encrypt(ctx, buf, bits);
}
static TC_status des_cfb1_decrypt(struct TC_DES_ctx* ctx, TC_buffer buf, size_t bits)
{
  return TC_DES_CFB1_decrypt(ctx, buf, bits);
}
#endif
#if TC_DES_ENABLE_OFB
DES_BYTE_MODE_ADAPTER(des_ofb_crypt, TC_DES_OFB_crypt)
#endif

/* A buffer that overlaps the context would overwrite the subkeys or the
 * feedback register while the mode reads them. Each mode rejects it and
 * leaves the context and the neighbouring bytes unchanged. length is in the
 * mode's unit and touches bytes bytes, at most TC_DES_BLOCKLEN. */
static void check_des_mode_overlap(des_mode_fn mode, size_t length, size_t bytes)
{
  static const uint8_t iv[TC_DES_BLOCKLEN] = {1, 2, 3, 4, 5, 6, 7, 8};
  struct {
    uint8_t before[TC_DES_BLOCKLEN];
    struct TC_DES_ctx ctx;
  } frame;
  struct TC_DES_ctx saved;
  uint8_t before[TC_DES_BLOCKLEN];
  /* The last span ends on the first context byte. */
  uint8_t* const inside[] = {frame.ctx.iv, (uint8_t*)frame.ctx.schedule[0],
                             frame.before + sizeof frame.before + 1 - bytes};
  size_t i;

  munit_assert_int(TC_OK, ==, des_init_with_iv(&frame.ctx, des_test_key, TC_DES_KEYLEN, iv));
  memset(frame.before, 0x5a, sizeof frame.before);
  memcpy(before, frame.before, sizeof before);
  memcpy(&saved, &frame.ctx, sizeof saved);
  for (i = 0; i < sizeof inside / sizeof inside[0]; ++i) {
    munit_assert_int(TC_ERROR, ==, mode(&frame.ctx, (TC_buffer){inside[i], bytes}, length));
    assert_des_ctx_equal(&frame.ctx, &saved);
    munit_assert_memory_equal(sizeof before, frame.before, before);
  }
  TC_DES_ctx_clear(&frame.ctx);
}

/* An IV mode called before TC_DES_set_iv would encrypt under a fixed zero
 * IV. It must fail and leave buf and ctx unchanged, including for an empty
 * request, and work once an IV is loaded. length is in the mode's unit and
 * touches bytes bytes, at most 2 * TC_DES_BLOCKLEN. */
static void check_des_mode_requires_iv(des_mode_fn mode, size_t length, size_t bytes)
{
  static const uint8_t iv[TC_DES_BLOCKLEN] = {1, 2, 3, 4, 5, 6, 7, 8};
  struct TC_DES_ctx ctx;
  struct TC_DES_ctx saved;
  uint8_t buf[2 * TC_DES_BLOCKLEN];
  uint8_t before[sizeof buf];

  memset(buf, 0x3c, sizeof buf);
  memcpy(before, buf, sizeof buf);
  munit_assert_int(TC_OK, ==, TC_DES_init(&ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN}));
  memcpy(&saved, &ctx, sizeof saved);
  munit_assert_int(TC_ERROR, ==, mode(&ctx, (TC_buffer){buf, bytes}, length));
  munit_assert_int(TC_ERROR, ==, mode(&ctx, (TC_buffer){NULL, 0}, 0));
  munit_assert_memory_equal(sizeof buf, buf, before);
  assert_des_ctx_equal(&ctx, &saved);

  /* A rejected set_iv loads nothing. */
  munit_assert_int(TC_ERROR, ==, TC_DES_set_iv(&ctx, (TC_bytes){NULL, TC_DES_BLOCKLEN}));
  munit_assert_int(TC_ERROR, ==, mode(&ctx, (TC_buffer){buf, bytes}, length));
  munit_assert_memory_equal(sizeof buf, buf, before);
  assert_des_ctx_equal(&ctx, &saved);

  munit_assert_int(TC_OK, ==, TC_DES_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
  munit_assert_int(TC_OK, ==, mode(&ctx, (TC_buffer){buf, bytes}, length));
  munit_assert_memory_not_equal(bytes, buf, before);

  /* A re-init starts without an IV again. */
  memcpy(buf, before, sizeof buf);
  munit_assert_int(TC_OK, ==, TC_DES_init(&ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN}));
  munit_assert_int(TC_ERROR, ==, mode(&ctx, (TC_buffer){buf, bytes}, length));
  munit_assert_memory_equal(sizeof buf, buf, before);
  TC_DES_ctx_clear(&ctx);
}

TC_TEST(test_des_iv_required)
{
#if TC_DES_ENABLE_CBC
  check_des_mode_requires_iv(des_cbc_encrypt, 2 * TC_DES_BLOCKLEN, 2 * TC_DES_BLOCKLEN);
  check_des_mode_requires_iv(des_cbc_decrypt, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
  check_des_mode_requires_iv(des_cbc_encrypt_inverse, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
  check_des_mode_requires_iv(des_cbc_decrypt_inverse, 2 * TC_DES_BLOCKLEN, 2 * TC_DES_BLOCKLEN);
#endif
#if TC_DES_ENABLE_CTR
  check_des_mode_requires_iv(des_ctr_crypt, 5, 5);
#endif
#if TC_DES_ENABLE_CFB64
  check_des_mode_requires_iv(des_cfb64_encrypt, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
  check_des_mode_requires_iv(des_cfb64_decrypt, 3, 3);
#endif
#if TC_DES_ENABLE_CFB8
  check_des_mode_requires_iv(des_cfb8_encrypt, 9, 9);
  check_des_mode_requires_iv(des_cfb8_decrypt, 1, 1);
#endif
#if TC_DES_ENABLE_CFB1
  /* CFB1 lengths count bits. 57 bits touch 8 bytes. */
  check_des_mode_requires_iv(des_cfb1_encrypt, 57, 8);
  check_des_mode_requires_iv(des_cfb1_decrypt, 57, 8);
#endif
#if TC_DES_ENABLE_OFB
  check_des_mode_requires_iv(des_ofb_crypt, 11, 11);
#endif
  return MUNIT_OK;
}

TC_TEST(test_des_mode_overlap)
{
  static const uint8_t iv[TC_DES_BLOCKLEN] = {8, 7, 6, 5, 4, 3, 2, 1};
  struct TC_DES_ctx ctx;
  struct TC_DES_ctx saved;
#if TC_DES_ENABLE_CBC
  check_des_mode_overlap(des_cbc_encrypt, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
  check_des_mode_overlap(des_cbc_decrypt, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
  check_des_mode_overlap(des_cbc_encrypt_inverse, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
  check_des_mode_overlap(des_cbc_decrypt_inverse, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
#endif
#if TC_DES_ENABLE_CTR
  check_des_mode_overlap(des_ctr_crypt, 1, 1);
  check_des_mode_overlap(des_ctr_crypt, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
#endif
#if TC_DES_ENABLE_CFB64
  check_des_mode_overlap(des_cfb64_encrypt, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
  check_des_mode_overlap(des_cfb64_decrypt, 3, 3);
#endif
#if TC_DES_ENABLE_CFB8
  check_des_mode_overlap(des_cfb8_encrypt, 1, 1);
  check_des_mode_overlap(des_cfb8_decrypt, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
#endif
#if TC_DES_ENABLE_CFB1
  /* CFB1 lengths count bits. 57 bits touch 8 bytes. */
  check_des_mode_overlap(des_cfb1_encrypt, 1, 1);
  check_des_mode_overlap(des_cfb1_decrypt, 57, 8);
#endif
#if TC_DES_ENABLE_OFB
  check_des_mode_overlap(des_ofb_crypt, 1, 1);
  check_des_mode_overlap(des_ofb_crypt, TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
#endif

  /* set_iv copies into ctx->iv. A source inside the context would be an
   * overlapping memcpy or would copy subkey bytes into the IV. */
  munit_assert_int(TC_OK, ==, des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, iv));
  memcpy(&saved, &ctx, sizeof saved);
  munit_assert_int(TC_ERROR, ==, TC_DES_set_iv(&ctx, (TC_bytes){ctx.iv, TC_DES_BLOCKLEN}));
  munit_assert_int(TC_ERROR, ==, TC_DES_set_iv(&ctx, (TC_bytes){ctx.iv + 1, TC_DES_BLOCKLEN}));
  munit_assert_int(
      TC_ERROR, ==,
      TC_DES_set_iv(&ctx, (TC_bytes){(const uint8_t*)ctx.schedule[0], TC_DES_BLOCKLEN}));
  munit_assert_int(TC_ERROR, ==, TC_DES_init(&ctx, (TC_bytes){ctx.iv, TC_DES_KEYLEN}));
#if TC_DES_ENABLE_ECB
  munit_assert_int(
      TC_ERROR, ==,
      TC_DES_ECB_encrypt(&ctx, (TC_buffer){(uint8_t*)ctx.schedule[1], TC_DES_BLOCKLEN}));
  munit_assert_int(TC_ERROR, ==, TC_DES_ECB_decrypt(&ctx, (TC_buffer){ctx.iv, TC_DES_BLOCKLEN}));
#endif
  assert_des_ctx_equal(&ctx, &saved);
  /* An invalid key span is a failed init, which wipes the earlier key. */
  munit_assert_int(TC_ERROR, ==, TC_DES_init(&ctx, (TC_bytes){NULL, TC_DES_KEYLEN}));
  munit_assert_true(tc_test_all_zero(&ctx, sizeof ctx));
  /* A NULL span that reaches past the context is invalid, not an overlap. */
  munit_assert_int(TC_OK, ==, des_init_with_iv(&ctx, des_test_key, TC_DES_KEYLEN, iv));
  munit_assert_int(TC_ERROR, ==, TC_DES_init(&ctx, (TC_bytes){NULL, SIZE_MAX}));
  munit_assert_true(tc_test_all_zero(&ctx, sizeof ctx));
  TC_DES_ctx_clear(&ctx);
  return MUNIT_OK;
}
#endif

#if TC_DES_ENABLE_CMAC
/* Message or tag bytes inside a MAC context change while the MAC runs, and a
 * tag inside it is wiped when final clears the context. */
TC_TEST(test_des_cmac_overlap)
{
  /* after gives a tag that straddles the context end its storage. */
  struct {
    struct TC_DES_CMAC_ctx ctx;
    uint8_t after[TC_DES_CMAC_TAG_MAX];
  } frame;
  struct TC_DES_CMAC_ctx* const ctx = &frame.ctx;
  uint8_t tag[TC_DES_CMAC_TAG_MAX];
  uint8_t saved_mac[TC_DES_BLOCKLEN];
  uint8_t saved_buf[TC_DES_BLOCKLEN];
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN}));
  /* A valid key inside the context fails init and leaves the context alone,
   * as for TC_DES_init. An invalid span still wipes. */
  {
    struct TC_DES_CMAC_ctx saved;
    memcpy(&saved, ctx, sizeof saved);
    munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_init(ctx, (TC_bytes){ctx->mac, TC_DES_KEYLEN}));
    munit_assert_memory_equal(sizeof saved, ctx, &saved);
    munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_init(ctx, (TC_bytes){NULL, SIZE_MAX}));
    munit_assert_true(tc_test_all_zero(ctx, sizeof *ctx));
    munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN}));
  }
  memcpy(saved_mac, ctx->mac, sizeof saved_mac);
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(ctx, (TC_bytes){ctx->k1, TC_DES_BLOCKLEN}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_set_iv(
                       ctx, (TC_bytes){(uint8_t*)&frame + sizeof frame.ctx - 1, TC_DES_BLOCKLEN}));
  munit_assert_memory_equal(sizeof saved_mac, ctx->mac, saved_mac);
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_update(ctx, (TC_bytes){cmac_kat_msg, 3}));
  memcpy(saved_mac, ctx->mac, sizeof saved_mac);
  memcpy(saved_buf, ctx->buf, sizeof saved_buf);
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_update(ctx, (TC_bytes){ctx->buf, 1}));
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_update(ctx, (TC_bytes){ctx->k1, sizeof ctx->k1}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_final(ctx, (TC_buffer){ctx->mac, TC_DES_CMAC_TAG_MAX}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_CMAC_final(ctx, (TC_buffer){(uint8_t*)&frame + sizeof frame.ctx - 1,
                                                      TC_DES_CMAC_TAG_MAX}));
  munit_assert_memory_equal(sizeof saved_mac, ctx->mac, saved_mac);
  munit_assert_memory_equal(sizeof saved_buf, ctx->buf, saved_buf);
  munit_assert_uint8(ctx->buf_len, ==, 3);
  munit_assert_uint8(ctx->active, ==, 1);
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_final(ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}));
  return MUNIT_OK;
}

/* set_iv loads a chaining value in place of the all-zero start of SP 800-38B.
 * For a nonempty message M, the chained tag equals CMAC over D_K(iv) || M. */
TC_TEST(test_des_cmac_chained)
{
  /* Two frames of one 2-key TDEA session, each chained through the previous
   * full tag. */
  static const uint8_t session_key[TC_DES_KEYLEN_2KEY] = {0x56, 0x75, 0xF8, 0x68, 0xC2, 0x8F,
                                                          0x4D, 0x5D, 0xAB, 0x63, 0x6D, 0x20,
                                                          0x76, 0xB3, 0xC7, 0x64};
  static const uint8_t frame1[2] = {0xF5, 0x0F};
  static const uint8_t frame1_tag[TC_DES_BLOCKLEN] = {0x3F, 0xAD, 0xEC, 0x31,
                                                      0x6C, 0xF3, 0xBF, 0xE9};
  static const uint8_t frame2_head[7] = {0x00, 0x01, 0x12, 0x30, 0x33, 0x00, 0x00};
  static const uint8_t frame2_tail[1] = {0x00};
  static const uint8_t frame2_tag[TC_DES_BLOCKLEN] = {0xCD, 0x69, 0x3F, 0x57,
                                                      0x7B, 0x9A, 0x04, 0xF4};
  static const size_t lengths[] = {1, 7, 8, 9, 16, 21};
  const uint8_t* keys[3];
  size_t keylens[3];
  uint8_t iv[TC_DES_BLOCKLEN];
  uint8_t msg[21];
  uint8_t expected[TC_DES_CMAC_TAG_MAX];
  uint8_t tag[TC_DES_CMAC_TAG_MAX];
  struct TC_DES_CMAC_ctx ctx;
  struct TC_DES_CMAC_ctx saved;
  size_t ki, li, i;

  memset(iv, 0, sizeof iv);
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){session_key, sizeof session_key}));
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_update(&ctx, (TC_bytes){frame1, sizeof frame1}));
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}));
  munit_assert_memory_equal(TC_DES_BLOCKLEN, tag, frame1_tag);
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){session_key, sizeof session_key}));
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){tag, TC_DES_BLOCKLEN}));
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC_update(&ctx, (TC_bytes){frame2_head, sizeof frame2_head}));
  munit_assert_int(TC_OK, ==,
                   TC_DES_CMAC_update(&ctx, (TC_bytes){frame2_tail, sizeof frame2_tail}));
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}));
  munit_assert_memory_equal(TC_DES_BLOCKLEN, tag, frame2_tag);

  keys[0] = des_test_key;
  keylens[0] = TC_DES_KEYLEN;
  keys[1] = tdes2_key;
  keylens[1] = TC_DES_KEYLEN_2KEY;
  keys[2] = tdes3_key;
  keylens[2] = TC_DES_KEYLEN_3KEY;
  for (i = 0; i < sizeof(iv); ++i)
    iv[i] = (uint8_t)(0xA5u ^ (i * 37u));
  for (i = 0; i < sizeof(msg); ++i)
    msg[i] = (uint8_t)(i * 17u + 9u);

  for (ki = 0; ki < 3; ++ki) {
    /* An all-zero chaining value reproduces plain CMAC. */
    munit_assert_int(TC_OK, ==,
                     TC_DES_CMAC((TC_bytes){keys[ki], keylens[ki]}, (TC_bytes){msg, sizeof msg},
                                 (TC_buffer){expected, TC_DES_CMAC_TAG_MAX}));
    memset(tag, 0, sizeof tag);
    munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){keys[ki], keylens[ki]}));
    munit_assert_int(TC_OK, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){tag, TC_DES_BLOCKLEN}));
    munit_assert_int(TC_OK, ==, TC_DES_CMAC_update(&ctx, (TC_bytes){msg, sizeof msg}));
    munit_assert_int(TC_OK, ==, TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}));
    munit_assert_memory_equal(TC_DES_CMAC_TAG_MAX, tag, expected);

#if TC_DES_ENABLE_ECB
    if (keylens[ki] == TC_DES_KEYLEN || TC_DES_ENABLE_TDES) {
      struct TC_DES_ctx schedule;
      uint8_t prefixed[TC_DES_BLOCKLEN + sizeof msg];
      uint8_t block[TC_DES_BLOCKLEN];

      munit_assert_int(TC_OK, ==, TC_DES_init(&schedule, (TC_bytes){keys[ki], keylens[ki]}));
      memcpy(prefixed, iv, TC_DES_BLOCKLEN);
      munit_assert_int(TC_OK, ==,
                       TC_DES_ECB_decrypt(&schedule, (TC_buffer){prefixed, TC_DES_BLOCKLEN}));
      for (li = 0; li < sizeof(lengths) / sizeof(lengths[0]); ++li) {
        const size_t len = lengths[li];
        size_t pos = 0;
        memcpy(prefixed + TC_DES_BLOCKLEN, msg, len);
        munit_assert_int(TC_OK, ==,
                         TC_DES_CMAC((TC_bytes){keys[ki], keylens[ki]},
                                     (TC_bytes){prefixed, TC_DES_BLOCKLEN + len},
                                     (TC_buffer){expected, TC_DES_CMAC_TAG_MAX}));
        munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){keys[ki], keylens[ki]}));
        munit_assert_int(TC_OK, ==, TC_DES_CMAC_update(&ctx, (TC_bytes){NULL, 0}));
        munit_assert_int(TC_OK, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
        while (pos < len) {
          const size_t take = (len - pos) < 5 ? (len - pos) : 5;
          munit_assert_int(TC_OK, ==, TC_DES_CMAC_update(&ctx, (TC_bytes){msg + pos, take}));
          pos += take;
        }
        munit_assert_int(TC_OK, ==, TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}));
        munit_assert_memory_equal(TC_DES_CMAC_TAG_MAX, tag, expected);
      }

      /* With no data the tag is E_K(iv XOR K2 XOR 10*). */
      munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){keys[ki], keylens[ki]}));
      munit_assert_int(TC_OK, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
      tc_mac_gf_double(block, ctx.k1, TC_DES_BLOCKLEN, 0x1b);
      for (i = 0; i < TC_DES_BLOCKLEN; ++i)
        block[i] ^= iv[i];
      block[0] ^= 0x80;
      munit_assert_int(TC_OK, ==,
                       TC_DES_ECB_encrypt(&schedule, (TC_buffer){block, TC_DES_BLOCKLEN}));
      munit_assert_int(TC_OK, ==, TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}));
      munit_assert_memory_equal(TC_DES_CMAC_TAG_MAX, tag, block);
      TC_DES_ctx_clear(&schedule);
    }
#endif
  }

  /* Argument errors leave the context unchanged. */
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_init(&ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN}));
  memcpy(&saved, &ctx, sizeof saved);
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(NULL, (TC_bytes){iv, TC_DES_BLOCKLEN}));
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){NULL, TC_DES_BLOCKLEN}));
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){iv, 0}));
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN - 1}));
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){msg, TC_DES_BLOCKLEN + 1}));
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){ctx.mac, TC_DES_BLOCKLEN}));
  munit_assert_memory_equal(sizeof ctx, &ctx, &saved);

  /* Once data is absorbed, the chaining value is fixed. */
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_update(&ctx, (TC_bytes){msg, 1}));
  memcpy(&saved, &ctx, sizeof saved);
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
  munit_assert_memory_equal(sizeof ctx, &ctx, &saved);
  munit_assert_int(TC_OK, ==, TC_DES_CMAC_final(&ctx, (TC_buffer){tag, TC_DES_CMAC_TAG_MAX}));

  /* A finalized or zeroed context has no key. */
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
  memset(&ctx, 0, sizeof ctx);
  munit_assert_int(TC_ERROR, ==, TC_DES_CMAC_set_iv(&ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}));
  munit_assert_uint8(ctx.active, ==, 0);
  TC_DES_CMAC_ctx_clear(&saved);

  return MUNIT_OK;
}
#endif

#if TC_DES_ENABLE_ISO9797
TC_TEST(test_des_iso9797_overlap)
{
  static const uint8_t message[] = "Now is the time for all ";
  /* after gives a tag that straddles the context end its storage. */
  struct {
    struct TC_DES_ISO9797_ctx ctx;
    uint8_t after[TC_DES_BLOCKLEN];
  } frame;
  struct TC_DES_ISO9797_ctx* const ctx = &frame.ctx;
  uint8_t tag[TC_DES_BLOCKLEN];
  uint8_t saved_mac[TC_DES_BLOCKLEN];
  uint8_t saved_buf[TC_DES_BLOCKLEN];
  munit_assert_int(TC_OK, ==,
                   TC_DES_ISO9797_init(ctx, TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2,
                                       (TC_bytes){tdes2_key, TC_DES_KEYLEN_2KEY}));
  munit_assert_int(TC_OK, ==, TC_DES_ISO9797_update(ctx, (TC_bytes){message, 3}));
  memcpy(saved_mac, ctx->mac, sizeof saved_mac);
  memcpy(saved_buf, ctx->buf, sizeof saved_buf);
  munit_assert_int(TC_ERROR, ==, TC_DES_ISO9797_update(ctx, (TC_bytes){ctx->buf, 1}));
  munit_assert_int(
      TC_ERROR, ==,
      TC_DES_ISO9797_update(ctx, (TC_bytes){(const uint8_t*)ctx->keys.schedule[0], 6}));
  munit_assert_int(TC_ERROR, ==, TC_DES_ISO9797_final(ctx, (TC_buffer){ctx->mac, TC_DES_BLOCKLEN}));
  munit_assert_int(TC_ERROR, ==,
                   TC_DES_ISO9797_final(
                       ctx, (TC_buffer){(uint8_t*)&frame + sizeof frame.ctx - 1, TC_DES_BLOCKLEN}));
  munit_assert_int(
      TC_ERROR, ==,
      TC_DES_ISO9797_init(ctx, TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2,
                          (TC_bytes){(const uint8_t*)ctx->keys.schedule[0], TC_DES_KEYLEN_2KEY}));
  munit_assert_memory_equal(sizeof saved_mac, ctx->mac, saved_mac);
  munit_assert_memory_equal(sizeof saved_buf, ctx->buf, saved_buf);
  munit_assert_uint8(ctx->used, ==, 3);
  munit_assert_uint8(ctx->active, ==, 1);
  munit_assert_int(TC_OK, ==, TC_DES_ISO9797_final(ctx, (TC_buffer){tag, TC_DES_BLOCKLEN}));
  return MUNIT_OK;
}
#endif

/* Secure wipe / context clear tests */
TC_TEST(test_des_secure_zero_and_clear)
{
  uint8_t buf[16];
  struct TC_DES_ctx ctx;
  size_t i;

#if TC_DES_SBOX_MODE == TC_DES_SBOX_MODE_FAST
  munit_assert_size(sizeof(TC_DES_round_key), ==, 8);
#else
  munit_assert_size(sizeof(TC_DES_round_key), ==, 6);
#endif

  for (i = 0; i < sizeof(buf); ++i)
    buf[i] = (uint8_t)(0xA5U + (uint8_t)i);

  TC_secure_zero(buf, sizeof(buf));
  for (i = 0; i < sizeof(buf); ++i)
    munit_assert_uint8(buf[i], ==, 0);

  TC_DES_init(&ctx, (TC_bytes){des_test_key, TC_DES_KEYLEN});
  /* Subkey material should be non-zero after init for this KAT key. */
  munit_assert_int(ctx.schedule[0][0] != 0 || ctx.schedule[0][1] != 0, ==, 1);

  TC_DES_ctx_clear(&ctx);
  {
    const uint8_t* p = (const uint8_t*)&ctx;
    for (i = 0; i < sizeof(ctx); ++i)
      munit_assert_uint8(p[i], ==, 0);
  }

  TC_DES_ctx_clear(NULL); /* NULL is a no-op */

#if TC_DES_ENABLE_TDES
  {
    struct TC_DES_ctx tctx;
    TC_DES_init(&tctx, (TC_bytes){tdes3_key, 24});
    TC_DES_ctx_clear(&tctx);
    {
      const uint8_t* p = (const uint8_t*)&tctx;
      for (i = 0; i < sizeof(tctx); ++i)
        munit_assert_uint8(p[i], ==, 0);
    }
  }
#endif

  munit_assert_int(TC_OK, ==, 0);
  munit_assert_int(TC_ERROR, !=, TC_OK);

  return MUNIT_OK;
}

/* --- Test Suite Setup --- */

#if TC_DES_ENABLE_CBC && TC_DES_ENABLE_ISO9797
#include "../vectors/des/iso9797/annex_b_algorithm1.h"
TC_TEST(test_iso9797_annex_b_algorithm1)
{
  static const uint8_t key[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
  static const uint8_t zero_iv[8] = {0};
  for (size_t i = 0; i < sizeof iso9797_annex_b_alg1 / sizeof iso9797_annex_b_alg1[0]; ++i) {
    uint8_t blocks[32] = {0};
    struct TC_DES_ctx ctx;
    size_t offset = iso9797_annex_b_alg1[i].padding == 3 ? 8 : 0;
    size_t length =
        iso9797_annex_b_alg1[i].padding == 3 || (iso9797_annex_b_alg1[i].padding == 2 &&
                                                 iso9797_annex_b_alg1[i].message_length == 24)
            ? 32
            : 24;
    if (offset)
      blocks[7] = (uint8_t)(iso9797_annex_b_alg1[i].message_length * 8);
    memcpy(blocks + offset, iso9797_annex_b_alg1[i].message,
           iso9797_annex_b_alg1[i].message_length);
    if (iso9797_annex_b_alg1[i].padding == 2)
      blocks[offset + iso9797_annex_b_alg1[i].message_length] = 0x80;
    munit_assert_int(des_init_with_iv(&ctx, key, TC_DES_KEYLEN, zero_iv), ==, TC_OK);
    munit_assert_int(TC_DES_CBC_encrypt(&ctx, (TC_buffer){blocks, length}), ==, TC_OK);
    munit_assert_memory_equal(8, blocks + length - 8, iso9797_annex_b_alg1[i].chaining_value);
    TC_DES_ctx_clear(&ctx);
  }
  return MUNIT_OK;
}
#endif

#if TC_DES_ENABLE_ISO9797
static const uint8_t iso9797_key3[24] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                         0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
                                         0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
/* ISO/IEC 9797-1 has no three-key examples. test_iso9797_three_key_reference
 * rederives both tags from DES-CBC and DES-ECB. */
static const uint8_t alg1_3key_pad1[8] = {0x44, 0x07, 0xa0, 0x1f, 0xa8, 0x7c, 0x18, 0xe2};
static const uint8_t alg3_3key_pad2[8] = {0x5c, 0xcd, 0x8f, 0x7a, 0x05, 0xc8, 0x05, 0x22};
#endif

#if TC_DES_ENABLE_ISO9797 && TC_DES_ENABLE_CBC && TC_DES_ENABLE_ECB
/* Reference MAC from the mode API: pad, run CBC with a zero IV under the TDEA
 * bundle (Algorithm 1) or K1 (Algorithm 3), then apply D(K2) and E(K3 or K1)
 * for Algorithm 3. msg_len is at most 32 bytes. */
static void iso9797_reference_mac(TC_DES_ISO9797_algorithm algorithm,
                                  TC_DES_ISO9797_padding padding, const uint8_t* key, size_t keylen,
                                  const uint8_t* msg, size_t msg_len, uint8_t out[TC_DES_BLOCKLEN])
{
  static const uint8_t zero_iv[TC_DES_BLOCKLEN] = {0};
  uint8_t blocks[40] = {0};
  size_t padded = msg_len;
  struct TC_DES_ctx ctx;

  munit_assert_size(msg_len, <=, 32);
  if (msg_len != 0)
    memcpy(blocks, msg, msg_len);
  if (padding == TC_DES_ISO9797_PAD2)
    blocks[padded++] = 0x80;
  padded = padded == 0 ? TC_DES_BLOCKLEN : (padded + 7u) / 8u * 8u;

  munit_assert_int(des_init_with_iv(&ctx, key,
                                    algorithm == TC_DES_ISO9797_ALG1 ? keylen : TC_DES_KEYLEN,
                                    zero_iv),
                   ==, TC_OK);
  munit_assert_int(TC_DES_CBC_encrypt(&ctx, (TC_buffer){blocks, padded}), ==, TC_OK);
  memcpy(out, blocks + padded - TC_DES_BLOCKLEN, TC_DES_BLOCKLEN);
  if (algorithm == TC_DES_ISO9797_ALG3 || algorithm == TC_DES_ISO9797_ALG3_3KEY_EXTENSION) {
    munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key + TC_DES_KEYLEN, TC_DES_KEYLEN}), ==, TC_OK);
    munit_assert_int(TC_DES_ECB_decrypt(&ctx, (TC_buffer){out, TC_DES_BLOCKLEN}), ==, TC_OK);
    munit_assert_int(
        TC_DES_init(&ctx, (TC_bytes){keylen == TC_DES_KEYLEN_3KEY ? key + TC_DES_KEYLEN_2KEY : key,
                                     TC_DES_KEYLEN}),
        ==, TC_OK);
    munit_assert_int(TC_DES_ECB_encrypt(&ctx, (TC_buffer){out, TC_DES_BLOCKLEN}), ==, TC_OK);
  }
  TC_DES_ctx_clear(&ctx);
}

TC_TEST(test_iso9797_three_key_reference)
{
  static const uint8_t msg[] = "Now is the time for all ";
  static const TC_DES_ISO9797_padding paddings[] = {TC_DES_ISO9797_PAD1, TC_DES_ISO9797_PAD2};
  static const size_t lengths[] = {0, 1, 7, 8, 15, 22, 24};
  uint8_t expected[8], tag[8];
  size_t p, l, a;

  iso9797_reference_mac(TC_DES_ISO9797_ALG1, TC_DES_ISO9797_PAD1, iso9797_key3, sizeof iso9797_key3,
                        msg, sizeof msg - 2, expected);
  munit_assert_memory_equal(8, expected, alg1_3key_pad1);
  iso9797_reference_mac(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2, iso9797_key3,
                        sizeof iso9797_key3, msg, sizeof msg - 2, expected);
  munit_assert_memory_equal(8, expected, alg3_3key_pad2);

  for (a = 0; a < 2; ++a) {
    const TC_DES_ISO9797_algorithm algorithm =
        a ? TC_DES_ISO9797_ALG3_3KEY_EXTENSION : TC_DES_ISO9797_ALG1;
    for (p = 0; p < 2; ++p) {
      for (l = 0; l < sizeof lengths / sizeof lengths[0]; ++l) {
        iso9797_reference_mac(algorithm, paddings[p], iso9797_key3, sizeof iso9797_key3, msg,
                              lengths[l], expected);
        munit_assert_int(TC_DES_ISO9797_MAC(
                             algorithm, paddings[p], (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                             (TC_bytes){msg, lengths[l]}, (TC_buffer){tag, sizeof tag}),
                         ==, TC_OK);
        munit_assert_memory_equal(8, tag, expected);
      }
    }
  }
  return MUNIT_OK;
}
#endif

#if TC_DES_ENABLE_ISO9797
/* Three-key Algorithm 3: streaming equals one-shot, verify and argument
 * failures, and the two-key special case K3 = K1. */
TC_TEST(test_iso9797_three_key_api)
{
  static const uint8_t msg[] = "Now is the time for all ";
  static const TC_DES_ISO9797_padding paddings[] = {TC_DES_ISO9797_PAD_NONE, TC_DES_ISO9797_PAD1,
                                                    TC_DES_ISO9797_PAD2};
  struct TC_DES_ISO9797_ctx ctx;
  uint8_t key_k3_is_k1[24];
  uint8_t oneshot[8], streamed[8], two_key[8], guard[8];
  size_t p, i;

  for (p = 0; p < 3; ++p) {
    const size_t len = paddings[p] == TC_DES_ISO9797_PAD_NONE ? 24 : 22;
    munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, paddings[p],
                                        (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                        (TC_bytes){msg, len}, (TC_buffer){oneshot, sizeof oneshot}),
                     ==, TC_OK);
    munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3_3KEY_EXTENSION, paddings[p],
                                         (TC_bytes){iso9797_key3, sizeof iso9797_key3}),
                     ==, TC_OK);
    for (i = 0; i < len; ++i)
      munit_assert_int(TC_DES_ISO9797_update(&ctx, (TC_bytes){msg + i, 1}), ==, TC_OK);
    munit_assert_int(TC_DES_ISO9797_final(&ctx, (TC_buffer){streamed, TC_DES_BLOCKLEN}), ==, TC_OK);
    munit_assert_memory_equal(8, streamed, oneshot);
    munit_assert_uint8(ctx.active, ==, 0);

    munit_assert_int(TC_DES_ISO9797_verify(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, paddings[p],
                                           (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                           (TC_bytes){msg, len}, (TC_bytes){oneshot, 8}),
                     ==, TC_OK);
    streamed[7] ^= 0x01u;
    munit_assert_int(TC_DES_ISO9797_verify(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, paddings[p],
                                           (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                           (TC_bytes){msg, len}, (TC_bytes){streamed, 8}),
                     ==, TC_MISMATCH);
    munit_assert_int(TC_DES_ISO9797_verify_short_tag(TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
                                                     paddings[p],
                                                     (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                                     (TC_bytes){msg, len}, (TC_bytes){oneshot, 4}),
                     ==, TC_OK);
  }

  /* With K3 = K1 the three-key form equals the two-key Algorithm 3. */
  memcpy(key_k3_is_k1, iso9797_key3, 16);
  memcpy(key_k3_is_k1 + 16, iso9797_key3, 8);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2,
                                      (TC_bytes){key_k3_is_k1, sizeof key_k3_is_k1},
                                      (TC_bytes){msg, 22}, (TC_buffer){oneshot, sizeof oneshot}),
                   ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2,
                                      (TC_bytes){iso9797_key3, 16}, (TC_bytes){msg, 22},
                                      (TC_buffer){two_key, sizeof two_key}),
                   ==, TC_OK);
  munit_assert_memory_equal(8, oneshot, two_key);

  /* Argument errors return TC_ERROR and leave the tag untouched. */
  memset(guard, 0xa5, sizeof guard);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2,
                                      (TC_bytes){NULL, 24}, (TC_bytes){msg, 22},
                                      (TC_buffer){guard, sizeof guard}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, (TC_DES_ISO9797_padding)3,
                                      (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                      (TC_bytes){msg, 22}, (TC_buffer){guard, sizeof guard}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2,
                                      (TC_bytes){iso9797_key3, 23}, (TC_bytes){msg, 22},
                                      (TC_buffer){guard, sizeof guard}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2,
                                      (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                      (TC_bytes){msg, 22}, (TC_buffer){guard, 7}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2,
                                      (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                      (TC_bytes){msg, 22}, (TC_buffer){guard, 9}),
                   ==, TC_ERROR);
  for (i = 0; i < sizeof guard; ++i)
    munit_assert_uint8(guard[i], ==, 0xa5);
  munit_assert_int(TC_DES_ISO9797_verify(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2,
                                         (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                         (TC_bytes){msg, 22}, (TC_bytes){oneshot, 7}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_verify(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2,
                                         (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                         (TC_bytes){msg, 22}, (TC_bytes){oneshot, 9}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_verify(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2,
                                         (TC_bytes){NULL, 24}, (TC_bytes){msg, 22},
                                         (TC_bytes){oneshot, 8}),
                   ==, TC_ERROR);
  /* A failed re-init of a keyed context wipes the earlier key schedule. */
  munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
                                       TC_DES_ISO9797_PAD2,
                                       (TC_bytes){iso9797_key3, sizeof iso9797_key3}),
                   ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_update(&ctx, (TC_bytes){msg, 8}), ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
                                       (TC_DES_ISO9797_padding)3,
                                       (TC_bytes){iso9797_key3, sizeof iso9797_key3}),
                   ==, TC_ERROR);
  munit_assert_uint8(ctx.active, ==, 0);
  for (i = 0; i < sizeof ctx.keys.schedule; ++i)
    munit_assert_uint8(((const uint8_t*)ctx.keys.schedule)[i], ==, 0);
  for (i = 0; i < sizeof ctx.mac; ++i)
    munit_assert_uint8(ctx.mac[i], ==, 0);
  munit_assert_int(TC_DES_ISO9797_update(&ctx, (TC_bytes){msg, 8}), ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_final(&ctx, (TC_buffer){guard, TC_DES_BLOCKLEN}), ==, TC_ERROR);
  /* An invalid key span also wipes the earlier key. */
  munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
                                       TC_DES_ISO9797_PAD2,
                                       (TC_bytes){iso9797_key3, sizeof iso9797_key3}),
                   ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
                                       TC_DES_ISO9797_PAD2, (TC_bytes){NULL, 24}),
                   ==, TC_ERROR);
  munit_assert_true(tc_test_all_zero(&ctx, sizeof ctx));
  munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
                                       TC_DES_ISO9797_PAD2,
                                       (TC_bytes){iso9797_key3, sizeof iso9797_key3}),
                   ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
                                       TC_DES_ISO9797_PAD2, (TC_bytes){NULL, SIZE_MAX}),
                   ==, TC_ERROR);
  munit_assert_true(tc_test_all_zero(&ctx, sizeof ctx));
  munit_assert_int(TC_DES_ISO9797_init(NULL, TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
                                       TC_DES_ISO9797_PAD2,
                                       (TC_bytes){iso9797_key3, sizeof iso9797_key3}),
                   ==, TC_ERROR);
  return MUNIT_OK;
}
#endif

#if TC_DES_ENABLE_ISO9797
TC_TEST(test_des_iso9797)
{
  static const uint8_t key2[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                   0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
  static const uint8_t msg[] = "Now is the time for all ";
  static const uint8_t msg2[] = "Now is the time for it";
  static const uint8_t retail_none[8] = {0xa1, 0xc7, 0x2e, 0x74, 0xea, 0x3f, 0xa9, 0xb6};
  static const uint8_t retail_pad2[8] = {0xe9, 0x08, 0x62, 0x30, 0xca, 0x3b, 0xe7, 0x96};
  static const uint8_t annex_b_msg2_pad1[8] = {0x2e, 0x2b, 0x14, 0x28, 0xcc, 0x78, 0x25, 0x4f};
  static const uint8_t annex_b_msg2_pad2[8] = {0x5a, 0x69, 0x2c, 0xe6, 0x4f, 0x40, 0x41, 0x45};
  struct TC_DES_ISO9797_ctx ctx;
  uint8_t tag[8];
  uint8_t guard[8];
  size_t i;

  /* ISO/IEC 9797-1:2011 Annex B.4 gives these Algorithm 3 tags. */
  munit_assert_int(TC_DES_ISO9797_MAC(
                       TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD_NONE, (TC_bytes){key2, sizeof key2},
                       (TC_bytes){msg, sizeof msg - 1}, (TC_buffer){tag, sizeof tag}),
                   ==, TC_OK);
  munit_assert_memory_equal(8, tag, retail_none);
  munit_assert_int(
      TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, (TC_bytes){key2, sizeof key2},
                         (TC_bytes){msg, sizeof msg - 1}, (TC_buffer){tag, sizeof tag}),
      ==, TC_OK);
  munit_assert_memory_equal(8, tag, retail_pad2);
  munit_assert_int(
      TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD1, (TC_bytes){key2, sizeof key2},
                         (TC_bytes){msg2, sizeof msg2 - 1}, (TC_buffer){tag, sizeof tag}),
      ==, TC_OK);
  munit_assert_memory_equal(8, tag, annex_b_msg2_pad1);
  munit_assert_int(
      TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, (TC_bytes){key2, sizeof key2},
                         (TC_bytes){msg2, sizeof msg2 - 1}, (TC_buffer){tag, sizeof tag}),
      ==, TC_OK);
  munit_assert_memory_equal(8, tag, annex_b_msg2_pad2);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG1, TC_DES_ISO9797_PAD1,
                                      (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                      (TC_bytes){msg, sizeof msg - 2},
                                      (TC_buffer){tag, sizeof tag}),
                   ==, TC_OK);
  munit_assert_memory_equal(8, tag, alg1_3key_pad1);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3_3KEY_EXTENSION, TC_DES_ISO9797_PAD2,
                                      (TC_bytes){iso9797_key3, sizeof iso9797_key3},
                                      (TC_bytes){msg, sizeof msg - 2},
                                      (TC_buffer){tag, sizeof tag}),
                   ==, TC_OK);
  munit_assert_memory_equal(8, tag, alg3_3key_pad2);

  munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2,
                                       (TC_bytes){key2, sizeof key2}),
                   ==, TC_OK);
  for (i = 0; i < sizeof msg - 1; ++i)
    munit_assert_int(TC_DES_ISO9797_update(&ctx, (TC_bytes){msg + i, 1}), ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_update(&ctx, (TC_bytes){NULL, 0}), ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_final(&ctx, (TC_buffer){tag, TC_DES_BLOCKLEN}), ==, TC_OK);
  munit_assert_memory_equal(8, tag, retail_pad2);
  munit_assert_int(TC_DES_ISO9797_update(&ctx, (TC_bytes){msg, 1}), ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_final(&ctx, (TC_buffer){tag, TC_DES_BLOCKLEN}), ==, TC_ERROR);

  memset(guard, 0xa5, sizeof guard);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD_NONE,
                                      (TC_bytes){key2, sizeof key2}, (TC_bytes){msg, 3},
                                      (TC_buffer){guard, sizeof guard}),
                   ==, TC_ERROR);
  for (i = 0; i < sizeof guard; ++i)
    munit_assert_uint8(guard[i], ==, 0xa5);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, (TC_bytes){key2, 8},
                                      (TC_bytes){msg, 8}, (TC_buffer){guard, 8}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG1, TC_DES_ISO9797_PAD2,
                                      (TC_bytes){key2, sizeof key2}, (TC_bytes){NULL, 1},
                                      (TC_buffer){guard, 8}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2,
                                      (TC_bytes){key2, sizeof key2}, (TC_bytes){msg, 8},
                                      (TC_buffer){guard, 3}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG1, TC_DES_ISO9797_PAD_NONE,
                                      (TC_bytes){key2, sizeof key2}, (TC_bytes){NULL, 0},
                                      (TC_buffer){guard, 8}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD1,
                                      (TC_bytes){key2, sizeof key2}, (TC_bytes){NULL, 0},
                                      (TC_buffer){guard, 8}),
                   ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_verify(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD1,
                                         (TC_bytes){key2, sizeof key2}, (TC_bytes){NULL, 0},
                                         (TC_bytes){guard, 8}),
                   ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG1, TC_DES_ISO9797_PAD2, (TC_bytes){key2, 8},
                                      (TC_bytes){msg, 8}, (TC_buffer){guard, 8}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_init(&ctx, (TC_DES_ISO9797_algorithm)2, TC_DES_ISO9797_PAD2,
                                       (TC_bytes){key2, sizeof key2}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3, (TC_DES_ISO9797_padding)3,
                                       (TC_bytes){key2, sizeof key2}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_init(&ctx, TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2,
                                       (TC_bytes){key2, sizeof key2}),
                   ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_update(&ctx, (TC_bytes){NULL, 1}), ==, TC_ERROR);
  TC_DES_ISO9797_ctx_clear(&ctx);
  munit_assert_int(TC_DES_ISO9797_verify(
                       TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD_NONE, (TC_bytes){key2, sizeof key2},
                       (TC_bytes){msg, sizeof msg - 1}, (TC_bytes){retail_none, 4}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_verify_short_tag(
                       TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD_NONE, (TC_bytes){key2, sizeof key2},
                       (TC_bytes){msg, sizeof msg - 1}, (TC_bytes){retail_none, 4}),
                   ==, TC_OK);
  munit_assert_int(TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD_NONE,
                                      (TC_bytes){key2, sizeof key2},
                                      (TC_bytes){msg, sizeof msg - 1}, (TC_buffer){tag, 4}),
                   ==, TC_ERROR);
  munit_assert_int(TC_DES_ISO9797_MAC_short_tag(
                       TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD_NONE, (TC_bytes){key2, sizeof key2},
                       (TC_bytes){msg, sizeof msg - 1}, (TC_buffer){tag, 4}),
                   ==, TC_OK);
  munit_assert_memory_equal(4, tag, retail_none);
  tag[0] = (uint8_t)(retail_none[0] ^ 1);
  memcpy(tag + 1, retail_none + 1, 7);
  munit_assert_int(TC_DES_ISO9797_verify(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD_NONE,
                                         (TC_bytes){key2, sizeof key2},
                                         (TC_bytes){msg, sizeof msg - 1}, (TC_bytes){tag, 8}),
                   ==, TC_MISMATCH);
  return MUNIT_OK;
}
#endif

#if TC_DES_ENABLE_ISO9797
/* ICAO Doc 9303 Part 11 Appendix D.3 worked Retail MAC (ISO/IEC 9797-1
 * Algorithm 3, Padding Method 2): Kmac over E.IFD producing M.IFD. */
static MunitResult test_icao_9303_retail_mac(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  static const uint8_t kmac[16] = {0x79, 0x62, 0xd9, 0xec, 0xe0, 0x3d, 0x1a, 0xcd,
                                   0x4c, 0x76, 0x08, 0x9d, 0xce, 0x13, 0x15, 0x43};
  static const uint8_t e_ifd[32] = {0x72, 0xc2, 0x9c, 0x23, 0x71, 0xcc, 0x9b, 0xdb,
                                    0x65, 0xb7, 0x79, 0xb8, 0xe8, 0xd3, 0x7b, 0x29,
                                    0xec, 0xc1, 0x54, 0xaa, 0x56, 0xa8, 0x79, 0x9f,
                                    0xae, 0x2f, 0x49, 0x8f, 0x76, 0xed, 0x92, 0xf2};
  static const uint8_t expected[8] = {0x5f, 0x14, 0x48, 0xee, 0xa8, 0xad, 0x90, 0xa7};
  uint8_t mac[8];
  munit_assert_int(
      TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, (TC_bytes){kmac, sizeof kmac},
                         (TC_bytes){e_ifd, sizeof e_ifd}, (TC_buffer){mac, sizeof mac}),
      ==, TC_OK);
  munit_assert_memory_equal(sizeof expected, mac, expected);
  munit_assert_int(
      TC_DES_ISO9797_verify(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, (TC_bytes){kmac, sizeof kmac},
                            (TC_bytes){e_ifd, sizeof e_ifd}, (TC_bytes){expected, sizeof expected}),
      ==, TC_OK);
  return MUNIT_OK;
}
#endif

#if TC_DES_ENABLE_CTR && TC_DES_ENABLE_TDES
/* Three-key TDEA-CTR across a 32-bit counter carry (0x00000000FFFFFFFE ->
 * 0x00000000FFFFFFFF -> 0x0000000100000000 -> 0x0000000100000001) with a
 * partial trailing block (27 bytes), plus 64-bit counter-exhaustion rejection.
 * Cross-checked with OpenSSL des-ede3-ecb. */
static MunitResult test_tdea_ctr_counter_wrap(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  static const uint8_t key[24] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                  0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
                                  0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67};
  static const uint8_t iv[8] = {0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xfe};
  static const uint8_t wrap_iv[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe};
  static const uint8_t pt[27] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x23,
                                 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x11, 0x22, 0x33};
  static const uint8_t expected[27] = {0xc1, 0x43, 0x7b, 0xe3, 0x27, 0x79, 0x3c, 0x1f, 0xf7,
                                       0xa0, 0x83, 0xdb, 0xd6, 0x92, 0x6f, 0xa9, 0xed, 0x64,
                                       0x89, 0x5f, 0x32, 0x74, 0x92, 0x4a, 0x00, 0x23, 0xa0};
  uint8_t buf[27];
  struct TC_DES_ctx ctx;
  memcpy(buf, pt, sizeof pt);
  munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_OK);
  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buf, sizeof buf}), ==, TC_OK);
  munit_assert_memory_equal(sizeof expected, buf, expected);
  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buf, sizeof buf}), ==, TC_OK);
  munit_assert_memory_equal(sizeof pt, buf, pt);
  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){wrap_iv, sizeof wrap_iv}), ==, TC_OK);
  munit_assert_int(TC_DES_CTR_crypt(&ctx, (TC_buffer){buf, sizeof buf}), ==, TC_ERROR);
  TC_DES_ctx_clear(&ctx);
  return MUNIT_OK;
}
#endif

static MunitTest test_suite_tests[] = {
#if TC_DES_ENABLE_ECB
    {"/des_ecb", test_des_ecb, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_CBC
    {"/des_cbc", test_des_cbc, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_cbc_inverse", test_des_cbc_inverse, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/desfire_d40_capture", test_desfire_d40_capture, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_CTR
    {"/des_ctr", test_des_ctr, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_ctr_exhaustion", test_des_ctr_exhaustion, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_ECB
    {"/tdes2_ecb", test_tdes2_ecb, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/tdes3_ecb", test_tdes3_ecb, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_CBC
    {"/tdes2_cbc", test_tdes2_cbc, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/tdes3_cbc", test_tdes3_cbc, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_CTR
    {"/tdes2_ctr", test_tdes2_ctr, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/tdes3_ctr", test_tdes3_ctr, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_OFB
    {"/des_ofb", test_des_ofb, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_CFB64
    {"/des_cfb64", test_des_cfb64, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_cfb64_short_segment", test_des_cfb64_short_segment, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
#if TC_DES_ENABLE_CFB8
    {"/des_cfb8", test_des_cfb8, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_CFB1
    {"/des_cfb1", test_des_cfb1, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_TDES &&                                                                          \
    (TC_DES_ENABLE_OFB || TC_DES_ENABLE_CFB64 || TC_DES_ENABLE_CFB8 || TC_DES_ENABLE_CFB1)
    {"/tdes3_feedback_modes", test_tdes3_feedback_modes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/feedback_mode_chaining", test_feedback_mode_chaining, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
#if TC_DES_ENABLE_TDES && TC_DES_ENABLE_ECB
    {"/tdes_single_des_equiv", test_tdes_single_des_equivalence, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
#if TC_DES_ENABLE_CMAC
    {"/des_cmac", test_des_cmac, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_cmac_tag_policy", test_des_cmac_tag_policy, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_cmac_streaming", test_des_cmac_streaming, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_cmac_chained", test_des_cmac_chained, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_cmac_single_des_degenerate", test_des_cmac_single_des_matches_2k3des_degenerate, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_ISO9797
    {"/des_iso9797", test_des_iso9797, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_iso9797_three_key", test_iso9797_three_key_api, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
#if TC_DES_ENABLE_ISO9797 && TC_DES_ENABLE_CBC && TC_DES_ENABLE_ECB
    {"/des_iso9797_three_key_reference", test_iso9797_three_key_reference, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_CBC && TC_DES_ENABLE_ISO9797
    {"/iso9797_annex_b_algorithm1", test_iso9797_annex_b_algorithm1, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {"/des_api_errors", test_des_api_errors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if TC_DES_ENABLE_CBC || TC_DES_ENABLE_CTR || TC_DES_ENABLE_OFB || TC_DES_ENABLE_CFB1 ||           \
    TC_DES_ENABLE_CFB8 || TC_DES_ENABLE_CFB64
    {"/des_null_buffers", test_des_null_buffers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_mode_overlap", test_des_mode_overlap, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/des_iv_required", test_des_iv_required, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_CMAC
    {"/des_cmac_overlap", test_des_cmac_overlap, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_ISO9797
    {"/des_iso9797_overlap", test_des_iso9797_overlap, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/icao_9303_retail_mac", test_icao_9303_retail_mac, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_DES_ENABLE_CTR && TC_DES_ENABLE_TDES
    {"/tdea_ctr_counter_wrap", test_tdea_ctr_counter_wrap, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
    {"/des_secure_zero_and_clear", test_des_secure_zero_and_clear, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
#if TC_DES_ENABLE_ECB && TC_DES_ENABLE_CBC && TC_DES_ENABLE_CFB1 && TC_DES_ENABLE_CFB8 &&          \
    TC_DES_ENABLE_CFB64 && TC_DES_ENABLE_OFB && TC_DES_ENABLE_TDES
    {"/edge_vectors", test_edge_vectors_suite, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

static const MunitSuite test_suite = {"/tiny-des-c", test_suite_tests, NULL, 1,
                                      MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&test_suite, NULL, argc, argv);
}
