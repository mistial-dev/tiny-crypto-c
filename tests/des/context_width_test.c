/* SPDX-FileCopyrightText: Mistial Dev */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include <tiny_crypto/des.h>
#include "munit.h"

static MunitResult test_context_width(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  static const uint8_t key[24] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                  0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
                                  0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23};
  static const uint8_t plain[8] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96};
  /* OpenSSL 3 DES-ECB of plain under the first key. */
  static const uint8_t single_expected[8] = {0x72, 0x77, 0xa0, 0x0d, 0xc1, 0xc1, 0xc3, 0x6b};
#if TC_DES_CONTEXT_MAX_KEYS != 1
  static const uint8_t expected[8] = {0x06, 0xed, 0xe3, 0xd8, 0x28, 0x84, 0x09, 0x0a};
  static const uint8_t iv[8] = {0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef};
  /* OpenSSL 3 DES-EDE ECB decryption of each plaintext block XOR its chain. */
  static const uint8_t message[16] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                                      0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
  static const uint8_t token[16] = {0x2d, 0xaf, 0x4d, 0x05, 0xef, 0xfc, 0x03, 0x01,
                                    0x03, 0x0c, 0xc9, 0xc8, 0x52, 0x69, 0xfb, 0xed};
#endif
  struct TC_DES_ctx ctx;
  uint8_t block[8];

  munit_assert_size(sizeof ctx.schedule, ==,
                    16 * TC_DES_CONTEXT_MAX_KEYS * sizeof(TC_DES_round_key));
#if TC_DES_CONTEXT_MAX_KEYS == 1
  memcpy(block, plain, sizeof block);
  munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key, 8}), ==, TC_OK);
  munit_assert_int(TC_DES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(sizeof block, block, single_expected);
  munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key, 16}), ==, TC_ERROR);
  munit_assert_int(TC_DES_ECB_decrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_ERROR);
  munit_assert_memory_equal(sizeof block, block, single_expected);
  munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key, 8}), ==, TC_OK);
  munit_assert_int(TC_DES_ECB_decrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
#else
  munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key, 8}), ==, TC_OK);
  munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key, 16}), ==, TC_OK);
  memcpy(block, plain, sizeof block);
  munit_assert_int(TC_DES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(sizeof block, block, expected);
  munit_assert_int(TC_DES_ECB_decrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(sizeof block, block, plain);
  uint8_t chained[sizeof message];
  memcpy(chained, message, sizeof chained);
  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  munit_assert_int(TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){chained, sizeof chained}), ==,
                   TC_OK);
  munit_assert_memory_equal(sizeof chained, chained, token);
  munit_assert_memory_equal(sizeof iv, ctx.iv, token + sizeof iv);
  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  munit_assert_int(TC_DES_CBC_decrypt_inverse(&ctx, (TC_buffer){chained, sizeof chained}), ==,
                   TC_OK);
  munit_assert_memory_equal(sizeof chained, chained, message);
  /* The receive direction also ends on the last ciphertext block. */
  munit_assert_memory_equal(sizeof iv, ctx.iv, token + sizeof iv);
  /* Two receive calls match one, and two send calls match one. */
  memcpy(chained, token, sizeof chained);
  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  munit_assert_int(TC_DES_CBC_decrypt_inverse(&ctx, (TC_buffer){chained, 8}), ==, TC_OK);
  munit_assert_int(TC_DES_CBC_decrypt_inverse(&ctx, (TC_buffer){chained + 8, 8}), ==, TC_OK);
  munit_assert_memory_equal(sizeof chained, chained, message);
  munit_assert_int(TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  munit_assert_int(TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){chained, 8}), ==, TC_OK);
  munit_assert_int(TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){chained + 8, 8}), ==, TC_OK);
  munit_assert_memory_equal(sizeof chained, chained, token);
  /* An 8-byte key after a two-key bundle selects single DES. */
  munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key, 8}), ==, TC_OK);
  memcpy(block, plain, sizeof block);
  munit_assert_int(TC_DES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(sizeof block, block, single_expected);
  memcpy(block, plain, sizeof block);
#endif
  munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_ERROR);
  munit_assert_int(TC_DES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_ERROR);
  munit_assert_memory_equal(sizeof block, block, plain);
  /* Every other length fails and discards the previous key. */
  static const size_t rejected[] = {0, 1, 7, 9, 15, 17, 23, 25};
  static const uint8_t long_key[25] = {0};
  for (size_t i = 0; i < sizeof rejected / sizeof rejected[0]; ++i) {
    munit_assert_int(TC_DES_init(&ctx, (TC_bytes){key, 8}), ==, TC_OK);
    munit_assert_int(TC_DES_init(&ctx, (TC_bytes){long_key, rejected[i]}), ==, TC_ERROR);
    munit_assert_int(TC_DES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_ERROR);
  }
  TC_DES_ctx_clear(&ctx);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/supported-key-lengths", test_context_width, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/des-context-width", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
