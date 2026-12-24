/* SPDX-FileCopyrightText: Mistial Dev */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/blowfish.h>
#include "munit.h"

static MunitResult test_blowfish(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  /* Eric Young's vectors, published at schneier.com on the Blowfish page. */
  static const uint8_t key[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                  0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87};
  static const uint8_t expected[8] = {0x4e, 0xf9, 0x97, 0x45, 0x61, 0x98, 0xdd, 0x78};
  static const uint8_t zero[8] = {0};
  static const uint8_t plaintext[32] = "7654321 Now is the time for ";
  uint8_t ciphertext[32] = {0x6b, 0x77, 0xb4, 0xd6, 0x30, 0x06, 0xde, 0xe6, 0x05, 0xb1, 0x56,
                            0xe2, 0x74, 0x03, 0x97, 0x93, 0x58, 0xde, 0xb9, 0xe7, 0x15, 0x46,
                            0x16, 0xd9, 0x59, 0xf1, 0x65, 0x2b, 0xd5, 0xff, 0x92, 0xcc};
  uint8_t block[8] = {0};
  uint8_t iv[8] = {0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
  struct TC_Blowfish_ctx ctx;

  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){zero, sizeof zero}), ==, TC_OK);
  munit_assert_int(TC_Blowfish_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(sizeof block, block, expected);
  munit_assert_int(TC_Blowfish_decrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(sizeof block, block, zero);
  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_OK);
  munit_assert_int(TC_Blowfish_CBC_decrypt(&ctx, (TC_buffer){iv, sizeof iv},
                                           (TC_buffer){ciphertext, sizeof ciphertext}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof ciphertext, ciphertext, plaintext);
  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){NULL, 0}), ==, TC_RESULT_ARGUMENT);
  munit_assert_int(TC_Blowfish_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==,
                   TC_RESULT_ARGUMENT);
  TC_Blowfish_clear(&ctx);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/published-vectors", test_blowfish, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/blowfish", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
