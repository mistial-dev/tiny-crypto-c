/* SPDX-FileCopyrightText: Mistial Dev */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/lrp.h>
#include "munit.h"

static MunitResult test_an12304(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  /* AN12304 rev. 1.1, sections 3.2, 3.3 and 3.4. */
  static const uint8_t eval_key[16] = {0x56, 0x78, 0x26, 0xb8, 0xda, 0x8e, 0x76, 0x84,
                                       0x32, 0xa9, 0x54, 0x8d, 0xbe, 0x4a, 0xa3, 0xa0};
  static const uint8_t iv[2] = {0x13, 0x59};
  static const uint8_t evaluated[16] = {0x1b, 0xa2, 0xc0, 0xc5, 0x78, 0x99, 0x6b, 0xc4,
                                        0x97, 0xdd, 0x18, 0x1c, 0x68, 0x85, 0xa9, 0xdd};
  static const uint8_t unfinalized[16] = {0x2a, 0x20, 0xc7, 0xb6, 0xf5, 0xc8, 0xc2, 0x02,
                                          0x7c, 0x44, 0x70, 0x74, 0x4a, 0x6f, 0x52, 0xd3};
  static const uint8_t crypt_key[16] = {0xef, 0xa5, 0xb7, 0x42, 0x9c, 0xd1, 0x53, 0xbf,
                                        0x00, 0x86, 0xde, 0xf9, 0x00, 0xc0, 0xf2, 0x35};
  static const uint8_t ciphertext[16] = {0xea, 0x6e, 0x09, 0xac, 0x2f, 0xb9, 0x7e, 0x10,
                                         0x2d, 0x8c, 0xa6, 0x4c, 0x1c, 0xbc, 0x0c, 0x0c};
  static const uint8_t plaintext[16] = {0xe7, 0xf6, 0x1e, 0x01, 0x2f, 0x4f, 0x32, 0x55,
                                        0x31, 0x2b, 0xa6, 0x8b, 0x1d, 0x2f, 0xda, 0xbf};
  static const uint8_t mac_key[16] = {0x81, 0x95, 0x08, 0x8c, 0xe6, 0xc3, 0x93, 0x70,
                                      0x8e, 0xbb, 0xe6, 0xc7, 0x91, 0x4e, 0xcb, 0x0b};
  static const uint8_t message[6] = {0xbb, 0xd5, 0xb8, 0x57, 0x72, 0xc7};
  static const uint8_t mac[16] = {0xad, 0x85, 0x95, 0xe0, 0xb4, 0x9c, 0x5c, 0x0d,
                                  0xb1, 0x8e, 0x77, 0x35, 0x5f, 0x5a, 0xaf, 0xf6};
  struct TC_LRP_ctx ctx;
  uint8_t output[32] = {0};
  const TC_buffer block = {output, 16};

  munit_assert_int(TC_LRP_init(&ctx, (TC_bytes){eval_key, sizeof eval_key}, 2), ==, TC_OK);
  munit_assert_int(TC_LRP_eval(&ctx, (TC_bytes){iv, sizeof iv}, 4, 1, block), ==, TC_OK);
  munit_assert_memory_equal(16, output, evaluated);
  munit_assert_int(TC_LRP_eval(&ctx, (TC_bytes){iv, sizeof iv}, 4, 0, block), ==, TC_OK);
  munit_assert_memory_equal(16, output, unfinalized);
  munit_assert_int(TC_LRP_eval(&ctx, (TC_bytes){iv, sizeof iv}, 5, 1, block), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_memory_equal(16, output, unfinalized);
  const uint8_t odd_padded[] = {0x13, 0x50}, odd_unpadded[] = {0x13, 0x5f};
  uint8_t odd_expected[16];
  munit_assert_int(TC_LRP_eval(&ctx, (TC_bytes){odd_padded, 2}, 3, 1,
                               (TC_buffer){odd_expected, sizeof odd_expected}),
                   ==, TC_OK);
  munit_assert_int(TC_LRP_eval(&ctx, (TC_bytes){odd_unpadded, 2}, 3, 1, block), ==, TC_OK);
  munit_assert_memory_equal(16, output, odd_expected);

  munit_assert_int(TC_LRP_init(&ctx, (TC_bytes){crypt_key, sizeof crypt_key}, 0), ==, TC_OK);
  memcpy(output, plaintext, sizeof plaintext);
  munit_assert_int(TC_LRP_LRICB_crypt(&ctx, 0x9036ffffu, 0, block), ==, TC_OK);
  munit_assert_memory_equal(16, output, ciphertext);
  munit_assert_int(TC_LRP_LRICB_crypt(&ctx, UINT32_MAX, 1, (TC_buffer){output, sizeof output}), ==,
                   TC_RESULT_LIMIT);
  munit_assert_memory_equal(16, output, ciphertext);
  munit_assert_int(TC_LRP_LRICB_crypt(&ctx, 0x9036ffffu, 1, block), ==, TC_OK);
  munit_assert_memory_equal(16, output, plaintext);

  /* Compare the two-block call to explicit counters across a byte carry. */
  uint8_t split[32];
  memcpy(split, plaintext, 16);
  memset(split + 16, 0xa5, 16);
  memcpy(output, split, sizeof split);
  munit_assert_int(TC_LRP_LRICB_crypt(&ctx, 0x9036ffffu, 0, (TC_buffer){split, 16}), ==, TC_OK);
  munit_assert_int(TC_LRP_LRICB_crypt(&ctx, 0x90370000u, 0, (TC_buffer){split + 16, 16}), ==,
                   TC_OK);
  munit_assert_int(TC_LRP_LRICB_crypt(&ctx, 0x9036ffffu, 0, (TC_buffer){output, sizeof output}), ==,
                   TC_OK);
  munit_assert_memory_equal(sizeof output, output, split);
  munit_assert_int(TC_LRP_LRICB_crypt(&ctx, 0x9036ffffu, 1, (TC_buffer){output, sizeof output}), ==,
                   TC_OK);
  munit_assert_memory_equal(16, output, plaintext);
  memset(split + 16, 0xa5, 16);
  munit_assert_memory_equal(16, output + 16, split + 16);

  munit_assert_int(TC_LRP_init(&ctx, (TC_bytes){mac_key, sizeof mac_key}, 0), ==, TC_OK);
  munit_assert_int(TC_LRP_CMAC(&ctx, (TC_bytes){message, sizeof message}, block), ==, TC_OK);
  munit_assert_memory_equal(16, output, mac);
  TC_LRP_clear(&ctx);
  munit_assert_int(TC_LRP_CMAC(&ctx, (TC_bytes){NULL, 0}, block), ==, TC_RESULT_ARGUMENT);
  return MUNIT_OK;
}

static MunitTest tests[] = {{"/an12304", test_an12304, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/lrp", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
