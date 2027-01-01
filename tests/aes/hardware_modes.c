/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include <tiny_crypto/crypto_hal.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

static unsigned cbc_calls, mac_calls;

#if TC_AES_HARDWARE_CBC_ENCRYPT
TC_status TC_crypto_hal_aes_cbc_encrypt(const uint8_t* key, size_t key_bytes, uint8_t iv[16],
                                        uint8_t* blocks, size_t length)
{
  (void)key;
  (void)key_bytes;
  (void)iv;
  (void)blocks;
  (void)length;
  ++cbc_calls;
  return TC_RESULT_UNSUPPORTED;
}
#endif

#if TC_AES_HARDWARE_CBC_MAC
TC_status TC_crypto_hal_aes_cbc_mac_update(const uint8_t* key, size_t key_bytes, uint8_t mac[16],
                                           const uint8_t* blocks, size_t length)
{
  (void)key;
  (void)key_bytes;
  (void)mac;
  (void)blocks;
  (void)length;
  ++mac_calls;
  return TC_RESULT_UNSUPPORTED;
}
#endif

TC_TEST(independent_mode_hooks)
{
  static const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                  0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
  static const uint8_t input[16] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                                    0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
  static const uint8_t iv[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
  static const uint8_t expected_cbc[16] = {0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
                                           0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d};
  static const uint8_t expected_cmac[16] = {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
                                            0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c};
  struct TC_AES_ctx aes;
  uint8_t block[16], tag[16], long_message[48] = {0};
  cbc_calls = mac_calls = 0;
  memcpy(block, input, sizeof block);
  munit_assert_int(TC_AES_init(&aes, (TC_bytes){key, sizeof key}), ==, TC_OK);
  munit_assert_int(TC_AES_set_iv(&aes, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  munit_assert_int(TC_AES_CBC_encrypt(&aes, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(sizeof block, block, expected_cbc);
  munit_assert_uint(cbc_calls, ==, TC_AES_HARDWARE_CBC_ENCRYPT);
  TC_AES_ctx_clear(&aes);
  munit_assert_int(TC_AES_CMAC((TC_bytes){key, sizeof key}, (TC_bytes){input, sizeof input},
                               (TC_buffer){tag, sizeof tag}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof tag, tag, expected_cmac);
  munit_assert_int(TC_AES_CMAC((TC_bytes){key, sizeof key},
                               (TC_bytes){long_message, sizeof long_message},
                               (TC_buffer){tag, sizeof tag}),
                   ==, TC_OK);
  munit_assert_uint(mac_calls, ==, TC_AES_HARDWARE_CBC_MAC);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/independent-modes", independent_mode_hooks, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/aes-hardware-modes", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
