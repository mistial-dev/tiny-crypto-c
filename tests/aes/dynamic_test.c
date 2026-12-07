/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes_dynamic.h>
#include "munit.h"
#include "cavp.h"
#include "test_util.h"
#include "mac_vectors.h"
#include <string.h>

TC_TEST(block_vectors)
{
  static const char* answers[] = {"69c4e0d86a7b0430d8cdb78070b4c55a",
                                  "dda97ca4864cdfe06eaf70a0ec0d7191",
                                  "8ea2b7ca516745bfeafc49904b496089"};
  uint8_t key[32], plain[16], block[16], expected[16];
  TC_AES_dynamic_key ctx;
  size_t i;
  tc_test_fill_incrementing(key, sizeof key);
  munit_assert_size(tc_test_hex("00112233445566778899aabbccddeeff", plain, 16), ==, 16);
  for (i = 0; i < 3; ++i) {
    munit_assert_size(tc_test_hex(answers[i], expected, 16), ==, 16);
    memcpy(block, plain, 16);
    munit_assert_int(TC_AES_dynamic_key_init(&ctx, (TC_bytes){key, 16 + 8 * i}), ==, TC_OK);
    munit_assert_int(TC_AES_dynamic_encrypt(&ctx, (TC_buffer){block, TC_AES_BLOCKLEN}), ==, TC_OK);
    munit_assert_memory_equal(16, block, expected);
    munit_assert_int(TC_AES_dynamic_decrypt(&ctx, (TC_buffer){block, TC_AES_BLOCKLEN}), ==, TC_OK);
    munit_assert_memory_equal(16, block, plain);
  }
  TC_AES_dynamic_key_clear(&ctx);
  munit_assert_true(tc_test_all_zero(&ctx, sizeof ctx));
  munit_assert_int(TC_AES_dynamic_encrypt(&ctx, (TC_buffer){block, TC_AES_BLOCKLEN}), ==, TC_ERROR);
  return MUNIT_OK;
}

TC_TEST(cbc_and_cmac_vectors)
{
  static const char* keys[] = {"2b7e151628aed2a6abf7158809cf4f3c",
                               "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
                               "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"};
  static const char* cbc[] = {"7649abac8119b246cee98e9b12e9197d",
                              "4f021db243bc633d7178183a9fa071e8",
                              "f58c4c04d6e5f1ba779eabfb5f7bfbd6"};
  static const char* tags[] = {"070a16b46b4d4144f79bdd9dd04a287c",
                               "9e99a7bf31e710900662f65e617c5184",
                               "28a7023f452e8f82bd4bf28d8c37c35c"};
  uint8_t key[32], plain[16], block[16], expected[16], iv[16], tag[16];
  TC_AES_dynamic_key ctx;
  TC_AES_dynamic_CMAC mac;
  size_t i, split, length;
  munit_assert_size(tc_test_hex("6bc1bee22e409f96e93d7e117393172a", plain, 16), ==, 16);
  for (i = 0; i < 3; ++i) {
    length = tc_test_hex(keys[i], key, sizeof key);
    munit_assert_size(length, ==, 16 + 8 * i);
    munit_assert_size(tc_test_hex(cbc[i], expected, 16), ==, 16);
    munit_assert_int(TC_AES_dynamic_key_init(&ctx, (TC_bytes){key, length}), ==, TC_OK);
    tc_test_fill_incrementing(iv, sizeof iv);
    memcpy(block, plain, 16);
    munit_assert_int(
        TC_AES_dynamic_CBC_encrypt(&ctx, (TC_buffer){iv, TC_AES_BLOCKLEN}, (TC_buffer){block, 16}),
        ==, TC_OK);
    munit_assert_memory_equal(16, block, expected);
    munit_assert_memory_equal(16, iv, expected);
    tc_test_fill_incrementing(iv, sizeof iv);
    munit_assert_int(
        TC_AES_dynamic_CBC_decrypt(&ctx, (TC_buffer){iv, TC_AES_BLOCKLEN}, (TC_buffer){block, 16}),
        ==, TC_OK);
    munit_assert_memory_equal(16, block, plain);
    munit_assert_memory_equal(16, iv, expected);
    munit_assert_size(tc_test_hex(tags[i], expected, 16), ==, 16);
#if TC_AES_DYNAMIC_CMAC_VERIFY_MASK
    munit_assert_int(TC_AES_dynamic_CMAC_verify(&ctx, (TC_bytes){plain, sizeof plain},
                                                (TC_bytes){expected, sizeof expected}),
                     ==, TC_OK);
    expected[0] ^= 1;
    munit_assert_int(TC_AES_dynamic_CMAC_verify(&ctx, (TC_bytes){plain, sizeof plain},
                                                (TC_bytes){expected, sizeof expected}),
                     ==, TC_MISMATCH);
    expected[0] ^= 1;
#endif
    for (split = 0; split <= 16; ++split) {
      munit_assert_int(TC_AES_dynamic_CMAC_init(&mac, (TC_bytes){key, length}), ==, TC_OK);
      munit_assert_int(TC_AES_dynamic_CMAC_update(&mac, (TC_bytes){plain, split}), ==, TC_OK);
      munit_assert_int(TC_AES_dynamic_CMAC_update(&mac, (TC_bytes){plain + split, 16 - split}), ==,
                       TC_OK);
      munit_assert_int(TC_AES_dynamic_CMAC_final(&mac, (TC_buffer){tag, TC_AES_BLOCKLEN}), ==,
                       TC_OK);
      munit_assert_memory_equal(16, tag, expected);
      munit_assert_true(tc_test_all_zero(&mac, sizeof mac));
      munit_assert_int(TC_AES_dynamic_CMAC_final(&mac, (TC_buffer){tag, TC_AES_BLOCKLEN}), ==,
                       TC_ERROR);
    }
  }
  return MUNIT_OK;
}

TC_TEST(invalid_arguments)
{
  TC_AES_dynamic_key key, saved;
  TC_AES_dynamic_CMAC mac, saved_mac;
  uint8_t raw[32] = {0}, block[32] = {0}, iv[16] = {0};
  size_t i;
  /* A failed init clears the context, like TC_AES_key_init, so no earlier
   * key stays usable. */
  for (i = 0; i <= 33; ++i) {
    if (i == 16 || i == 24 || i == 32)
      continue;
    memset(&key, 0xa5, sizeof key);
    munit_assert_int(TC_AES_dynamic_key_init(&key, (TC_bytes){raw, i}), ==, TC_ERROR);
    munit_assert_true(tc_test_all_zero(&key, sizeof key));
  }
  /* A valid key inside the context leaves it alone. An invalid span wipes. */
  munit_assert_int(TC_AES_dynamic_key_init(&key, (TC_bytes){raw, 16}), ==, TC_OK);
  memcpy(&saved, &key, sizeof saved);
  munit_assert_int(TC_AES_dynamic_key_init(&key, (TC_bytes){key.round_key, 16}), ==, TC_ERROR);
  munit_assert_memory_equal(sizeof key, &key, &saved);
  munit_assert_int(TC_AES_dynamic_key_init(&key, (TC_bytes){NULL, SIZE_MAX}), ==, TC_ERROR);
  munit_assert_true(tc_test_all_zero(&key, sizeof key));
  munit_assert_int(TC_AES_dynamic_key_init(&key, (TC_bytes){NULL, 16}), ==, TC_ERROR);
  /* Storage that was never keyed is rejected even when every byte looks like
   * a plausible round count. */
  memset(&key, 10, sizeof key);
  memset(&mac, 10, sizeof mac);
  munit_assert_int(TC_AES_dynamic_encrypt(&key, (TC_buffer){block, TC_AES_BLOCKLEN}), ==, TC_ERROR);
  munit_assert_int(
      TC_AES_dynamic_CBC_encrypt(&key, (TC_buffer){iv, TC_AES_BLOCKLEN}, (TC_buffer){block, 16}),
      ==, TC_ERROR);
  munit_assert_int(TC_AES_dynamic_CMAC_update(&mac, (TC_bytes){raw, 1}), ==, TC_ERROR);
  munit_assert_true(tc_test_all_zero(block, sizeof block));
  munit_assert_true(tc_test_all_zero(iv, sizeof iv));
  munit_assert_int(TC_AES_dynamic_key_init(&key, (TC_bytes){raw, 16}), ==, TC_OK);
  memcpy(&saved, &key, sizeof saved);
  munit_assert_int(TC_AES_dynamic_encrypt(&key, (TC_buffer){key.round_key, TC_AES_BLOCKLEN}), ==,
                   TC_ERROR);
  munit_assert_int(
      TC_AES_dynamic_CBC_encrypt(&key, (TC_buffer){iv, TC_AES_BLOCKLEN}, (TC_buffer){block, 15}),
      ==, TC_ERROR);
  munit_assert_int(
      TC_AES_dynamic_CBC_encrypt(&key, (TC_buffer){iv, TC_AES_BLOCKLEN}, (TC_buffer){iv, 16}), ==,
      TC_ERROR);
  munit_assert_int(TC_AES_dynamic_CBC_decrypt(&key, (TC_buffer){key.round_key, TC_AES_BLOCKLEN},
                                              (TC_buffer){block, 16}),
                   ==, TC_ERROR);
  munit_assert_int(
      TC_AES_dynamic_CBC_encrypt(&key, (TC_buffer){iv, TC_AES_BLOCKLEN}, (TC_buffer){NULL, 0}), ==,
      TC_OK);
  munit_assert_memory_equal(sizeof key, &key, &saved);
  munit_assert_true(tc_test_all_zero(iv, sizeof iv));
  munit_assert_true(tc_test_all_zero(block, sizeof block));
  munit_assert_int(TC_AES_dynamic_CMAC_init(&mac, (TC_bytes){raw, 16}), ==, TC_OK);
  memcpy(&saved_mac, &mac, sizeof saved_mac);
  munit_assert_int(TC_AES_dynamic_CMAC_update(&mac, (TC_bytes){NULL, 1}), ==, TC_ERROR);
  munit_assert_int(TC_AES_dynamic_CMAC_update(&mac, (TC_bytes){mac.buffer, 1}), ==, TC_ERROR);
  munit_assert_int(TC_AES_dynamic_CMAC_final(&mac, (TC_buffer){mac.buffer, TC_AES_BLOCKLEN}), ==,
                   TC_ERROR);
  munit_assert_memory_equal(sizeof mac, &mac, &saved_mac);
  /* A failed re-init ends the previous session. */
  munit_assert_int(TC_AES_dynamic_CMAC_update(&mac, (TC_bytes){raw, 3}), ==, TC_OK);
  munit_assert_int(TC_AES_dynamic_CMAC_init(&mac, (TC_bytes){raw, 15}), ==, TC_ERROR);
  munit_assert_int(TC_AES_dynamic_CMAC_update(&mac, (TC_bytes){raw, 1}), ==, TC_ERROR);
  munit_assert_int(TC_AES_dynamic_CMAC_final(&mac, (TC_buffer){block, TC_AES_BLOCKLEN}), ==,
                   TC_ERROR);
  munit_assert_int(TC_AES_dynamic_CMAC_init(&mac, (TC_bytes){raw, 16}), ==, TC_OK);
  memcpy(&saved_mac, &mac, sizeof saved_mac);
  munit_assert_int(TC_AES_dynamic_CMAC_init(&mac, (TC_bytes){mac.buffer, 16}), ==, TC_ERROR);
  munit_assert_memory_equal(sizeof mac, &mac, &saved_mac);
  munit_assert_int(TC_AES_dynamic_CMAC_init(&mac, (TC_bytes){NULL, SIZE_MAX}), ==, TC_ERROR);
  munit_assert_true(tc_test_all_zero(&mac, sizeof mac));
  munit_assert_int(TC_AES_dynamic_CMAC_update(&mac, (TC_bytes){raw, 1}), ==, TC_ERROR);
  return MUNIT_OK;
}

static const char* vector_path;
static TC_status vector_cmac(const uint8_t* key, size_t key_length, const uint8_t* message,
                             size_t message_length, uint8_t* output, size_t tag_length)
{
  TC_AES_dynamic_CMAC ctx;
  TC_status status = TC_AES_dynamic_CMAC_init(&ctx, (TC_bytes){key, key_length});
  if (status != TC_OK)
    return status;
  if (tag_length != 16) {
    TC_AES_dynamic_CMAC_clear(&ctx);
    return TC_ERROR;
  }
  status = TC_AES_dynamic_CMAC_update(&ctx, (TC_bytes){message, message_length});
  if (status == TC_OK)
    status = TC_AES_dynamic_CMAC_final(&ctx, (TC_buffer){output, TC_AES_BLOCKLEN});
  TC_AES_dynamic_CMAC_clear(&ctx);
  return status;
}
TC_TEST(wycheproof)
{
  return tc_test_mac_vectors(vector_path, vector_cmac);
}

#if TC_AES_ENABLE_KW
MunitResult test_kw(const MunitParameter params[], void* data);
#endif

static MunitTest tests[] = {
#if TC_AES_ENABLE_KW
    {"/kw", test_kw, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {"/wycheproof", wycheproof, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/block-vectors", block_vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/cbc-cmac-vectors", cbc_and_cmac_vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/invalid-arguments", invalid_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/dynamic-aes", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  if (argc == 3 && strcmp(argv[1], "--vectors") == 0) {
    char* args[] = {argv[0], (char*)"/dynamic-aes/wycheproof"};
    vector_path = argv[2];
    return munit_suite_main(&suite, NULL, 2, args);
  }
  return munit_suite_main(&suite, NULL, argc, argv);
}
