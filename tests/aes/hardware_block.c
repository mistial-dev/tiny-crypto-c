/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include <tiny_crypto/crypto_hal.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

static unsigned calls;
static TC_status response;
static TC_status decrypt_response;
static unsigned decrypt_calls;
static unsigned cbc_calls;
static TC_status cbc_response;
static unsigned mac_calls;
static TC_status mac_response;

TC_status TC_crypto_hal_aes_encrypt_block(const uint8_t* key, size_t key_bytes, uint8_t block[16])
{
  ++calls;
  munit_assert_size(key_bytes, ==, 16);
  munit_assert_uint8(key[0], ==, 0);
  if (response == TC_RESULT_UNSUPPORTED)
    return response;
  if (response != TC_OK) {
    memset(block, 0xa5, 16);
    return response;
  }
  /* AES-128 known answer for a zero block and key. */
  static const uint8_t zero_cipher[16] = {0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
                                          0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e};
  memcpy(block, zero_cipher, 16);
  return TC_OK;
}

TC_status TC_crypto_hal_aes_decrypt_block(const uint8_t* key, size_t key_bytes, uint8_t block[16])
{
  ++decrypt_calls;
  munit_assert_size(key_bytes, ==, 16);
  munit_assert_uint8(key[0], ==, 0);
  if (decrypt_response == TC_OK)
    memset(block, 0, 16);
  else if (decrypt_response != TC_RESULT_UNSUPPORTED)
    memset(block, 0xa5, 16);
  return decrypt_response;
}

TC_status TC_crypto_hal_aes_cbc_encrypt(const uint8_t* key, size_t key_bytes, uint8_t iv[16],
                                        uint8_t* blocks, size_t length)
{
  (void)key;
  (void)key_bytes;
  ++cbc_calls;
  if (cbc_response == TC_OK) {
    static const uint8_t cipher[16] = {0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
                                       0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e};
    munit_assert_size(length, ==, 16);
    memcpy(blocks, cipher, 16);
    memcpy(iv, cipher, 16);
  }
  if (cbc_response == TC_ERROR) {
    memset(iv, 0xa5, 16);
    memset(blocks, 0xa5, length);
  }
  return cbc_response;
}

TC_status TC_crypto_hal_aes_cbc_mac_update(const uint8_t* key, size_t key_bytes, uint8_t mac[16],
                                           const uint8_t* blocks, size_t length)
{
  ++mac_calls;
  if (mac_response == TC_ERROR)
    memset(mac, 0xa5, 16);
  if (mac_response == TC_OK) {
    struct TC_AES_key_ctx ctx;
    const TC_status prior_response = response;
    munit_assert_size(length % 16, ==, 0);
    munit_assert_int(TC_AES_key_init(&ctx, (TC_bytes){key, key_bytes}), ==, TC_OK);
    response = TC_RESULT_UNSUPPORTED;
    for (size_t offset = 0; offset < length; offset += 16) {
      for (size_t i = 0; i < 16; ++i)
        mac[i] ^= blocks[offset + i];
      munit_assert_int(TC_AES_ECB_encrypt(&ctx, (TC_buffer){mac, 16}), ==, TC_OK);
    }
    response = prior_response;
    TC_AES_key_ctx_clear(&ctx);
  }
  return mac_response;
}

TC_TEST(hardware_block_selection)
{
  uint8_t key[16] = {0}, block[16] = {0};
  struct TC_AES_key_ctx ctx;
  static const uint8_t expected[16] = {0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
                                       0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e};
  munit_assert_int(TC_AES_key_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_OK);
  response = TC_RESULT_UNSUPPORTED;
  calls = 0;
  munit_assert_int(TC_AES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_uint(calls, ==, 1);
  munit_assert_memory_equal(16, block, expected);
  memset(block, 0, sizeof block);
  response = TC_OK;
  munit_assert_int(TC_AES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(16, block, expected);
  memset(block, 0, sizeof block);
  response = TC_ERROR;
  munit_assert_int(TC_AES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_ERROR);
  for (size_t i = 0; i < sizeof block; ++i)
    munit_assert_uint8(block[i], ==, 0);
  response = TC_RESULT_INVALID;
  munit_assert_int(TC_AES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_ERROR);
  TC_AES_key_ctx_clear(&ctx);
  return MUNIT_OK;
}

TC_TEST(hardware_decrypt_selection)
{
  uint8_t key[16] = {0}, block[16];
  struct TC_AES_key_ctx ctx;
  static const uint8_t cipher[16] = {0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
                                     0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e};
  munit_assert_int(TC_AES_key_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_OK);
  decrypt_calls = 0;
  decrypt_response = TC_RESULT_UNSUPPORTED;
  memcpy(block, cipher, 16);
  munit_assert_int(TC_AES_ECB_decrypt(&ctx, (TC_buffer){block, 16}), ==, TC_OK);
  munit_assert_uint(decrypt_calls, ==, 1);
  for (size_t i = 0; i < 16; ++i)
    munit_assert_uint8(block[i], ==, 0);
  decrypt_response = TC_OK;
  memcpy(block, cipher, 16);
  munit_assert_int(TC_AES_ECB_decrypt(&ctx, (TC_buffer){block, 16}), ==, TC_OK);
  for (size_t i = 0; i < 16; ++i)
    munit_assert_uint8(block[i], ==, 0);
  decrypt_response = TC_ERROR;
  memcpy(block, cipher, 16);
  munit_assert_int(TC_AES_ECB_decrypt(&ctx, (TC_buffer){block, 16}), ==, TC_ERROR);
  for (size_t i = 0; i < 16; ++i)
    munit_assert_uint8(block[i], ==, 0);
  TC_AES_key_ctx_clear(&ctx);
  return MUNIT_OK;
}

TC_TEST(hardware_cbc_fallback_and_failure)
{
  uint8_t key[16] = {0}, iv[16] = {0}, block[16] = {0};
  struct TC_AES_ctx ctx;
  munit_assert_int(TC_AES_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_OK);
  munit_assert_int(TC_AES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  cbc_calls = 0;
  cbc_response = TC_RESULT_UNSUPPORTED;
  response = TC_RESULT_UNSUPPORTED;
  munit_assert_int(TC_AES_CBC_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_uint(cbc_calls, ==, 1);
  munit_assert_uint(calls, >, 0);
  munit_assert_memory_equal(16, ctx.iv, block);
  munit_assert_int(TC_AES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  memset(block, 0, sizeof block);
  cbc_response = TC_OK;
  munit_assert_int(TC_AES_CBC_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(16, ctx.iv, block);
  munit_assert_int(TC_AES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}), ==, TC_OK);
  memset(block, 0, sizeof block);
  cbc_response = TC_ERROR;
  munit_assert_int(TC_AES_CBC_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_ERROR);
  for (size_t i = 0; i < sizeof block; ++i)
    munit_assert_uint8(block[i], ==, 0);
  munit_assert_uint8(ctx.key.active, ==, 0);
  TC_AES_ctx_clear(&ctx);
  return MUNIT_OK;
}

TC_TEST(hardware_cmac_fallback_and_failure)
{
  uint8_t key[16] = {0}, message[48] = {0}, tag[16], sentinel[16];
  struct TC_AES_CMAC_ctx ctx;
  memset(sentinel, 0x5a, sizeof sentinel);
  mac_response = TC_RESULT_UNSUPPORTED;
  response = TC_RESULT_UNSUPPORTED;
  mac_calls = 0;
  munit_assert_int(TC_AES_CMAC_init(&ctx, (TC_bytes){key, 16}), ==, TC_OK);
  munit_assert_int(TC_AES_CMAC_update(&ctx, (TC_bytes){message, sizeof message}), ==, TC_OK);
  munit_assert_uint(mac_calls, ==, 1);
  munit_assert_int(TC_AES_CMAC_final(&ctx, (TC_buffer){tag, sizeof tag}), ==, TC_OK);
  mac_response = TC_ERROR;
  memcpy(tag, sentinel, sizeof tag);
  munit_assert_int(TC_AES_CMAC_init(&ctx, (TC_bytes){key, 16}), ==, TC_OK);
  munit_assert_int(TC_AES_CMAC_update(&ctx, (TC_bytes){message, sizeof message}), ==, TC_ERROR);
  munit_assert_memory_equal(sizeof tag, tag, sentinel);
  return MUNIT_OK;
}

TC_TEST(hardware_cmac_segmented_success)
{
  uint8_t key[16] = {0}, header[7] = {1, 2, 3, 4, 5, 6, 7};
  uint8_t payload[128], software_tag[16], hardware_tag[16];
  struct TC_AES_CMAC_ctx ctx;
  for (size_t i = 0; i < sizeof payload; ++i)
    payload[i] = (uint8_t)i;
  response = TC_RESULT_UNSUPPORTED;
  mac_response = TC_RESULT_UNSUPPORTED;
  munit_assert_int(TC_AES_CMAC_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_OK);
  munit_assert_int(TC_AES_CMAC_update(&ctx, (TC_bytes){header, sizeof header}), ==, TC_OK);
  munit_assert_int(TC_AES_CMAC_update(&ctx, (TC_bytes){payload, sizeof payload}), ==, TC_OK);
  munit_assert_int(TC_AES_CMAC_final(&ctx, (TC_buffer){software_tag, sizeof software_tag}), ==,
                   TC_OK);
  mac_response = TC_OK;
  mac_calls = 0;
  munit_assert_int(TC_AES_CMAC_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_OK);
  munit_assert_int(TC_AES_CMAC_update(&ctx, (TC_bytes){header, sizeof header}), ==, TC_OK);
  munit_assert_int(TC_AES_CMAC_update(&ctx, (TC_bytes){payload, sizeof payload}), ==, TC_OK);
  munit_assert_int(TC_AES_CMAC_final(&ctx, (TC_buffer){hardware_tag, sizeof hardware_tag}), ==,
                   TC_OK);
  munit_assert_uint(mac_calls, >, 0);
  munit_assert_memory_equal(16, hardware_tag, software_tag);
  return MUNIT_OK;
}

TC_TEST(hardware_cmac_oneshot_batches)
{
  uint8_t key[16] = {0}, message[160], software_tag[16], hardware_tag[16];
  for (size_t i = 0; i < sizeof message; ++i)
    message[i] = (uint8_t)i;
  response = TC_RESULT_UNSUPPORTED;
  mac_response = TC_RESULT_UNSUPPORTED;
  munit_assert_int(TC_AES_CMAC((TC_bytes){key, sizeof key}, (TC_bytes){message, sizeof message},
                               (TC_buffer){software_tag, sizeof software_tag}),
                   ==, TC_OK);
  mac_response = TC_OK;
  mac_calls = 0;
  munit_assert_int(TC_AES_CMAC((TC_bytes){key, sizeof key}, (TC_bytes){message, sizeof message},
                               (TC_buffer){hardware_tag, sizeof hardware_tag}),
                   ==, TC_OK);
  munit_assert_uint(mac_calls, ==, 1);
  munit_assert_memory_equal(16, hardware_tag, software_tag);
  mac_calls = 0;
  munit_assert_int(TC_AES_CMAC_verify((TC_bytes){key, sizeof key},
                                      (TC_bytes){message, sizeof message},
                                      (TC_bytes){software_tag, sizeof software_tag}),
                   ==, TC_OK);
  munit_assert_uint(mac_calls, ==, 1);
  hardware_tag[0] ^= 1;
  munit_assert_int(TC_AES_CMAC_verify((TC_bytes){key, sizeof key},
                                      (TC_bytes){message, sizeof message},
                                      (TC_bytes){hardware_tag, sizeof hardware_tag}),
                   ==, TC_MISMATCH);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/selection", hardware_block_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/decrypt", hardware_decrypt_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/cbc", hardware_cbc_fallback_and_failure, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/cmac", hardware_cmac_fallback_and_failure, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/cmac-segmented", hardware_cmac_segmented_success, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/cmac-oneshot", hardware_cmac_oneshot_batches, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/aes-hardware", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
