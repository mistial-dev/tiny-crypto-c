/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/crypto_hal.h>
#include <furi_hal_crypto.h>
#include <furi_hal_cortex.h>
#include <stm32wbxx.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

test_aes_registers test_aes1;
static bool slot_free;
static unsigned loaded, unloaded;

bool furi_hal_crypto_load_key(const uint8_t* key, const uint8_t* iv)
{
  (void)key;
  (void)iv;
  loaded += slot_free;
  return slot_free;
}

bool furi_hal_crypto_unload_key(void)
{
  ++unloaded;
  return true;
}

FuriHalCortexTimer furi_hal_cortex_timer_get(uint32_t microseconds)
{
  return (FuriHalCortexTimer){microseconds};
}

bool furi_hal_cortex_timer_is_expired(FuriHalCortexTimer timer)
{
  (void)timer;
  return true;
}

/* Every hook hands a busy key slot to software with its state unchanged. */
TC_TEST(busy_slot)
{
  static const uint8_t key[16] = {1};
  static const uint8_t input[16] = {2};
  uint8_t iv[16] = {3}, blocks[16] = {2};
  const uint8_t expected_iv[16] = {3};
  memset(&test_aes1, 0, sizeof test_aes1);
  slot_free = false;
  loaded = unloaded = 0;
  munit_assert_int(TC_crypto_hal_aes_encrypt_block(key, sizeof key, blocks), ==,
                   TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_aes_cbc_encrypt(key, sizeof key, iv, blocks, sizeof blocks), ==,
                   TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_aes_cbc_mac_update(key, sizeof key, iv, blocks, sizeof blocks), ==,
                   TC_RESULT_UNSUPPORTED);
  munit_assert_memory_equal(sizeof input, blocks, input);
  munit_assert_memory_equal(sizeof expected_iv, iv, expected_iv);
  munit_assert_uint(unloaded, ==, 0);
  return MUNIT_OK;
}

/* A held slot is released once per operation, including after a timeout. */
TC_TEST(release)
{
  static const uint8_t key[16] = {1};
  uint8_t block[16] = {2};
  memset(&test_aes1, 0, sizeof test_aes1);
  slot_free = true;
  loaded = unloaded = 0;
  test_aes1.SR = AES_SR_CCF;
  munit_assert_int(TC_crypto_hal_aes_encrypt_block(key, sizeof key, block), ==, TC_OK);
  test_aes1.SR = 0;
  munit_assert_int(TC_crypto_hal_aes_encrypt_block(key, sizeof key, block), ==, TC_ERROR);
  munit_assert_uint(loaded, ==, 2);
  munit_assert_uint(unloaded, ==, 2);
  return MUNIT_OK;
}

static MunitTest tests[] = {{"/busy-slot", busy_slot, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {"/release", release, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/flipper/aes1", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
