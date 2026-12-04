/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* A cipher failure part way through a buffer must not leave a partly
 * transformed buffer or a context that continues from a broken chaining
 * value. The DES block cipher cannot fail, so the library under test is built
 * with TC_TEST_DES_FAULT and this file supplies both directions, failing a
 * chosen call. */
#include "des_internal.h"
#include "munit.h"
#include "test_util.h"
#include <string.h>

static unsigned calls, fail_at;

/* Returns 1 when this block cipher call is the one chosen to fail. A failed
 * device may leave the block modified. */
static int fail_this_call(uint8_t* block)
{
  if (++calls != fail_at)
    return 0;
  memset(block, 0xa5, TC_DES_BLOCKLEN);
  return 1;
}

TC_status tc_test_des_block_encrypt(const void* key, uint8_t* block)
{
  return fail_this_call(block) ? TC_ERROR : tc_des_block_encrypt(key, block);
}

TC_status tc_test_des_block_decrypt(const void* key, uint8_t* block)
{
  return fail_this_call(block) ? TC_ERROR : tc_des_block_decrypt(key, block);
}

static const uint8_t key[TC_DES_KEYLEN_3KEY] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                                0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
                                                0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23};
static const uint8_t iv[TC_DES_BLOCKLEN] = {4, 5, 6, 7, 8, 9, 10, 11};

typedef TC_status (*mode_fn)(struct TC_DES_ctx* ctx, TC_buffer buf);

static TC_status keyed_with_iv(struct TC_DES_ctx* ctx, size_t keylen)
{
  TC_status status = TC_DES_init(ctx, (TC_bytes){key, keylen});
  return status == TC_OK ? TC_DES_set_iv(ctx, (TC_bytes){iv, TC_DES_BLOCKLEN}) : status;
}

/* Every cipher call of one mode call fails in turn. Each failure returns
 * TC_ERROR, wipes the buffer and the context, and the next mode call is
 * refused until the context is keyed again. */
static void check_mode(mode_fn mode, size_t keylen, size_t length)
{
  uint8_t buffer[3 * TC_DES_BLOCKLEN];
  struct TC_DES_ctx ctx;
  unsigned total;
  munit_assert_size(length, <=, sizeof buffer);
  munit_assert_int(keyed_with_iv(&ctx, keylen), ==, TC_OK);
  tc_test_fill_incrementing(buffer, sizeof buffer);
  calls = 0;
  fail_at = 0;
  munit_assert_int(mode(&ctx, (TC_buffer){buffer, length}), ==, TC_OK);
  total = calls;
  munit_assert_uint(total, >=, 1);
  for (fail_at = 1; fail_at <= total; ++fail_at) {
    munit_assert_int(keyed_with_iv(&ctx, keylen), ==, TC_OK);
    tc_test_fill_incrementing(buffer, sizeof buffer);
    calls = 0;
    munit_assert_int(mode(&ctx, (TC_buffer){buffer, length}), ==, TC_ERROR);
    munit_assert_true(tc_test_all_zero(buffer, length));
    munit_assert_true(tc_test_all_zero(&ctx, sizeof ctx));
    munit_assert_int(mode(&ctx, (TC_buffer){buffer, length}), ==, TC_ERROR);
  }
  fail_at = 0;
  munit_assert_int(keyed_with_iv(&ctx, keylen), ==, TC_OK);
  munit_assert_int(mode(&ctx, (TC_buffer){buffer, length}), ==, TC_OK);
  TC_DES_ctx_clear(&ctx);
}

TC_TEST(mode_failures)
{
  static const mode_fn modes[] = {TC_DES_CBC_encrypt,         TC_DES_CBC_decrypt,
                                  TC_DES_CBC_encrypt_inverse, TC_DES_CBC_decrypt_inverse,
                                  TC_DES_CTR_crypt,           TC_DES_OFB_crypt};
  static const size_t keylens[] = {TC_DES_KEYLEN, TC_DES_KEYLEN_2KEY, TC_DES_KEYLEN_3KEY};
  for (size_t m = 0; m < sizeof modes / sizeof *modes; ++m)
    for (size_t k = 0; k < sizeof keylens / sizeof *keylens; ++k)
      for (size_t blocks = 1; blocks <= 3; ++blocks)
        check_mode(modes[m], keylens[k], blocks * TC_DES_BLOCKLEN);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  static MunitTest tests[] = {
      {"/mode_failures", mode_failures, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/des_mode_failure", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
