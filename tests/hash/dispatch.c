/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "../../src/hash_dispatch_internal.h"
#include "munit.h"
#include "test_util.h"
#include <string.h>

TC_TEST(parts)
{
  const uint8_t input[] = {'a', 'b', 'c'};
  const TC_bytes whole = {input, sizeof input};
  TC_hash_context workspace;
  uint8_t expected[64], actual[64], saved[64];
  tc_hash_info info;
  for (unsigned id = TC_HASH_SHA1; id <= TC_HASH_SHA512; ++id) {
    TC_hash_algorithm hash = (TC_hash_algorithm)id;
    memset(actual, 0xa5, sizeof actual);
    memcpy(saved, actual, sizeof saved);
    if (!tc_hash_available(hash)) {
      munit_assert_int(tc_hash_digest_parts(hash, &whole, 1, actual, &workspace), ==, TC_ERROR);
      munit_assert_memory_equal(sizeof actual, actual, saved);
      continue;
    }
    munit_assert_true(tc_hash_info_get(hash, &info));
    munit_assert_int(tc_hash_digest_parts(hash, &whole, 1, expected, &workspace), ==, TC_OK);
    for (size_t split = 0; split <= sizeof input; ++split) {
      const TC_bytes segments[] = {
          {input, split}, {NULL, 0}, {input + split, sizeof input - split}};
      munit_assert_int(tc_hash_digest_parts(hash, segments, 3, actual, &workspace), ==, TC_OK);
      munit_assert_memory_equal(info.digest_length, actual, expected);
      for (size_t i = 0; i < sizeof workspace; ++i)
        munit_assert_uint(((uint8_t*)&workspace)[i], ==, 0);
    }
    {
      const TC_bytes invalid[] = {whole, {NULL, 1}};
      memcpy(actual, saved, sizeof actual);
      munit_assert_int(tc_hash_digest_parts(hash, invalid, 2, actual, &workspace), ==, TC_ERROR);
      munit_assert_memory_equal(sizeof actual, actual, saved);

      /* A bad later span must not absorb the valid prefix. */
      munit_assert_int(tc_hash_init(hash, &workspace), ==, TC_OK);
      munit_assert_int(tc_hash_update_parts(hash, &workspace, invalid, 2), ==, TC_ERROR);
      munit_assert_int(tc_hash_update_parts(hash, &workspace, &whole, 1), ==, TC_OK);
      munit_assert_int(tc_hash_final(hash, &workspace, actual), ==, TC_OK);
      munit_assert_memory_equal(info.digest_length, actual, expected);
    }
  }
  munit_assert_false(tc_hash_available(TC_HASH_UNKNOWN));
  return MUNIT_OK;
}

#if TC_HMAC_CORE_FOR(SHA256) && TC_HMAC_NEED_MULTIPART && TC_HMAC_NEED_RESUME_PARTS
#include "test_vectors.h"

TC_TEST(hmac_scratch)
{
  const tc_hash_algorithm_info* info = &tc_sha256_info;
  const struct hmac_vector* vector = &rfc4231[0];
  struct TC_HMAC_SHA256_ctx ctx;
  uint8_t keyed[2 * sizeof ctx.outer_state], saved[sizeof keyed];
  uint8_t tag[TC_SHA256_DIGESTLEN], sentinel[sizeof tag];
  const TC_bytes valid[] = {{vector->msg, 1}, {vector->msg + 1, vector->msg_len - 1}};
  const TC_bytes interrupted[] = {valid[0], {NULL, 1}};
  munit_assert_int(tc_hmac_core_init(info, &ctx, vector->key, vector->key_len), ==, TC_OK);
  tc_hmac_core_save(info, &ctx, keyed);
  memcpy(saved, keyed, sizeof keyed);
  memset(sentinel, 0xa5, sizeof sentinel);
  for (int resume = 0; resume <= 1; ++resume) {
    for (int reject = 0; reject <= 1; ++reject) {
      const TC_bytes* segments = reject ? interrupted : valid;
      memset(&ctx, 0xa5, sizeof ctx);
      memcpy(tag, sentinel, sizeof tag);
      TC_status status =
          resume ? tc_hmac_core_resume_parts(info, keyed, &ctx, segments, 2, tag)
                 : tc_hmac_core_parts(info, &ctx, vector->key, vector->key_len, segments, 2, tag);
      munit_assert_int(status, ==, reject ? TC_ERROR : TC_OK);
      munit_assert_true(tc_test_all_zero(&ctx, sizeof ctx));
      munit_assert_memory_equal(sizeof tag, tag, reject ? sentinel : vector->tag);
      munit_assert_memory_equal(sizeof keyed, keyed, saved);
    }
  }
  /* An overlapping key makes init fail before it can wipe the context. */
  memset(&ctx, 0xa5, sizeof ctx);
  munit_assert_int(tc_hmac_core_parts(info, &ctx, (const uint8_t*)&ctx, 1, valid, 2, tag), ==,
                   TC_ERROR);
  munit_assert_true(tc_test_all_zero(&ctx, sizeof ctx));
  munit_assert_memory_equal(sizeof tag, tag, sentinel);
  /* PBKDF2 reuses its previous tag as both message and destination. */
  munit_assert_size(vector->msg_len, <=, sizeof tag);
  memcpy(tag, vector->msg, vector->msg_len);
  const TC_bytes previous = {tag, vector->msg_len};
  munit_assert_int(tc_hmac_core_resume_parts(info, keyed, &ctx, &previous, 1, tag), ==, TC_OK);
  munit_assert_memory_equal(sizeof tag, tag, vector->tag);
  munit_assert_true(tc_test_all_zero(&ctx, sizeof ctx));
  TC_secure_zero(keyed, sizeof keyed);
  TC_secure_zero(saved, sizeof saved);
  return MUNIT_OK;
}
#endif

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/parts", parts, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if TC_HMAC_CORE_FOR(SHA256) && TC_HMAC_NEED_MULTIPART && TC_HMAC_NEED_RESUME_PARTS
                       {"/hmac-scratch", hmac_scratch, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/hash/dispatch", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
