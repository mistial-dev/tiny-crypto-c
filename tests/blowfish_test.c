/* SPDX-FileCopyrightText: Mistial Dev */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include <tiny_crypto/blowfish.h>
#include "munit.h"

static MunitResult test_blowfish(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  /* Eric Young's vectors, published at schneier.com on the Blowfish page. */
  static const uint8_t key[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                  0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87};
  static const uint8_t plaintext[32] = "7654321 Now is the time for ";
  uint8_t ciphertext[32] = {0x6b, 0x77, 0xb4, 0xd6, 0x30, 0x06, 0xde, 0xe6, 0x05, 0xb1, 0x56,
                            0xe2, 0x74, 0x03, 0x97, 0x93, 0x58, 0xde, 0xb9, 0xe7, 0x15, 0x46,
                            0x16, 0xd9, 0x59, 0xf1, 0x65, 0x2b, 0xd5, 0xff, 0x92, 0xcc};
  uint8_t block[8] = {0};
  uint8_t iv[8] = {0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
  struct TC_Blowfish_ctx ctx;

  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_OK);
  munit_assert_int(TC_Blowfish_CBC_decrypt(&ctx, (TC_buffer){iv, sizeof iv},
                                           (TC_buffer){ciphertext, sizeof ciphertext}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof ciphertext, ciphertext, plaintext);
  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){NULL, 0}), ==, TC_RESULT_ARGUMENT);
  munit_assert_int(TC_Blowfish_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==,
                   TC_RESULT_ARGUMENT);
  /* One byte past the longest key is rejected. */
  static const uint8_t long_key[TC_BLOWFISH_MAX_KEYLEN + 1] = {0};
  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){long_key, TC_BLOWFISH_MAX_KEYLEN}), ==, TC_OK);
  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){long_key, sizeof long_key}), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_size(sizeof block, ==, TC_BLOWFISH_BLOCKLEN);
  TC_Blowfish_clear(&ctx);
  return MUNIT_OK;
}

static void store64(uint8_t out[8], uint64_t value)
{
  for (unsigned i = 0; i < 8; ++i)
    out[i] = (uint8_t)(value >> (56 - 8 * i));
}

/* Encrypt plain under key, compare with cipher and decrypt back. */
static void check_block(TC_bytes key, uint64_t plain, uint64_t cipher)
{
  struct TC_Blowfish_ctx ctx;
  uint8_t input[8], expected[8], block[8];
  store64(input, plain);
  store64(expected, cipher);
  memcpy(block, input, sizeof block);
  munit_assert_int(TC_Blowfish_init(&ctx, key), ==, TC_OK);
  munit_assert_int(TC_Blowfish_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(sizeof block, block, expected);
  munit_assert_int(TC_Blowfish_decrypt(&ctx, (TC_buffer){block, sizeof block}), ==, TC_OK);
  munit_assert_memory_equal(sizeof block, block, input);
  TC_Blowfish_clear(&ctx);
}

/* Eric Young's ECB and set_key vectors, the set published with the Blowfish
 * specification at schneier.com. OpenSSL 3 BF_ecb_encrypt reproduces each. */
static MunitResult test_ecb_vectors(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  static const struct {
    uint64_t key, plain, cipher;
  } rows[] = {
      {0x0000000000000000ull, 0x0000000000000000ull, 0x4ef997456198dd78ull},
      {0xffffffffffffffffull, 0xffffffffffffffffull, 0x51866fd5b85ecb8aull},
      {0x3000000000000000ull, 0x1000000000000001ull, 0x7d856f9a613063f2ull},
      {0x1111111111111111ull, 0x1111111111111111ull, 0x2466dd878b963c9dull},
      {0x0123456789abcdefull, 0x1111111111111111ull, 0x61f9c3802281b096ull},
      {0x1111111111111111ull, 0x0123456789abcdefull, 0x7d0cc630afda1ec7ull},
      {0xfedcba9876543210ull, 0x0123456789abcdefull, 0x0aceab0fc6a0a28dull},
      {0x7ca110454a1a6e57ull, 0x01a1d6d039776742ull, 0x59c68245eb05282bull},
      {0x0131d9619dc1376eull, 0x5cd54ca83def57daull, 0xb1b8cc0b250f09a0ull},
      {0x07a1133e4a0b2686ull, 0x0248d43806f67172ull, 0x1730e5778bea1da4ull},
      {0x3849674c2602319eull, 0x51454b582ddf440aull, 0xa25e7856cf2651ebull},
      {0x04b915ba43feb5b6ull, 0x42fd443059577fa2ull, 0x353882b109ce8f1aull},
      {0x0113b970fd34f2ceull, 0x059b5e0851cf143aull, 0x48f4d0884c379918ull},
      {0x0170f175468fb5e6ull, 0x0756d8e0774761d2ull, 0x432193b78951fc98ull},
      {0x43297fad38e373feull, 0x762514b829bf486aull, 0x13f04154d69d1ae5ull},
      {0x07a7137045da2a16ull, 0x3bdd119049372802ull, 0x2eedda93ffd39c79ull},
      {0x04689104c2fd3b2full, 0x26955f6835af609aull, 0xd887e0393c2da6e3ull},
      {0x37d06bb516cb7546ull, 0x164d5e404f275232ull, 0x5f99d04f5b163969ull},
      {0x1f08260d1ac2465eull, 0x6b056e18759f5ccaull, 0x4a057a3b24d3977bull},
      {0x584023641aba6176ull, 0x004bd6ef09176062ull, 0x452031c1e4fada8eull},
      {0x025816164629b007ull, 0x480d39006ee762f2ull, 0x7555ae39f59b87bdull},
      {0x49793ebc79b3258full, 0x437540c8698f3cfaull, 0x53c55f9cb49fc019ull},
      {0x4fb05e1515ab73a7ull, 0x072d43a077075292ull, 0x7a8e7bfa937e89a3ull},
      {0x49e95d6d4ca229bfull, 0x02fe55778117f12aull, 0xcf9c5d7a4986adb5ull},
      {0x018310dc409b26d6ull, 0x1d9d5c5018f728c2ull, 0xd1abb290658bc778ull},
      {0x1c587f1c13924fefull, 0x305532286d6f295aull, 0x55cb3774d13ef201ull},
      {0x0101010101010101ull, 0x0123456789abcdefull, 0xfa34ec4847b268b2ull},
      {0x1f1f1f1f0e0e0e0eull, 0x0123456789abcdefull, 0xa790795108ea3caeull},
      {0xe0fee0fef1fef1feull, 0x0123456789abcdefull, 0xc39e072d9fac631dull},
      {0x0000000000000000ull, 0xffffffffffffffffull, 0x014933e0cdaff6e4ull},
      {0xffffffffffffffffull, 0x0000000000000000ull, 0xf21e9a77b71c49bcull},
      {0x0123456789abcdefull, 0x0000000000000000ull, 0x245946885754369aull},
      {0xfedcba9876543210ull, 0xffffffffffffffffull, 0x6b5c5a9c5d9e0a5aull},
  };
  for (size_t i = 0; i < sizeof rows / sizeof rows[0]; ++i) {
    uint8_t key[8];
    store64(key, rows[i].key);
    check_block((TC_bytes){key, sizeof key}, rows[i].plain, rows[i].cipher);
  }
  return MUNIT_OK;
}

static MunitResult test_key_lengths(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  static const uint8_t key[24] = {0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
                                  0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
                                  0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
  /* Entry n is the ciphertext for the first n + 1 key bytes. */
  static const uint64_t expected[24] = {
      0xf9ad597c49db005eull, 0xe91d21c1d961a6d6ull, 0xe9c2b70a1bc65cf3ull, 0xbe1e639408640f05ull,
      0xb39e44481bdb1e6eull, 0x9457aa83b1928c0dull, 0x8bb77032f960629dull, 0xe87a244e2cc85e82ull,
      0x15750e7a4f4ec577ull, 0x122ba70b3ab64ae0ull, 0x3a833c9affc537f6ull, 0x9409da87a90f6bf2ull,
      0x884f80625060b8b4ull, 0x1f85031c19e11968ull, 0x79d9373a714ca34full, 0x93142887ee3be15cull,
      0x03429e838ce2d14bull, 0xa4299e27469ff67bull, 0xafd5aed1c1bc96a8ull, 0x10851c0e3858da9full,
      0xe6f51ed79b9db21full, 0x64a6e14afd36b46full, 0x80c7d7d45a5479adull, 0x05044b62fa52d080ull};
  const uint64_t plain = 0xfedcba9876543210ull;
  for (size_t i = 0; i < sizeof expected / sizeof expected[0]; ++i)
    check_block((TC_bytes){key, i + 1}, plain, expected[i]);
  /* 56 bytes is the largest key. The value comes from OpenSSL 3. */
  uint8_t longest[57];
  for (size_t i = 0; i < sizeof longest; ++i)
    longest[i] = (uint8_t)(i + 1);
  check_block((TC_bytes){longest, 56}, plain, 0xe64e22ea335acd61ull);
  /* A rejected length leaves no usable key behind. */
  struct TC_Blowfish_ctx ctx;
  uint8_t block[8] = {0};
  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){longest, 8}), ==, TC_OK);
  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){longest, 57}), ==, TC_RESULT_ARGUMENT);
  munit_assert_int(TC_Blowfish_encrypt(&ctx, (TC_buffer){block, sizeof block}), ==,
                   TC_RESULT_ARGUMENT);
  return MUNIT_OK;
}

static MunitResult test_rejections(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  static const uint8_t key[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  struct TC_Blowfish_ctx ctx, saved;
  uint8_t storage[24], before[24];
  memset(storage, 0x5a, sizeof storage);
  memcpy(before, storage, sizeof before);
  const TC_buffer iv = {storage, 8};
  const TC_buffer blocks = {storage + 8, 16};

  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){key, sizeof key}), ==, TC_OK);
  memcpy(&saved, &ctx, sizeof saved);
  /* A key inside the context leaves it unchanged. */
  munit_assert_int(TC_Blowfish_init(&ctx, (TC_bytes){(const uint8_t*)ctx.words, 8}), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_memory_equal(sizeof saved, &ctx, &saved);
  /* Block lengths, overlap with the context and IV overlap with the data. */
  munit_assert_int(TC_Blowfish_encrypt(&ctx, (TC_buffer){storage, 7}), ==, TC_RESULT_ARGUMENT);
  munit_assert_int(TC_Blowfish_decrypt(&ctx, (TC_buffer){storage, 16}), ==, TC_RESULT_ARGUMENT);
  munit_assert_int(TC_Blowfish_encrypt(&ctx, (TC_buffer){(uint8_t*)ctx.words, 8}), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(TC_Blowfish_CBC_decrypt(&ctx, iv, (TC_buffer){storage + 8, 15}), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(TC_Blowfish_CBC_decrypt(&ctx, (TC_buffer){storage, 7}, blocks), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(TC_Blowfish_CBC_decrypt(&ctx, iv, (TC_buffer){storage, 16}), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(TC_Blowfish_CBC_decrypt(&ctx, iv, (TC_buffer){(uint8_t*)ctx.words, 16}), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_memory_equal(sizeof before, storage, before);
  munit_assert_memory_equal(sizeof saved, &ctx, &saved);
  /* An empty CBC request keeps the IV. */
  munit_assert_int(TC_Blowfish_CBC_decrypt(&ctx, iv, (TC_buffer){NULL, 0}), ==, TC_OK);
  munit_assert_memory_equal(sizeof before, storage, before);

  /* Clear wipes the whole context. */
  TC_Blowfish_clear(&ctx);
  memset(&saved, 0, sizeof saved);
  munit_assert_memory_equal(sizeof saved.words, ctx.words, saved.words);
  munit_assert_int(ctx.active, ==, 0);
  TC_Blowfish_clear(NULL);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/cbc-vector", test_blowfish, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ecb-vectors", test_ecb_vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/key-lengths", test_key_lengths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/rejections", test_rejections, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/blowfish", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
