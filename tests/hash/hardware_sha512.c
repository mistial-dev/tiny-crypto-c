/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/crypto_hal.h>
#include <tiny_crypto/hash.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

static TC_status response;
static unsigned calls;
static unsigned hmac_calls;
static uint8_t expected_hmac[64];
static const uint8_t abc_digest[64] = {
    0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
    0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
    0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
    0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f};

TC_status TC_crypto_hal_sha512_digest(TC_bytes data, uint8_t digest[64])
{
  ++calls;
  munit_assert_size(data.length, ==, 3);
  munit_assert_memory_equal(3, data.data, "abc");
  if (response == TC_OK)
    memcpy(digest, abc_digest, sizeof abc_digest);
  else if (response == TC_ERROR)
    memset(digest, 0xa5, 64);
  return response;
}

TC_status TC_crypto_hal_hmac_sha512(TC_bytes key, TC_bytes message, uint8_t tag[64])
{
  ++hmac_calls;
  munit_assert_size(key.length, ==, 3);
  munit_assert_size(message.length, ==, 3);
  if (response == TC_OK)
    memcpy(tag, expected_hmac, 64);
  return response;
}

TC_TEST(hardware_sha512_selection)
{
  uint8_t digest[64];
  const TC_bytes data = {(const uint8_t*)"abc", 3};
  calls = 0;
  response = TC_RESULT_UNSUPPORTED;
  munit_assert_int(TC_SHA512_digest(data, digest), ==, TC_OK);
  munit_assert_uint(calls, ==, 1);
  munit_assert_memory_equal(sizeof digest, digest, abc_digest);
  response = TC_OK;
  memset(digest, 0, sizeof digest);
  munit_assert_int(TC_SHA512_digest(data, digest), ==, TC_OK);
  munit_assert_memory_equal(sizeof digest, digest, abc_digest);
  response = TC_ERROR;
  memset(digest, 0x5a, sizeof digest);
  munit_assert_int(TC_SHA512_digest(data, digest), ==, TC_ERROR);
  for (size_t i = 0; i < sizeof digest; ++i)
    munit_assert_uint8(digest[i], ==, 0x5a);
  return MUNIT_OK;
}

TC_TEST(hardware_hmac_sha512_selection)
{
  const TC_bytes key = {(const uint8_t*)"key", 3};
  const TC_bytes message = {(const uint8_t*)"abc", 3};
  uint8_t tag[64];
  hmac_calls = 0;
  response = TC_RESULT_UNSUPPORTED;
  munit_assert_int(TC_HMAC_SHA512_digest(key, message, (TC_buffer){tag, sizeof tag}), ==, TC_OK);
  memcpy(expected_hmac, tag, sizeof tag);
  munit_assert_uint(hmac_calls, ==, 1);
  response = TC_OK;
  memset(tag, 0, sizeof tag);
  munit_assert_int(TC_HMAC_SHA512_digest(key, message, (TC_buffer){tag, sizeof tag}), ==, TC_OK);
  munit_assert_memory_equal(sizeof tag, tag, expected_hmac);
  response = TC_ERROR;
  memset(tag, 0x5a, sizeof tag);
  munit_assert_int(TC_HMAC_SHA512_digest(key, message, (TC_buffer){tag, sizeof tag}), ==, TC_ERROR);
  for (size_t i = 0; i < sizeof tag; ++i)
    munit_assert_uint8(tag[i], ==, 0x5a);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/selection", hardware_sha512_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/hmac", hardware_hmac_sha512_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/sha512-hardware", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
