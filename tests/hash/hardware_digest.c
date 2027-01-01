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
static uint8_t expected_hmac[32];
static const uint8_t abc_digest[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};

TC_status TC_crypto_hal_sha256_digest(TC_bytes data, uint8_t digest[32])
{
  ++calls;
  munit_assert_size(data.length, ==, 3);
  munit_assert_memory_equal(3, data.data, "abc");
  if (response == TC_OK)
    memcpy(digest, abc_digest, 32);
  if (response == TC_ERROR)
    memset(digest, 0xa5, 32);
  return response;
}

TC_status TC_crypto_hal_hmac_sha256(TC_bytes key, TC_bytes message, uint8_t tag[32])
{
  ++hmac_calls;
  munit_assert_size(key.length, ==, 3);
  munit_assert_size(message.length, ==, 3);
  if (response == TC_OK)
    memcpy(tag, expected_hmac, 32);
  return response;
}

TC_TEST(hardware_digest_selection)
{
  uint8_t digest[32];
  const TC_bytes data = {(const uint8_t*)"abc", 3};
  calls = 0;
  response = TC_RESULT_UNSUPPORTED;
  memset(digest, 0, sizeof digest);
  munit_assert_int(TC_SHA256_digest(data, digest), ==, TC_OK);
  munit_assert_uint(calls, ==, 1);
  munit_assert_memory_equal(32, digest, abc_digest);
  response = TC_OK;
  memset(digest, 0, sizeof digest);
  munit_assert_int(TC_SHA256_digest(data, digest), ==, TC_OK);
  munit_assert_memory_equal(32, digest, abc_digest);
  response = TC_ERROR;
  memset(digest, 0x5a, sizeof digest);
  munit_assert_int(TC_SHA256_digest(data, digest), ==, TC_ERROR);
  for (size_t i = 0; i < sizeof digest; ++i)
    munit_assert_uint8(digest[i], ==, 0x5a);
  response = TC_RESULT_INVALID;
  munit_assert_int(TC_SHA256_digest(data, digest), ==, TC_ERROR);
  return MUNIT_OK;
}

TC_TEST(hardware_hmac_selection)
{
  const TC_bytes key = {(const uint8_t*)"key", 3};
  const TC_bytes message = {(const uint8_t*)"abc", 3};
  uint8_t tag[32];
  hmac_calls = 0;
  response = TC_RESULT_UNSUPPORTED;
  munit_assert_int(TC_HMAC_SHA256_digest(key, message, (TC_buffer){tag, sizeof tag}), ==, TC_OK);
  memcpy(expected_hmac, tag, sizeof tag);
  munit_assert_uint(hmac_calls, ==, 1);
  response = TC_OK;
  memset(tag, 0, sizeof tag);
  munit_assert_int(TC_HMAC_SHA256_digest(key, message, (TC_buffer){tag, sizeof tag}), ==, TC_OK);
  munit_assert_memory_equal(sizeof tag, tag, expected_hmac);
  response = TC_ERROR;
  memset(tag, 0x5a, sizeof tag);
  munit_assert_int(TC_HMAC_SHA256_digest(key, message, (TC_buffer){tag, sizeof tag}), ==, TC_ERROR);
  for (size_t i = 0; i < sizeof tag; ++i)
    munit_assert_uint8(tag[i], ==, 0x5a);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/selection", hardware_digest_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/hmac", hardware_hmac_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/sha256-hardware", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
