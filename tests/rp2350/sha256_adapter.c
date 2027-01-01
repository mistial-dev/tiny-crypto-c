/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/crypto_hal.h>
#include <pico/sha256.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

static int busy;
static unsigned starts, updates, finishes;
static const uint8_t abc_digest[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};

int pico_sha256_try_start(pico_sha256_state_t* state, enum sha256_endianness endianness,
                          bool use_dma)
{
  ++starts;
  munit_assert_int(endianness, ==, SHA256_BIG_ENDIAN);
  munit_assert_false(use_dma);
  if (busy)
    return -1;
  state->held = 1;
  return 0;
}

void pico_sha256_update_blocking(pico_sha256_state_t* state, const uint8_t* data,
                                 size_t data_size_bytes)
{
  ++updates;
  munit_assert_uint(state->held, ==, 1);
  munit_assert_size(data_size_bytes, ==, 3);
  munit_assert_memory_equal(3, data, "abc");
}

void pico_sha256_finish(pico_sha256_state_t* state, sha256_result_t* result)
{
  ++finishes;
  munit_assert_uint(state->held, ==, 1);
  state->held = 0;
  memcpy(result->bytes, abc_digest, 32);
}

TC_TEST(rp2350_sha256_ownership)
{
  const TC_bytes data = {(const uint8_t*)"abc", 3};
  uint8_t digest[32];
  starts = updates = finishes = 0;
  busy = 1;
  memset(digest, 0x5a, sizeof digest);
  munit_assert_int(TC_crypto_hal_sha256_digest(data, digest), ==, TC_RESULT_UNSUPPORTED);
  munit_assert_uint(starts, ==, 1);
  munit_assert_uint(updates, ==, 0);
  munit_assert_uint(finishes, ==, 0);
  for (size_t i = 0; i < sizeof digest; ++i)
    munit_assert_uint8(digest[i], ==, 0x5a);
  busy = 0;
  munit_assert_int(TC_crypto_hal_sha256_digest(data, digest), ==, TC_OK);
  munit_assert_uint(updates, ==, 1);
  munit_assert_uint(finishes, ==, 1);
  munit_assert_memory_equal(32, digest, abc_digest);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/ownership", rp2350_sha256_ownership, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/rp2350-sha256", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
