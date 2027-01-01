/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tc_flipper_random.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

static unsigned calls;
static uint32_t requested;

void furi_hal_random_fill_buf(uint8_t* output, uint32_t length)
{
  ++calls;
  requested = length;
  for (uint32_t i = 0; i < length; ++i)
    output[i] = (uint8_t)(i + 1u);
}

TC_TEST(flipper_entropy_callback)
{
  TC_random_source source = tc_flipper_random_source();
  uint8_t output[17];
  memset(output, 0, sizeof output);
  calls = 0;
  munit_assert_int(source.fill(source.context, NULL, 0), ==, TC_OK);
  munit_assert_int(source.fill(source.context, NULL, 1), ==, TC_ERROR);
  munit_assert_uint(calls, ==, 0);
#if SIZE_MAX > UINT32_MAX
  munit_assert_int(source.fill(source.context, output, (size_t)UINT32_MAX + 1u), ==, TC_ERROR);
  munit_assert_uint(calls, ==, 0);
#endif
  munit_assert_int(source.fill(source.context, output, sizeof output), ==, TC_OK);
  munit_assert_uint(calls, ==, 1);
  munit_assert_uint(requested, ==, sizeof output);
  for (size_t i = 0; i < sizeof output; ++i)
    munit_assert_uint8(output[i], ==, (uint8_t)(i + 1u));
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/entropy-callback", flipper_entropy_callback, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/flipper-random", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
