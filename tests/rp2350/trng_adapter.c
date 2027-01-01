/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "trng.h"
#include <hardware/structs/trng.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

static trng_hw_t registers;
trng_hw_t* trng_hw = &registers;
static uint64_t now;
static int refuse_lock;

bool mutex_try_enter(mutex_t* mutex, uint32_t* owner)
{
  (void)owner;
  if (refuse_lock || mutex->held)
    return false;
  mutex->held = 1;
  return true;
}
void mutex_exit(mutex_t* mutex)
{
  munit_assert_uint(mutex->held, ==, 1);
  mutex->held = 0;
}
uint64_t time_us_64(void)
{
  return now++;
}

TC_TEST(trng_success_and_faults)
{
  mutex_t mutex = {0};
  tc_rp2350_trng config = {&mutex, 100};
  TC_random_source source = tc_rp2350_trng_random_source(&config);
  uint8_t output[24];
  memset(&registers, 0, sizeof registers);
  registers.rng_isr = TRNG_RNG_ISR_EHR_VALID_BITS;
  for (size_t i = 0; i < 6; ++i)
    registers.ehr_data[i] = (uint32_t)(i + 1);
  now = 0;
  munit_assert_int(source.fill(source.context, output, sizeof output), ==, TC_OK);
  munit_assert_uint8(output[0], ==, 1);
  munit_assert_uint8(output[4], ==, 2);
  munit_assert_uint(registers.rnd_source_enable, ==, 0);
  munit_assert_uint(registers.trng_debug_control, ==, 0);
  munit_assert_uint(mutex.held, ==, 0);

  registers.rng_isr = TRNG_RNG_ISR_CRNGT_ERR_BITS;
  memset(output, 0xa5, sizeof output);
  munit_assert_int(source.fill(source.context, output, sizeof output), ==, TC_ERROR);
  for (size_t i = 0; i < sizeof output; ++i)
    munit_assert_uint8(output[i], ==, 0);
  munit_assert_uint(mutex.held, ==, 0);

  registers.rng_isr = 0;
  config.timeout_us = 3;
  memset(output, 0xa5, sizeof output);
  munit_assert_int(source.fill(source.context, output, sizeof output), ==, TC_ERROR);
  for (size_t i = 0; i < sizeof output; ++i)
    munit_assert_uint8(output[i], ==, 0);
  return MUNIT_OK;
}

TC_TEST(trng_ownership)
{
  mutex_t mutex = {0};
  tc_rp2350_trng config = {&mutex, 100};
  TC_random_source source = tc_rp2350_trng_random_source(&config);
  uint8_t output[24] = {0};
  memset(&registers, 0, sizeof registers);
  refuse_lock = 1;
  munit_assert_int(source.fill(source.context, output, sizeof output), ==, TC_ERROR);
  refuse_lock = 0;
  registers.rnd_source_enable = 1;
  munit_assert_int(source.fill(source.context, output, sizeof output), ==, TC_ERROR);
  munit_assert_uint(registers.rnd_source_enable, ==, 1);
  munit_assert_uint(mutex.held, ==, 0);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/success-faults", trng_success_and_faults, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ownership", trng_ownership, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/rp2350-trng", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
