/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* SHA-3 and SHAKE known answers (FIPS 202) from pinned NIST ACVP files, fed
 * to the sponge whole and in pieces. A record is: algorithm, message, output
 * and case ID. */
#include "keccak_internal.h"
#include "munit.h"
#include "test_util.h"
#include "cavp.h"
#include <stdio.h>
#include <string.h>

#ifndef KECCAK_ACVP_FILE
#error "KECCAK_ACVP_FILE is required"
#endif

enum { BYTES = 1 << 14 };

static char line[1 << 17];
static uint8_t message[BYTES], expected[BYTES], actual[BYTES];

/* Hash with the given piece size for absorb and squeeze. */
static void sponge(uint8_t rate, uint8_t domain, size_t message_length, size_t output_length,
                   size_t piece)
{
  tc_keccak ctx;
  size_t offset, length;
  tc_keccak_init(&ctx, rate);
  for (offset = 0; offset < message_length; offset += length) {
    length = message_length - offset < piece ? message_length - offset : piece;
    tc_keccak_absorb(&ctx, message + offset, length);
  }
  tc_keccak_absorb(&ctx, NULL, 0);
  tc_keccak_finish(&ctx, domain);
  for (offset = 0; offset < output_length; offset += length) {
    length = output_length - offset < piece ? output_length - offset : piece;
    tc_keccak_squeeze(&ctx, actual + offset, length);
  }
}

TC_TEST(acvp)
{
  static const struct {
    const char* name;
    uint8_t rate, domain;
  } algorithms[] = {{"sha3-256", TC_KECCAK_SHA3_256_RATE, TC_KECCAK_DOMAIN_SHA3},
                    {"sha3-512", TC_KECCAK_SHA3_512_RATE, TC_KECCAK_DOMAIN_SHA3},
                    {"shake128", TC_KECCAK_SHAKE128_RATE, TC_KECCAK_DOMAIN_SHAKE},
                    {"shake256", TC_KECCAK_SHAKE256_RATE, TC_KECCAK_DOMAIN_SHAKE}};
  unsigned seen[4] = {0};
  FILE* file = fopen(KECCAK_ACVP_FILE, "r");
  munit_assert_not_null(file);
  while (fgets(line, sizeof line, file)) {
    char* fields[4];
    size_t i, algorithm = 0;
    munit_assert_not_null(strchr(line, '\n'));
    munit_assert_size(tc_test_fields(line, fields, 4), ==, 4);
    while (algorithm < 4 && strcmp(fields[0], algorithms[algorithm].name) != 0)
      ++algorithm;
    munit_assert_size(algorithm, <, 4);
    const size_t message_length = tc_test_hex_field(fields[1], message, sizeof message);
    const size_t output_length = tc_test_hex(fields[2], expected, sizeof expected);
    const size_t pieces[] = {BYTES, 1, 7, algorithms[algorithm].rate};
    for (i = 0; i < sizeof pieces / sizeof pieces[0]; ++i) {
      sponge(algorithms[algorithm].rate, algorithms[algorithm].domain, message_length,
             output_length, pieces[i]);
      if (memcmp(actual, expected, output_length))
        munit_errorf("%s case %s: wrong output with piece %zu", fields[0], fields[3], pieces[i]);
    }
    ++seen[algorithm];
  }
  munit_assert_int(ferror(file), ==, 0);
  munit_assert_int(fclose(file), ==, 0);
  munit_assert_uint(seen[0], ==, 151);
  munit_assert_uint(seen[1], ==, 86);
  munit_assert_uint(seen[2], ==, 269);
  munit_assert_uint(seen[3], ==, 41);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/acvp", acvp, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/keccak", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
