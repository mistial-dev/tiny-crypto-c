/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Signature verification record files. One record per line:
 * algorithm public_key message signature context verdict id, hexadecimal with
 * "-" for an empty string. '#' starts a comment line. tests/wycheproof.py
 * writes the same format. */
#ifndef TC_TEST_SIGNATURE_VECTORS_H
#define TC_TEST_SIGNATURE_VECTORS_H
#include "cavp.h"
#include "test_util.h"
#include <string.h>

/* Field capacities cover the ML-DSA-87 key and signature (FIPS 204 Table 2),
 * with room for a byte of over-length input. */
enum {
  TC_TEST_SIGNATURE_LINE_BYTES = 1 << 17,
  TC_TEST_SIGNATURE_KEY_BYTES = 4096,
  TC_TEST_SIGNATURE_MESSAGE_BYTES = 1 << 15,
  TC_TEST_SIGNATURE_BYTES = 8192,
  TC_TEST_SIGNATURE_CONTEXT_BYTES = 512
};

typedef struct {
  char algorithm[16], id[64];
  int valid;
  uint8_t key[TC_TEST_SIGNATURE_KEY_BYTES], message[TC_TEST_SIGNATURE_MESSAGE_BYTES],
      signature[TC_TEST_SIGNATURE_BYTES], context[TC_TEST_SIGNATURE_CONTEXT_BYTES];
  size_t key_length, message_length, signature_length, context_length;
} tc_test_signature_record;

/* Read the next record into r. Returns 0 at end of file. A malformed line
 * fails the current test. */
static inline int tc_test_signature_read(FILE* file, tc_test_signature_record* r)
{
  static char line[TC_TEST_SIGNATURE_LINE_BYTES];
  char* fields[7];
  do {
    if (!fgets(line, sizeof line, file)) {
      munit_assert_int(ferror(file), ==, 0);
      return 0;
    }
    munit_assert_not_null(strchr(line, '\n'));
  } while (line[0] == '#');
  munit_assert_size(tc_test_fields(line, fields, 7), ==, 7);
  munit_assert_size(strlen(fields[0]), <, sizeof r->algorithm);
  munit_assert_size(strlen(fields[6]), <, sizeof r->id);
  strcpy(r->algorithm, fields[0]);
  r->key_length = tc_test_hex_field(fields[1], r->key, sizeof r->key);
  r->message_length = tc_test_hex_field(fields[2], r->message, sizeof r->message);
  r->signature_length = tc_test_hex_field(fields[3], r->signature, sizeof r->signature);
  r->context_length = tc_test_hex_field(fields[4], r->context, sizeof r->context);
  r->valid = strcmp(fields[5], "valid") == 0;
  munit_assert_true(r->valid || strcmp(fields[5], "invalid") == 0);
  strcpy(r->id, fields[6]);
  return 1;
}
#endif
