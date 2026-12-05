/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ec.h>
#include "cavp.h"
#include "munit.h"
#include "test_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* rfc6979_vector_path;

TC_TEST(pinned_answers)
{
  static const struct {
    TC_EC_curve curve;
    TC_hash_algorithm hash;
    size_t width;
    const char *key, *digest, *signature;
  } answers[] = {{TC_EC_P256, TC_HASH_SHA256, 32,
                  "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
                  "AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF",
                  "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
                  "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"},
                 {TC_EC_P384, TC_HASH_SHA384, 48,
                  "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8"
                  "96D5724E4C70A825F872C9EA60D2EDF5",
                  "9A9083505BC92276AEC4BE312696EF7BF3BF603F4BBD381196A029F340585312"
                  "313BCA4A9B5B890EFEE42C77B1EE25FE",
                  "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C"
                  "81A648152E44ACF96E36DD1E80FABE46"
                  "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F"
                  "A329C145786E679E7B82C71A38628AC8"}};
  uint8_t key[48], digest[48], public_key[97], signature[96], expected[96];
  TC_EC_workspace key_workspace;
  TC_ECDSA_workspace sign_workspace;
  for (size_t i = 0; i < sizeof answers / sizeof answers[0]; ++i) {
    const size_t width = answers[i].width;
    munit_assert_size(tc_test_hex(answers[i].key, key, sizeof key), ==, width);
    munit_assert_size(tc_test_hex(answers[i].digest, digest, sizeof digest), ==, width);
    munit_assert_size(tc_test_hex(answers[i].signature, expected, sizeof expected), ==, 2 * width);
    TC_work_budget key_work = {UINT32_MAX};
    munit_assert_int(TC_EC_public_key(answers[i].curve, (TC_bytes){key, width},
                                      (TC_buffer){public_key, 1 + 2 * width}, &key_workspace,
                                      &key_work),
                     ==, TC_EC_OK);
    TC_work_budget sign_work = {UINT32_MAX};
    const TC_ECDSA_sign_options options = {answers[i].hash, 4};
    munit_assert_int(
        TC_ECDSA_sign_digest(answers[i].curve, &options, (TC_bytes){key, width},
                             (TC_bytes){public_key, 1 + 2 * width}, (TC_bytes){digest, width},
                             (TC_buffer){signature, 2 * width}, &sign_workspace, &sign_work),
        ==, TC_EC_OK);
    munit_assert_memory_equal(2 * width, signature, expected);
    munit_assert_true(tc_test_all_zero(&sign_workspace, sizeof sign_workspace));

    /* NULL spans are argument errors found before any RFC 6979 work, with the
     * signature and work unchanged. */
    memset(signature, 0xa5, sizeof signature);
    sign_work.remaining = UINT32_MAX;
    munit_assert_int(
        TC_ECDSA_sign_digest(answers[i].curve, &options, (TC_bytes){key, width},
                             (TC_bytes){public_key, 1 + 2 * width}, (TC_bytes){NULL, width},
                             (TC_buffer){signature, 2 * width}, &sign_workspace, &sign_work),
        ==, TC_EC_ARGUMENT);
    munit_assert_int(
        TC_ECDSA_sign_digest(answers[i].curve, &options, (TC_bytes){NULL, width},
                             (TC_bytes){public_key, 1 + 2 * width}, (TC_bytes){digest, width},
                             (TC_buffer){signature, 2 * width}, &sign_workspace, &sign_work),
        ==, TC_EC_ARGUMENT);
    munit_assert_true(tc_test_all_value(signature, sizeof signature, 0xa5));
    munit_assert_uint32(sign_work.remaining, ==, UINT32_MAX);
  }
  return MUNIT_OK;
}

/* Wrong key lengths, a short signature, zero candidates and a short budget
 * are found before the RFC 6979 nonce derivation touches the workspace. */
TC_TEST(preflight)
{
  static const struct {
    TC_EC_curve curve;
    TC_hash_algorithm hash;
    size_t width;
  } curves[] = {{TC_EC_P256, TC_HASH_SHA256, 32}, {TC_EC_P384, TC_HASH_SHA384, 48}};
  uint8_t key[48] = {1}, digest[48] = {2}, public_key[97] = {4}, signature[96];
  TC_ECDSA_workspace workspace;
  for (size_t i = 0; i < sizeof curves / sizeof curves[0]; ++i) {
    const size_t width = curves[i].width;
    const uint32_t cost = TC_EC_operation_work(curves[i].curve, TC_EC_OPERATION_SIGN);
    const struct {
      size_t key_length, public_length, capacity, candidates;
      uint32_t work;
      TC_EC_result expected;
    } cases[] = {{width - 1, 1 + 2 * width, 2 * width, 4, UINT32_MAX, TC_EC_INVALID},
                 {width, 2 * width, 2 * width, 4, UINT32_MAX, TC_EC_INVALID},
                 {width, 1 + 2 * width, 2 * width - 1, 4, UINT32_MAX, TC_EC_LIMIT},
                 {width, 1 + 2 * width, 2 * width, 0, UINT32_MAX, TC_EC_LIMIT},
                 {width, 1 + 2 * width, 2 * width, 4, cost - 1, TC_EC_LIMIT}};
    for (size_t c = 0; c < sizeof cases / sizeof cases[0]; ++c) {
      const TC_ECDSA_sign_options options = {curves[i].hash, cases[c].candidates};
      TC_work_budget work = {cases[c].work};
      memset(&workspace, 0x5a, sizeof workspace);
      memset(signature, 0xa5, sizeof signature);
      munit_assert_int(
          TC_ECDSA_sign_digest(curves[i].curve, &options, (TC_bytes){key, cases[c].key_length},
                               (TC_bytes){public_key, cases[c].public_length},
                               (TC_bytes){digest, width}, (TC_buffer){signature, cases[c].capacity},
                               &workspace, &work),
          ==, cases[c].expected);
      munit_assert_uint32(work.remaining, ==, cases[c].work);
      munit_assert_true(tc_test_all_value(&workspace, sizeof workspace, 0x5a));
      munit_assert_true(tc_test_all_value(signature, sizeof signature, 0xa5));
    }
  }
  return MUNIT_OK;
}

TC_TEST(rfc6979_vectors)
{
  char line[1024];
  uint8_t key[48], digest[64], public_key[97], signature[96], expected[96];
  TC_EC_workspace key_workspace;
  TC_ECDSA_workspace sign_workspace;
  size_t count = 0;
  FILE* file;
  if (!rfc6979_vector_path)
    return MUNIT_SKIP;
  file = fopen(rfc6979_vector_path, "r");
  munit_assert_not_null(file);
  while (fgets(line, sizeof line, file)) {
    char *fields[5], *token = strtok(line, " \t\r\n");
    size_t columns = 0;
    while (token) {
      munit_assert_size(columns, <, 5);
      fields[columns++] = token;
      token = strtok(NULL, " \t\r\n");
    }
    munit_assert_size(columns, ==, 5);
    unsigned bits = (unsigned)strtoul(fields[0], NULL, 10);
    TC_EC_curve curve = bits == 192 ? TC_EC_P192 : bits == 256 ? TC_EC_P256 : TC_EC_P384;
    size_t width = bits / 8;
    TC_hash_algorithm hash = strcmp(fields[1], "sha1") == 0     ? TC_HASH_SHA1
                             : strcmp(fields[1], "sha224") == 0 ? TC_HASH_SHA224
                             : strcmp(fields[1], "sha256") == 0 ? TC_HASH_SHA256
                             : strcmp(fields[1], "sha384") == 0 ? TC_HASH_SHA384
                                                                : TC_HASH_SHA512;
    size_t key_len = tc_test_hex(fields[2], key, sizeof key);
    size_t digest_len = tc_test_hex(fields[3], digest, sizeof digest);
    size_t sig_len = tc_test_hex(fields[4], expected, sizeof expected);
    munit_assert_size(key_len, ==, width);
    munit_assert_size(sig_len, ==, 2 * width);
    TC_work_budget key_work = {UINT32_MAX};
    munit_assert_int(TC_EC_public_key(curve, (TC_bytes){key, width},
                                      (TC_buffer){public_key, 1 + 2 * width}, &key_workspace,
                                      &key_work),
                     ==, TC_EC_OK);
    TC_work_budget sign_work = {UINT32_MAX};
    const TC_ECDSA_sign_options options = {hash, 4};
    munit_assert_int(
        TC_ECDSA_sign_digest(curve, &options, (TC_bytes){key, width},
                             (TC_bytes){public_key, 1 + 2 * width}, (TC_bytes){digest, digest_len},
                             (TC_buffer){signature, 2 * width}, &sign_workspace, &sign_work),
        ==, TC_EC_OK);
    if (memcmp(signature, expected, 2 * width) != 0)
      munit_errorf("RFC 6979 vector %zu (P-%u %s): signature mismatch", count, bits, fields[1]);
    ++count;
  }
  munit_assert_int(ferror(file), ==, 0);
  munit_assert_int(fclose(file), ==, 0);
  munit_assert_size(count, ==, 30);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/pinned-answers", pinned_answers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/preflight", preflight, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/vectors", rfc6979_vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ec/rfc6979", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char** argv)
{
  if (argc >= 3 && strcmp(argv[1], "--rfc6979-vectors") == 0) {
    rfc6979_vector_path = argv[2];
    for (int i = 3; i < argc; ++i)
      argv[i - 2] = argv[i];
    argc -= 2;
  }
  return munit_suite_main(&suite, NULL, argc, argv);
}
