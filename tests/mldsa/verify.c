/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* ML-DSA verification (FIPS 204) over signature record files, with
 * algorithms ml-dsa-44, ml-dsa-65 and ml-dsa-87. The sources are
 * tests/vectors/ml_dsa and the Wycheproof documents that tests/wycheproof.py
 * converts. The first valid record of each set also checks the call contract
 * in src/mldsa_internal.h. */
#include "mldsa_internal.h"
#include "munit.h"
#include "signature_vectors.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* path;
static TC_MLDSA_workspace workspace;

/* The parameter set named by a record, or 0 for another algorithm. */
static unsigned record_set(const tc_test_signature_record* r)
{
  return strncmp(r->algorithm, "ml-dsa-", 7) == 0 ? (unsigned)strtoul(r->algorithm + 7, NULL, 10)
                                                  : 0;
}

/* Verify with the given spans, one message part and a budget of units. */
static TC_result verify_with(unsigned set, TC_bytes key, TC_bytes message, TC_bytes context,
                             TC_bytes signature, uint32_t units)
{
  TC_work_budget work = {units};
  return tc_mldsa_verify(set, key, &message, 1, context, signature, &workspace, &work);
}

/* Verify r with its message split into two parts at first. */
static TC_result verify_split(const tc_test_signature_record* r, size_t first)
{
  const unsigned set = record_set(r);
  const TC_bytes parts[2] = {{r->message, first}, {r->message + first, r->message_length - first}};
  TC_work_budget work = {tc_mldsa_verify_work(set)};
  return tc_mldsa_verify(set, (TC_bytes){r->key, r->key_length}, parts, 2,
                         (TC_bytes){r->context, r->context_length},
                         (TC_bytes){r->signature, r->signature_length}, &workspace, &work);
}

/* A context over 255 bytes is a caller error (Algorithm 3 step 1). Every
 * other rejected vector is INVALID. */
static TC_result expected_result(const tc_test_signature_record* r)
{
  if (r->valid)
    return TC_RESULT_OK;
  return r->context_length > TC_MLDSA_MAX_CONTEXT_BYTES ? TC_RESULT_ARGUMENT : TC_RESULT_INVALID;
}

/* Flip one bit of bytes, expect rejection and restore it. */
static void reject_flip(const tc_test_signature_record* r, uint8_t* bytes, size_t index)
{
  bytes[index] ^= 1;
  munit_assert_int(verify_split(r, 0), ==, TC_RESULT_INVALID);
  bytes[index] ^= 1;
}

/* Argument, limit, length and tamper behavior. r is a valid record. */
static void check_contract(tc_test_signature_record* r)
{
  static uint8_t long_context[TC_MLDSA_MAX_CONTEXT_BYTES + 1];
  const unsigned set = record_set(r);
  const uint32_t units = tc_mldsa_verify_work(set);
  /* 32 units for each of the k * (l + 1) products (FIPS 204 section 4, Table 1).
   * test_doc_sync.py holds the documented signature_work minimums to these. */
  const uint32_t expected_units = set == 44 ? 640 : set == 65 ? 1152 : 2048;
  munit_assert_uint32(units, ==, expected_units);
  const TC_bytes key = {r->key, r->key_length}, message = {r->message, r->message_length};
  const TC_bytes context = {r->context, r->context_length};
  const TC_bytes signature = {r->signature, r->signature_length};
  TC_work_budget work = {units + 5};

  munit_assert_int(tc_mldsa_verify(set, key, &message, 1, context, signature, &workspace, &work),
                   ==, TC_RESULT_OK);
  munit_assert_uint32(work.remaining, ==, 5);
  munit_assert_int(tc_mldsa_verify(set, key, &message, 1, context, signature, &workspace, &work),
                   ==, TC_RESULT_LIMIT);
  munit_assert_uint32(work.remaining, ==, 5);
  munit_assert_int(verify_with(set, key, message, context, signature, units - 1), ==,
                   TC_RESULT_LIMIT);

  /* NULL and overlapping storage, and an unknown set. */
  work.remaining = units;
  munit_assert_int(tc_mldsa_verify(set, key, &message, 1, context, signature, NULL, &work), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(tc_mldsa_verify(set, key, &message, 1, context, signature, &workspace, NULL), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(tc_mldsa_verify(set, key, NULL, 1, context, signature, &workspace, &work), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(tc_mldsa_verify(43, key, &message, 1, context, signature, &workspace, &work), ==,
                   TC_RESULT_UNSUPPORTED);
  munit_assert_uint32(work.remaining, ==, units);
  const TC_bytes inside = {(const uint8_t*)&workspace, 4};
  const TC_bytes null_span = {NULL, 1};
  munit_assert_int(verify_with(set, inside, message, context, signature, units), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(verify_with(set, key, inside, context, signature, units), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(verify_with(set, key, message, inside, signature, units), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(verify_with(set, key, message, context, inside, units), ==, TC_RESULT_ARGUMENT);
  munit_assert_int(verify_with(set, null_span, message, context, signature, units), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(verify_with(set, key, null_span, context, signature, units), ==,
                   TC_RESULT_ARGUMENT);
  munit_assert_int(verify_with(set, key, message, (TC_bytes){long_context, sizeof long_context},
                               signature, units),
                   ==, TC_RESULT_ARGUMENT);
  munit_assert_int(verify_with(set, key, message, (TC_bytes){long_context, sizeof long_context - 1},
                               signature, units),
                   ==, TC_RESULT_INVALID);

  /* Lengths are exact and cost nothing. */
  const size_t key_bytes = set == 44   ? TC_MLDSA44_PUBLIC_KEY_BYTES
                           : set == 65 ? TC_MLDSA65_PUBLIC_KEY_BYTES
                                       : TC_MLDSA87_PUBLIC_KEY_BYTES;
  const size_t signature_bytes = set == 44   ? TC_MLDSA44_SIGNATURE_BYTES
                                 : set == 65 ? TC_MLDSA65_SIGNATURE_BYTES
                                             : TC_MLDSA87_SIGNATURE_BYTES;
  munit_assert_size(r->key_length, ==, key_bytes);
  munit_assert_size(r->signature_length, ==, signature_bytes);
  for (int delta = -1; delta <= 1; delta += 2) {
    munit_assert_int(verify_with(set, (TC_bytes){r->key, key_bytes + (size_t)delta}, message,
                                 context, signature, 0),
                     ==, TC_RESULT_INVALID);
    munit_assert_int(verify_with(set, key, message, context,
                                 (TC_bytes){r->signature, signature_bytes + (size_t)delta}, 0),
                     ==, TC_RESULT_INVALID);
  }

  /* One flipped bit in rho, t1, c~, z, the hint, the context and the message. */
  reject_flip(r, r->key, 0);
  reject_flip(r, r->key, r->key_length - 1);
  reject_flip(r, r->signature, 0);
  reject_flip(r, r->signature, r->signature_length / 2);
  reject_flip(r, r->signature, r->signature_length - 1);
  if (r->context_length)
    reject_flip(r, r->context, 0);
  if (r->message_length)
    reject_flip(r, r->message, r->message_length - 1);

  /* Message parts hash as their concatenation. */
  const size_t splits[] = {0, r->message_length / 2, r->message_length};
  for (size_t i = 0; i < sizeof splits / sizeof splits[0]; ++i)
    munit_assert_int(verify_split(r, splits[i]), ==, TC_RESULT_OK);
}

#if TC_ENABLE_ML_DSA && TC_MLDSA_ENABLE_44
/* HintBitUnpack (FIPS 204 Algorithm 21 step 9) rejects a position listed twice.
 * With t1 = 0 and z = 0 the recomputed w' is zero, so one hint at position 5
 * makes w1[0][5] = 43 and every other coefficient 0. The same list with the
 * position repeated names the same hint set, so only that check rejects it. */
static void check_repeated_hint(void)
{
  static const uint8_t message_byte = 'm';
  static uint8_t key[TC_MLDSA44_PUBLIC_KEY_BYTES], signature[TC_MLDSA44_SIGNATURE_BYTES];
  static uint8_t w1[4 * 192];
  uint8_t tr[64], mu[64];
  TC_Keccak_state hash;
  const uint8_t empty_context[2] = {0, 0};
  tc_keccak_init(&hash, TC_KECCAK_SHAKE256_RATE);
  tc_keccak_absorb(&hash, key, sizeof key);
  tc_keccak_finish(&hash, TC_KECCAK_DOMAIN_SHAKE);
  tc_keccak_squeeze(&hash, tr, sizeof tr);
  tc_keccak_init(&hash, TC_KECCAK_SHAKE256_RATE);
  tc_keccak_absorb(&hash, tr, sizeof tr);
  tc_keccak_absorb(&hash, empty_context, sizeof empty_context);
  tc_keccak_absorb(&hash, &message_byte, 1);
  tc_keccak_finish(&hash, TC_KECCAK_DOMAIN_SHAKE);
  tc_keccak_squeeze(&hash, mu, sizeof mu);
  /* w1Encode packs 6 bits a coefficient: 43 at coefficient 5 starts at bit 30. */
  for (unsigned bit = 0; bit < 6; ++bit)
    w1[(30 + bit) / 8] |= (uint8_t)(((43u >> bit) & 1u) << ((30 + bit) % 8));
  tc_keccak_init(&hash, TC_KECCAK_SHAKE256_RATE);
  tc_keccak_absorb(&hash, mu, sizeof mu);
  tc_keccak_absorb(&hash, w1, sizeof w1);
  tc_keccak_finish(&hash, TC_KECCAK_DOMAIN_SHAKE);
  tc_keccak_squeeze(&hash, signature, 32);
  /* z = 0 is BitPack of gamma1 = 2^17 in 18 bits, for 4 * 256 coefficients. */
  for (size_t i = 0; i < 4 * 256; ++i)
    signature[32 + (18 * i + 17) / 8] |= (uint8_t)(1u << ((18 * i + 17) % 8));
  uint8_t* hint = signature + sizeof signature - 84;
  const TC_bytes message = {&message_byte, 1}, context = {NULL, 0};
  for (unsigned repeated = 0; repeated < 2; ++repeated) {
    hint[0] = 5;
    hint[1] = repeated ? 5 : 0;
    memset(hint + 80, repeated ? 2 : 1, 4);
    munit_assert_int(verify_with(44, (TC_bytes){key, sizeof key}, message, context,
                                 (TC_bytes){signature, sizeof signature}, 640),
                     ==, repeated ? TC_RESULT_INVALID : TC_RESULT_OK);
  }
}
#endif

/* Records of disabled sets are checked for UNSUPPORTED and left out of the
 * reported count. */
TC_TEST(vectors)
{
  static tc_test_signature_record r;
  unsigned checked = 0; /* one bit per parameter set */
  size_t count = 0;
  FILE* file;
  if (!path)
    return MUNIT_SKIP;
#if TC_ENABLE_ML_DSA && TC_MLDSA_ENABLE_44
  check_repeated_hint();
#endif
  file = fopen(path, "r");
  munit_assert_not_null(file);
  while (tc_test_signature_read(file, &r)) {
    const unsigned set = record_set(&r);
    const unsigned bit = set == 44 ? 1u : set == 65 ? 2u : 4u;
    munit_assert_true(set == 44 || set == 65 || set == 87);
    if (!tc_mldsa_verify_work(set)) {
      munit_assert_int(verify_split(&r, 0), ==,
                       r.context_length > TC_MLDSA_MAX_CONTEXT_BYTES ? TC_RESULT_ARGUMENT
                                                                     : TC_RESULT_UNSUPPORTED);
      continue;
    }
    const TC_result status = verify_split(&r, r.message_length / 3);
    if (status != expected_result(&r))
      munit_errorf("%s vector %s: status %d, expected %d", r.algorithm, r.id, (int)status,
                   (int)expected_result(&r));
    if (r.valid && !(checked & bit)) {
      check_contract(&r);
      checked |= bit;
    }
    ++count;
  }
  munit_assert_int(fclose(file), ==, 0);
  tc_test_report_records(count);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/vectors", vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/mldsa", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  if (argc == 3 && !strcmp(argv[1], "--vectors")) {
    path = argv[2];
    argc = 1;
  }
  return munit_suite_main(&suite, NULL, argc, argv);
}
