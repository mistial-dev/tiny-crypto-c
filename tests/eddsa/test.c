/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Ed25519 and Ed448 verification over the record files described in
 * signature_vectors.h: tests/vectors/eddsa and the Wycheproof documents that
 * tests/wycheproof.py converts. The first valid record of each curve also
 * checks the call contract in src/eddsa_internal.h. */
#include "eddsa_internal.h"
#include "munit.h"
#include "signature_vectors.h"
#include <stdio.h>
#include <string.h>

typedef tc_test_signature_record record;

static const char* path;

static int is_448(const record* r)
{
  return !strcmp(r->algorithm, "ed448");
}

static TC_result verify(const record* r, const TC_bytes* parts, size_t count,
                        TC_EdDSA_workspace* workspace, TC_work_budget* work)
{
  const TC_bytes key = {r->key, r->key_length};
  const TC_bytes signature = {r->signature, r->signature_length};
#if TC_ENABLE_ED448
  if (is_448(r))
    return tc_ed448_verify(key, parts, count, signature, (TC_bytes){r->context, r->context_length},
                           workspace, work);
#endif
#if TC_ENABLE_ED25519
  if (!is_448(r))
    return tc_ed25519_verify(key, parts, count, signature, workspace, work);
#endif
  /* This build leaves the curve out. No check expects this status. */
  return TC_RESULT_ERROR;
}

/* Verify with the message as one span and again as four, one of them empty. */
static void check_verdict(const record* r, TC_EdDSA_workspace* workspace)
{
  const TC_result expected = r->valid ? TC_RESULT_OK : TC_RESULT_INVALID;
  const size_t first = r->message_length / 3;
  const TC_bytes whole[] = {{r->message, r->message_length}};
  const TC_bytes split[] = {{r->message, first},
                            {NULL, 0},
                            {r->message + first, r->message_length - first - first},
                            {r->message + r->message_length - first, first}};
  const uint32_t cost = is_448(r) ? TC_ED448_VERIFY_WORK : TC_ED25519_VERIFY_WORK;
  TC_work_budget work = {cost};
  const TC_result one = verify(r, whole, 1, workspace, &work);
  if (one != expected)
    munit_errorf("vector %s: status %d, expected %d", r->id, one, expected);
  work.remaining = cost;
  const TC_result many = verify(r, split, 4, workspace, &work);
  if (many != expected)
    munit_errorf("vector %s split: status %d, expected %d", r->id, many, expected);
}

/* Argument, length and budget failures leave the workspace and budget alone.
 * Verification wipes the workspace. r is a valid record. */
static void check_contract(const record* r, TC_EdDSA_workspace* workspace)
{
  const uint32_t cost = is_448(r) ? TC_ED448_VERIFY_WORK : TC_ED25519_VERIFY_WORK;
  const TC_bytes message = {r->message, r->message_length};
  TC_work_budget work = {cost - 1};
  static record changed;

  memset(workspace, 0xa5, sizeof *workspace);
  munit_assert_int(verify(r, &message, 1, workspace, &work), ==, TC_RESULT_LIMIT);
  munit_assert_uint32(work.remaining, ==, cost - 1);
  work.remaining = cost;
  munit_assert_int(verify(r, NULL, 1, workspace, &work), ==, TC_RESULT_ARGUMENT);
  const TC_bytes null_part = {NULL, 1};
  munit_assert_int(verify(r, &null_part, 1, workspace, &work), ==, TC_RESULT_ARGUMENT);
  const TC_bytes inside = {(const uint8_t*)workspace, 1};
  munit_assert_int(verify(r, &inside, 1, workspace, &work), ==, TC_RESULT_ARGUMENT);
  munit_assert_int(verify(r, &message, 1, NULL, &work), ==, TC_RESULT_ARGUMENT);
  munit_assert_int(verify(r, &message, 1, workspace, NULL), ==, TC_RESULT_ARGUMENT);
  changed = *r;
  --changed.key_length;
  munit_assert_int(verify(&changed, &message, 1, workspace, &work), ==, TC_RESULT_INVALID);
  changed = *r;
  ++changed.key_length;
  changed.key[r->key_length] = 0;
  munit_assert_int(verify(&changed, &message, 1, workspace, &work), ==, TC_RESULT_INVALID);
  changed = *r;
  ++changed.signature_length;
  changed.signature[r->signature_length] = 0;
  munit_assert_int(verify(&changed, &message, 1, workspace, &work), ==, TC_RESULT_INVALID);
  if (is_448(r)) {
    changed = *r;
    changed.context_length = TC_ED448_CONTEXT_BYTES + 1;
    munit_assert_int(verify(&changed, &message, 1, workspace, &work), ==, TC_RESULT_ARGUMENT);
  }
  munit_assert_uint32(work.remaining, ==, cost);
  munit_assert_true(tc_test_all_value(workspace, sizeof *workspace, 0xa5));

  /* The charge is exact, and it stays consumed when verification fails. */
  changed = *r;
  changed.signature[0] ^= 1u;
  work.remaining = cost + 7;
  munit_assert_int(verify(&changed, &message, 1, workspace, &work), ==, TC_RESULT_INVALID);
  munit_assert_uint32(work.remaining, ==, 7);
  munit_assert_true(tc_test_all_zero(workspace, sizeof *workspace));
}

TC_TEST(vectors)
{
  static record r;
  static TC_EdDSA_workspace workspace;
  int contract_checked[2] = {0, 0};
  size_t count = 0;
  FILE* file;
  if (!path)
    return MUNIT_SKIP;
  file = fopen(path, "r");
  munit_assert_not_null(file);
  while (tc_test_signature_read(file, &r)) {
    const int curve = is_448(&r);
    munit_assert_true(curve || !strcmp(r.algorithm, "ed25519"));
    if (curve ? !TC_ENABLE_ED448 : !TC_ENABLE_ED25519)
      continue;
    check_verdict(&r, &workspace);
    if (r.valid && !contract_checked[curve]) {
      check_contract(&r, &workspace);
      contract_checked[curve] = 1;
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
  MunitSuite suite = {"/eddsa", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  if (argc == 3 && !strcmp(argv[1], "--vectors")) {
    path = argv[2];
    argc = 1;
  }
  return munit_suite_main(&suite, NULL, argc, argv);
}
