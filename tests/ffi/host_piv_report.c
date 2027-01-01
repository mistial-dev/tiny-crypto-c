/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Card check evidence through the host ABI. */
#include "munit.h"
#include "test_util.h"
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/piv_card_check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t load_root(uint8_t* out, size_t capacity)
{
  FILE* file = fopen(TC_VECTOR_DIR "/cms/norevavail/root.der", "rb");
  munit_assert_not_null(file);
  const size_t length = fread(out, 1, capacity, file);
  fclose(file);
  return length;
}

static TC_FFI_workspace workspace_of(size_t size)
{
  const TC_FFI_workspace workspace = {malloc(size), size};
  munit_assert_not_null(workspace.data);
  memset(workspace.data, 0xa5, size);
  return workspace;
}

TC_TEST(evidence)
{
  if (!TC_FFI_piv_inventory_size() || !TC_FFI_validation_size())
    return MUNIT_SKIP;
  static uint8_t root[4096];
  const size_t length = load_root(root, sizeof root);
  const TC_FFI_bytes anchor = {root, length};
  const TC_FFI_trust trust = {
      .anchors = &anchor, .anchor_count = 1, .year = 2027, .month = 1, .day = 1};
  TC_FFI_workspace validation = {malloc(TC_FFI_validation_size()), TC_FFI_validation_size()};
  TC_FFI_workspace scratch = {malloc(TC_FFI_piv_inventory_size()), TC_FFI_piv_inventory_size()};
  munit_assert_not_null(validation.data);
  munit_assert_not_null(scratch.data);

  /* One read CHUID and the copy of it read before secure messaging. */
  static const uint8_t object[] = {0x53, 3, 0x34, 1, 1};
  static uint8_t copy[] = {0x53, 3, 0x34, 1, 1};
  const uint16_t responses[] = {0x3000, 0x9000};
  const TC_FFI_bytes data = {object, sizeof object}, plain = {copy, sizeof copy};
  const uint16_t requirement[] = {TC_PIV_CHECK_COPY_MATCH, 0, 0x3000};
  static size_t layout[1024];
  TC_FFI_piv_card_evidence evidence = {
      .plain_responses = responses, .plain_data = &plain, .plain_count = 1};
  for (unsigned changed = 0; changed < 2; ++changed) {
    copy[4] = (uint8_t)(1 + changed);
    munit_assert_int(TC_FFI_piv_card_check_evidence(
                         TC_PIV_APPLICATION_PIV, TC_FFI_CARD_PIV, 0, 0, responses, &data, 1,
                         requirement, 1, 0, &trust, &(size_t){1000000}, &validation, scratch,
                         layout, sizeof layout / sizeof *layout, &evidence),
                     ==, TC_FFI_OK);
    munit_assert_size(layout[0], ==, !changed);
  }
  evidence.content_trust = &trust;
  munit_assert_int(TC_FFI_piv_card_check_evidence(TC_PIV_APPLICATION_PIV, TC_FFI_CARD_PIV, 0, 0,
                                                  responses, &data, 1, requirement, 1, 0, &trust,
                                                  &(size_t){1000000}, &validation, scratch, layout,
                                                  sizeof layout / sizeof *layout, &evidence),
                   ==, TC_FFI_ARGUMENT);
  free(validation.data);
  free(scratch.data);
  return MUNIT_OK;
}

/* A rejected evidence argument leaves every workspace and the work counter as
 * they were. The content workspace is checked before the card context uses the
 * validation workspace. */
typedef struct {
  TC_FFI_trust trust, content_trust;
  TC_FFI_bytes anchor, content_anchor;
  TC_FFI_workspace validation, scratch, content, small;
  TC_FFI_piv_card_evidence evidence;
  uint8_t root[4096];
  size_t root_length;
} rejection;

enum { REJECTION_WORK = 1000000, SMALL_WORKSPACE = 64, ENTRIES = 1024 };

static void rejection_init(rejection* r)
{
  r->root_length = load_root(r->root, sizeof r->root);
  r->anchor = (TC_FFI_bytes){r->root, r->root_length};
  r->trust =
      (TC_FFI_trust){.anchors = &r->anchor, .anchor_count = 1, .year = 2027, .month = 1, .day = 1};
  r->content_anchor = r->anchor;
  r->content_trust = r->trust;
  r->content_trust.anchors = &r->content_anchor;
  r->validation = workspace_of(TC_FFI_validation_size());
  r->scratch = workspace_of(TC_FFI_piv_inventory_size() + 4096);
  r->content = workspace_of(TC_FFI_validation_size());
  r->small = workspace_of(SMALL_WORKSPACE);
  r->evidence = (TC_FFI_piv_card_evidence){.content_trust = &r->content_trust,
                                           .content_validation = &r->content};
}

static void rejection_free(rejection* r)
{
  free(r->validation.data);
  free(r->scratch.data);
  free(r->content.data);
  free(r->small.data);
}

static const uint16_t absent[] = {0x3000, 0x6a82};
static const TC_FFI_bytes nothing = {0};
static const uint16_t chuid_rule[] = {TC_PIV_CHECK_COPY_MATCH, 0, 0x3000};

static void rejected_card_check(rejection* r, const uint16_t* responses, const TC_FFI_bytes* data,
                                const uint16_t* requirement, int32_t expected)
{
  static size_t layout[ENTRIES];
  size_t work = REJECTION_WORK;
  munit_assert_int(TC_FFI_piv_card_check_evidence(TC_PIV_APPLICATION_PIV, TC_FFI_CARD_PIV, 0, 0,
                                                  responses, data, 1, requirement, 1, 0, &r->trust,
                                                  &work, &r->validation, r->scratch, layout,
                                                  ENTRIES, &r->evidence),
                   ==, expected);
  munit_assert_size(work, ==, REJECTION_WORK);
  munit_assert_true(tc_test_all_value(r->validation.data, r->validation.capacity, 0xa5));
}

/* Copy bytes into the content workspace, run the check and compare. */
static const void* in_content(rejection* r, const void* value, size_t length)
{
  memset(r->content.data, 0xa5, r->content.capacity);
  return memcpy(r->content.data, value, length);
}

TC_TEST(content_workspace)
{
  if (!TC_FFI_piv_inventory_size() || !TC_FFI_validation_size())
    return MUNIT_SKIP;
  static rejection r;
  rejection_init(&r);

  r.evidence.content_validation = &r.small;
  rejected_card_check(&r, absent, &nothing, chuid_rule, TC_FFI_LIMIT);
  munit_assert_true(tc_test_all_value(r.small.data, r.small.capacity, 0xa5));
  r.evidence.content_validation = &r.content;

  /* Content trust bytes inside the content or the validation workspace. */
  const TC_FFI_workspace* const holders[] = {&r.content, &r.validation};
  for (size_t i = 0; i < 2; ++i) {
    memcpy(holders[i]->data, r.root, r.root_length);
    r.content_anchor.data = holders[i]->data;
    static size_t layout[ENTRIES];
    size_t work = REJECTION_WORK;
    munit_assert_int(TC_FFI_piv_card_check_evidence(TC_PIV_APPLICATION_PIV, TC_FFI_CARD_PIV, 0, 0,
                                                    absent, &nothing, 1, chuid_rule, 1, 0, &r.trust,
                                                    &work, &r.validation, r.scratch, layout,
                                                    ENTRIES, &r.evidence),
                     ==, TC_FFI_ARGUMENT);
    munit_assert_size(work, ==, REJECTION_WORK);
    munit_assert_memory_equal(r.root_length, holders[i]->data, r.root);
    memset(holders[i]->data, 0xa5, holders[i]->capacity);
    r.content_anchor.data = r.root;
  }

  /* Capture inputs inside the content workspace. */
  rejected_card_check(&r, in_content(&r, absent, sizeof absent), &nothing, chuid_rule,
                      TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof absent, r.content.data, absent);
  rejected_card_check(&r, absent, in_content(&r, &nothing, sizeof nothing), chuid_rule,
                      TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof nothing, r.content.data, &nothing);
  static const uint8_t object[] = {0x53, 3, 0x34, 1, 1};
  static const uint16_t present[] = {0x3000, 0x9000};
  const TC_FFI_bytes held = {in_content(&r, object, sizeof object), sizeof object};
  rejected_card_check(&r, present, &held, chuid_rule, TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof object, r.content.data, object);
  rejected_card_check(&r, absent, &nothing, in_content(&r, chuid_rule, sizeof chuid_rule),
                      TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof chuid_rule, r.content.data, chuid_rule);
  rejection_free(&r);
  return MUNIT_OK;
}

static int32_t TC_FFI_CALL silent_card(void* context, const uint8_t* command, size_t length,
                                       uint8_t* answer, size_t capacity, size_t* written)
{
  (void)context;
  (void)command;
  (void)length;
  (void)answer;
  (void)capacity;
  (void)written;
  return TC_FFI_IO;
}

static int32_t TC_FFI_CALL no_entropy(void* context, uint8_t* output, size_t length)
{
  (void)context;
  (void)output;
  (void)length;
  return TC_FFI_ERROR;
}

static void rejected_proof(rejection* r, const TC_FFI_workspace* job, const uint32_t* policy,
                           const TC_FFI_entropy* entropy, const uint16_t* requirement,
                           int32_t expected)
{
  static size_t layout[ENTRIES];
  size_t work = REJECTION_WORK;
  uint32_t proof_work = REJECTION_WORK;
  munit_assert_int(TC_FFI_piv_inventory_prove_evidence(
                       job, policy, TC_PIV_CARD_PROVE_CARD_AUTHENTICATION, entropy, &proof_work, 0,
                       requirement, 1, 0, &r->trust, &work, &r->validation, r->scratch, layout,
                       ENTRIES, &r->evidence),
                   ==, expected);
  munit_assert_size(work, ==, REJECTION_WORK);
  munit_assert_uint32(proof_work, ==, REJECTION_WORK);
  munit_assert_true(tc_test_all_value(r->validation.data, r->validation.capacity, 0xa5));
}

TC_TEST(proof_content_workspace)
{
  if (!TC_FFI_piv_inventory_size() || !TC_FFI_validation_size() || !TC_FFI_piv_link_size())
    return MUNIT_SKIP;
  static rejection r;
  rejection_init(&r);
  const TC_FFI_workspace job = workspace_of(TC_FFI_piv_link_size());
  munit_assert_int(
      TC_FFI_piv_link_init(&job, silent_card, NULL, TC_FFI_APDU_SHORT, 0, 0, 100, 0, 0, 0), ==,
      TC_FFI_OK);
  static const uint32_t policy[9] = {2027, 1, 1, 0, 0, 0, TC_FFI_CARD_PIV, 0, 0};
  const TC_FFI_entropy entropy = {no_entropy, NULL};
  r.evidence.content_validation = &r.small;
  static size_t layout[ENTRIES];
  size_t work = REJECTION_WORK;
  uint32_t proof_work = REJECTION_WORK;
  const int32_t status = TC_FFI_piv_inventory_prove_evidence(
      &job, policy, TC_PIV_CARD_PROVE_CARD_AUTHENTICATION, &entropy, &proof_work, 0, chuid_rule, 1,
      0, &r.trust, &work, &r.validation, r.scratch, layout, ENTRIES, &r.evidence);
  if (status != TC_FFI_UNSUPPORTED) {
    munit_assert_int(status, ==, TC_FFI_LIMIT);
    munit_assert_true(tc_test_all_value(r.small.data, r.small.capacity, 0xa5));
    r.evidence.content_validation = &r.content;
    rejected_proof(&r, &job, in_content(&r, policy, sizeof policy), &entropy, chuid_rule,
                   TC_FFI_ARGUMENT);
    munit_assert_memory_equal(sizeof policy, r.content.data, policy);
    rejected_proof(&r, &job, policy, in_content(&r, &entropy, sizeof entropy), chuid_rule,
                   TC_FFI_ARGUMENT);
    munit_assert_memory_equal(sizeof entropy, r.content.data, &entropy);
    rejected_proof(&r, &job, policy, &entropy, in_content(&r, chuid_rule, sizeof chuid_rule),
                   TC_FFI_ARGUMENT);
    munit_assert_memory_equal(sizeof chuid_rule, r.content.data, chuid_rule);
  }
  munit_assert_int(TC_FFI_piv_link_clear(&job), ==, TC_FFI_OK);
  free(job.data);
  rejection_free(&r);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/evidence", evidence, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/content_workspace", content_workspace, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/proof_content_workspace", proof_content_workspace, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ffi/piv-report", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char** argv)
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
