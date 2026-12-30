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

TC_TEST(evidence)
{
  if (!TC_FFI_piv_inventory_size() || !TC_FFI_validation_size())
    return MUNIT_SKIP;
  static uint8_t root[4096];
  FILE* file = fopen(TC_VECTOR_DIR "/cms/norevavail/root.der", "rb");
  munit_assert_not_null(file);
  const size_t length = fread(root, 1, sizeof root, file);
  fclose(file);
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
    munit_assert_int(TC_FFI_piv_card_check_evidence(TC_PIV_APPLICATION_PIV, TC_FFI_CARD_PIV, 0, 0,
                                                    responses, &data, 1, requirement, 1, 0, &trust,
                                                    1000000, &validation, scratch, layout,
                                                    sizeof layout / sizeof *layout, &evidence),
                     ==, TC_FFI_OK);
    munit_assert_size(layout[0], ==, !changed);
  }
  evidence.content_trust = &trust;
  munit_assert_int(TC_FFI_piv_card_check_evidence(TC_PIV_APPLICATION_PIV, TC_FFI_CARD_PIV, 0, 0,
                                                  responses, &data, 1, requirement, 1, 0, &trust,
                                                  1000000, &validation, scratch, layout,
                                                  sizeof layout / sizeof *layout, &evidence),
                   ==, TC_FFI_ARGUMENT);
  free(validation.data);
  free(scratch.data);
  return MUNIT_OK;
}

static MunitTest tests[] = {{"/evidence", evidence, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ffi/piv-report", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char** argv)
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
