/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Composed validators in a build without TC_ENABLE_TWIC that still selects
 * TWIC certificate identity: the TWIC card profiles are rejected. */
#include "validation_fixture.h"
#include "test_util.h"

#if TC_ENABLE_TWIC
#error "This test needs a build without TWIC support"
#endif
#ifndef TC_PKITS_DIR
#error "TC_PKITS_DIR must name the vendored PKITS directory"
#endif

static validation_fixture fixture;
static uint8_t anchor_bytes[FIXTURE_FILE_BYTES], signer_bytes[FIXTURE_FILE_BYTES];

static TC_bytes pkits(const char* name, uint8_t bytes[FIXTURE_FILE_BYTES])
{
  char path[512];
  munit_assert_int(snprintf(path, sizeof path, "%s/%s", TC_PKITS_DIR, name), >, 0);
  return fixture_read(path, bytes);
}

TC_TEST(twic_profiles_need_twic)
{
  static const TC_X509_time at = {2026, 9, 29, 18, 0, 0};
  static const TC_PIV_card_profile profiles[] = {TC_TWIC_LEGACY_CARD, TC_TWIC_NEXGEN_CARD};
  const TC_bytes anchor = pkits("certs/TrustAnchorRootCertificate.crt", anchor_bytes);
  const TC_bytes signer = pkits("certs/GoodCACert.crt", signer_bytes);
  validation_fixture_init(&fixture, anchor, &anchor, 1, NULL, 0, at,
                          TC_VALIDATION_REVOCATION_WHEN_AVAILABLE);
  for (size_t i = 0; i < sizeof profiles / sizeof *profiles; ++i) {
    size_t work = FIXTURE_WORK;
    TC_X509_validation_report report;
    memset(&report, 0xa5, sizeof report);
    munit_assert_int(
        TC_PIV_content_signer_validate(signer, profiles[i], &fixture.context, &work, &report), ==,
        TC_CREDENTIAL_ERROR);
    munit_assert_size(work, ==, FIXTURE_WORK);
    munit_assert_true(tc_test_all_value(&report, sizeof report, 0xa5));
  }
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/twic-profiles", twic_profiles_need_twic, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/credential/twic-disabled", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
