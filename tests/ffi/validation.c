/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/config.h>
#include <tiny_crypto/validation.h>
#include "test_util.h"
#include "../credential/validation_fixture.h"
#include <stdlib.h>
#include <string.h>

TC_TEST(boundaries)
{
  const uint8_t empty_sequence[] = {0x30, 0};
  const TC_FFI_bytes input = {empty_sequence, sizeof empty_sequence};
  const TC_FFI_limits bounds = {4096, 4096, 512, 16};
  size_t remaining = 0;
#if TC_ENABLE_X509_PUBLIC_KEY && TC_X509_PUBLIC_KEY_TYPES
  size_t key_fields[15] = {73};
  munit_assert_int(TC_FFI_x509_subject_public_key(input, key_fields, 14), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_x509_subject_public_key(input, key_fields, 15), ==, TC_FFI_INVALID);
  munit_assert_size(key_fields[0], ==, 73);
#if TC_DER_OPERATIONS & TC_DER_OP_ALGORITHM_IDENTIFIER
#if TC_X509_NATIVE_SELECTED(MESSAGE) && TC_X509_SIG_SELECTED(MESSAGE)
  const TC_FFI_bytes overlap_part = {(const uint8_t*)&remaining, sizeof remaining};
  munit_assert_int(TC_FFI_x509_verify_message(&overlap_part, 1, input, input, input, &remaining),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_message(NULL, 1, input, input, input, &remaining), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_message(&input, SIZE_MAX, input, input, input, &remaining),
                   ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_x509_verify_message(&input, 1, input, input, input, &remaining), ==,
                   TC_FFI_LIMIT);
#endif
#if TC_X509_NATIVE_SELECTED(DIGEST) && TC_X509_SIG_SELECTED(DIGEST)
  const TC_FFI_bytes overlap_digest = {(const uint8_t*)&remaining, sizeof remaining};
  munit_assert_int(TC_FFI_x509_verify_digest(overlap_digest, input, input, input, &remaining), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_digest(input, input, input, input, NULL), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_digest(input, input, input, input, &remaining), ==,
                   TC_FFI_LIMIT);
#endif
#endif
#endif
#if TC_X509_NATIVE_SELECTED(MESSAGE) && TC_X509_SIG_SELECTED(CERTIFICATE) &&                       \
    TC_X509_EXPOSE_CERTIFICATE_READ
  munit_assert_int(TC_FFI_x509_verify_signature(input, input, bounds, NULL), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_signature(input, input, bounds, &remaining), ==,
                   TC_FFI_LIMIT);
  remaining = 128;
  munit_assert_int(TC_FFI_x509_verify_signature(input, input, bounds, &remaining), ==,
                   TC_FFI_INVALID);
  munit_assert_size(remaining, <, 128);
#else
  munit_assert_int(TC_FFI_x509_verify_signature(input, input, bounds, &remaining), ==,
                   TC_FFI_UNSUPPORTED);
#endif
  munit_assert_uint(TC_FFI_COMPAT_STRICT, ==, TC_COMPAT_STRICT);
  munit_assert_uint(TC_FFI_COMPAT_CRL_THIS_UPDATE, ==, TC_COMPAT_CRL_THIS_UPDATE);
  munit_assert_uint(TC_FFI_COMPAT_CMS_BER_ENVELOPE, ==, TC_COMPAT_CMS_BER_ENVELOPE);
  munit_assert_uint(TC_FFI_COMPAT_CMS_BER_ATTRIBUTES, ==, TC_COMPAT_CMS_BER_ATTRIBUTES);
  munit_assert_uint(TC_FFI_COMPAT_CMS_ABSENT_RSA_PARAMETERS, ==,
                    TC_COMPAT_CMS_ABSENT_RSA_PARAMETERS);
#if !TC_PIV_NEEDS_CARD_CERTIFICATE_VALIDATION
  munit_assert_int(TC_FFI_piv_card_certificate_validate((TC_FFI_bytes){0}, NULL, NULL, 0, NULL,
                                                        NULL, NULL, NULL),
                   ==, TC_FFI_UNSUPPORTED);
#endif
#if !TC_X509_NATIVE_SELECTED(MESSAGE)
  munit_assert_size(TC_FFI_validation_size(), ==, 0);
  munit_assert_size(TC_FFI_validation_alignment(), ==, 0);
  munit_assert_int(TC_FFI_x509_validate((TC_FFI_bytes){0}, NULL, NULL, NULL, NULL), ==,
                   TC_FFI_UNSUPPORTED);
  return MUNIT_OK;
#elif !TC_X509_NATIVE_SELECTED(DIGEST)
  munit_assert_size(TC_FFI_validation_size(), >, 0);
  munit_assert_int(TC_FFI_cms_validate((TC_FFI_bytes){0}, NULL, NULL, NULL, NULL, NULL), ==,
                   TC_FFI_UNSUPPORTED);
  return MUNIT_OK;
#else
  const size_t size = TC_FFI_validation_size();
  const size_t alignment = TC_FFI_validation_alignment();
  munit_assert_size(size, >, 0);
  munit_assert_size(alignment, >, 1);
  munit_assert_size(alignment % TC_validation_workspace_alignment(), ==, 0);
  uint8_t* scratch = malloc(size + 1);
  munit_assert_not_null(scratch);
  memset(scratch, 0xa5, size + 1);
  TC_FFI_workspace workspace = {scratch, size - 1};
  const uint8_t der[] = {0x30, 0};
  const TC_FFI_bytes encoded = {der, sizeof der};
  TC_FFI_trust trust = {.anchors = &encoded, .anchor_count = 1, .year = 2026, .month = 1, .day = 1};
  TC_FFI_validation_report report;
  memset(&report, 0xa5, sizeof report);
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace, &report), ==,
                   TC_FFI_LIMIT);
  workspace = (TC_FFI_workspace){scratch + 1, size};
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  workspace.data = scratch;
  trust.revocation = 3;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.revocation = 0;
  trust.key_usage = 0x200;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.key_usage = 0;
  /* has_max_depth is a flag. A nonzero max_depth without it is ignored. */
  trust.has_max_depth = 2;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.has_max_depth = 0;
  trust.crl_count = SIZE_MAX;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace, &report), ==,
                   TC_FFI_LIMIT);
  trust.crl_count = 1;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  const TC_FFI_bytes overlap = {scratch, 1};
  trust.crls = &overlap;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.crl_count = 0;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace,
                                        (TC_FFI_validation_report*)scratch),
                   ==, TC_FFI_ARGUMENT);
  TC_FFI_cms_request cms = {.expected_type = encoded, .detached = &overlap, .detached_count = 1};
  munit_assert_int(TC_FFI_cms_validate(encoded, &cms, &trust, &(size_t){100}, &workspace, &report),
                   ==, TC_FFI_ARGUMENT);
  cms.detached_count = 0;
  trust.compatibility = TC_FFI_COMPAT_CMS_BER_ENVELOPE;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){100}, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.compatibility = UINT32_MAX;
  munit_assert_int(TC_FFI_cms_validate(encoded, &cms, &trust, &(size_t){100}, &workspace, &report),
                   ==, TC_FFI_ARGUMENT);
  trust.compatibility = TC_FFI_COMPAT_STRICT;
  cms.attribute_oids = UINT32_MAX;
  munit_assert_int(TC_FFI_cms_validate(encoded, &cms, &trust, &(size_t){100}, &workspace, &report),
                   ==, TC_FFI_ARGUMENT);
#if TC_PIV_NEEDS_CARD_CERTIFICATE_VALIDATION
  TC_FFI_card_certificate_request card = {.profile = TC_FFI_CARD_PIV,
                                          .key_reference = TC_FFI_CARD_KEY_CARD_AUTHENTICATION};
  size_t row[8];
  memset(row, 0xa5, sizeof row);
  munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &card, row, 7, &trust,
                                                        &(size_t){100}, &workspace, &report),
                   ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &card, (size_t*)scratch, 8, &trust,
                                                        &(size_t){100}, &workspace, &report),
                   ==, TC_FFI_ARGUMENT);
  card.key_reference += 256;
  munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &card, row, 8, &trust,
                                                        &(size_t){100}, &workspace, &report),
                   ==, TC_FFI_ARGUMENT);
  card.key_reference = TC_FFI_CARD_KEY_PIV_AUTHENTICATION;
  card.card_guid = (TC_FFI_bytes){(const uint8_t*)row, 16};
  munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &card, row, 8, &trust,
                                                        &(size_t){100}, &workspace, &report),
                   ==, TC_FFI_ARGUMENT);
  /* Caller errors take precedence over a depleted trust budget. */
  const uint8_t guid[16] = {0};
  const TC_FFI_card_certificate_request invalid[] = {
      {.profile = TC_FFI_CARD_PIV,
       .key_reference = TC_FFI_CARD_KEY_PIV_AUTHENTICATION,
       .card_guid = {guid, sizeof guid - 1}},
#if TC_PIV_NEEDS_TWIC_IDENTIFIERS
      {.profile = TC_FFI_CARD_PIV,
       .key_reference = TC_FFI_CARD_KEY_CARD_AUTHENTICATION,
       .twic_reader_policy = 1},
      {.profile = TC_FFI_CARD_TWIC_NEXGEN,
       .key_reference = TC_FFI_CARD_KEY_PIV_AUTHENTICATION,
       .card_guid = {guid, sizeof guid}},
      {.profile = TC_FFI_CARD_CIV,
       .key_reference = TC_FFI_CARD_KEY_PIV_AUTHENTICATION,
       .card_guid = {guid, sizeof guid},
       .twic_reader_policy = 1},
#endif
  };
  for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++)
    munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &invalid[i], row, 8, &trust,
                                                          &(size_t){0}, &workspace, &report),
                     ==, TC_FFI_ARGUMENT);
  munit_assert_true(tc_test_all_value(&report, sizeof report, 0xa5));
  munit_assert_true(tc_test_all_value(row, sizeof row, 0xa5));
#endif
  munit_assert_true(tc_test_all_value(scratch, size + 1, 0xa5));
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, &(size_t){0}, &workspace, &report), ==,
                   TC_FFI_LIMIT);
  munit_assert_true(tc_test_all_zero(scratch, size));
  munit_assert_uint8(scratch[size], ==, 0xa5);
  munit_assert_true(tc_test_all_value(&report, sizeof report, 0xa5));
  free(scratch);
  return MUNIT_OK;
#endif
}
#if TC_X509_NATIVE_SELECTED(MESSAGE) && TC_ENABLE_CREDENTIAL
#define CIV_VECTORS TC_VECTOR_DIR "/cms/credential/"

/* The CIV signer vectors of tools/generate_credential_signer_vectors.py and one
 * validation workspace. */
typedef struct {
  uint8_t root_bytes[FIXTURE_FILE_BYTES], signer_bytes[FIXTURE_FILE_BYTES],
      other_bytes[FIXTURE_FILE_BYTES];
  TC_FFI_bytes root, signer, other;
  TC_FFI_workspace workspace;
  TC_FFI_trust trust;
  TC_FFI_validation_report report;
} civ_fixture;

static TC_FFI_bytes civ_read(const char* path, uint8_t bytes[FIXTURE_FILE_BYTES])
{
  const TC_bytes read = fixture_read(path, bytes);
  return (TC_FFI_bytes){read.data, read.length};
}

static void civ_open(civ_fixture* civ)
{
  civ->root = civ_read(CIV_VECTORS "civ-root.der", civ->root_bytes);
  civ->signer = civ_read(CIV_VECTORS "civ-signer.der", civ->signer_bytes);
  civ->other = civ_read(CIV_VECTORS "civ-other-signer.der", civ->other_bytes);
  civ->workspace.capacity = TC_FFI_validation_size();
  civ->workspace.data = malloc(civ->workspace.capacity);
  munit_assert_not_null(civ->workspace.data);
  civ->trust = (TC_FFI_trust){.anchors = &civ->root,
                              .anchor_count = 1,
                              .year = 2027,
                              .month = 1,
                              .day = 1,
                              .revocation = TC_FFI_REVOCATION_WHEN_AVAILABLE};
}

static int32_t civ_validate(civ_fixture* civ, TC_FFI_bytes signer)
{
  return TC_FFI_piv_content_signer_validate(signer, TC_FFI_CARD_CIV, &civ->trust,
                                            &(size_t){FIXTURE_WORK}, &civ->workspace, &civ->report);
}

/* The initial policy set is the user-initial-policy-set of RFC 5280 section
 * 6.1.1 (c). An empty one selects id-civContentSigning for a CIV signer. */
TC_TEST(civ_initial_policies)
{
  static civ_fixture civ;
  civ_open(&civ);
  /* id-civContentSigning, 1.2.3.4, 1.2.3.5 and anyPolicy. */
  static const uint8_t civ_oid[] = {0x2b, 6, 1, 4, 1, 0x81, 0xbb, 0x53, 1, 1, 2, 4};
  static const uint8_t other_oid[] = {0x2a, 3, 4}, unrelated_oid[] = {0x2a, 3, 5};
  static const uint8_t any_oid[] = {0x55, 0x1d, 0x20, 0};
  TC_FFI_bytes policies[TC_FFI_VALIDATION_MAX_PARTS + 1];
  for (size_t i = 0; i < sizeof policies / sizeof *policies; ++i)
    policies[i] = (TC_FFI_bytes){other_oid, sizeof other_oid};

  munit_assert_int(civ_validate(&civ, civ.signer), ==, TC_FFI_OK);
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_INVALID);
  civ.trust.initial_policies = policies;
  civ.trust.initial_policy_count = 1;
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_OK);
  munit_assert_int(civ_validate(&civ, civ.signer), ==, TC_FFI_INVALID);
  policies[0] = (TC_FFI_bytes){any_oid, sizeof any_oid};
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_OK);
  policies[0] = (TC_FFI_bytes){unrelated_oid, sizeof unrelated_oid};
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_INVALID);
  policies[1] = (TC_FFI_bytes){civ_oid, sizeof civ_oid};
  civ.trust.initial_policy_count = 2;
  munit_assert_int(civ_validate(&civ, civ.signer), ==, TC_FFI_OK);
  civ.trust.initial_policy_count = TC_FFI_VALIDATION_MAX_PARTS;
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_OK);

  /* Rejected arguments leave the report unchanged. */
  memset(&civ.report, 0xa5, sizeof civ.report);
  civ.trust.initial_policy_count = TC_FFI_VALIDATION_MAX_PARTS + 1;
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_LIMIT);
  civ.trust.initial_policy_count = 1;
  static const uint8_t unfinished[] = {0x2a, 0x81};
  policies[0] = (TC_FFI_bytes){unfinished, sizeof unfinished};
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_ARGUMENT);
  policies[0] = (TC_FFI_bytes){other_oid, 0};
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_ARGUMENT);
  policies[0] = (TC_FFI_bytes){civ.workspace.data, 1};
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_ARGUMENT);
  civ.trust.initial_policies = civ.workspace.data;
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_ARGUMENT);
  civ.trust.initial_policies = NULL;
  munit_assert_int(civ_validate(&civ, civ.other), ==, TC_FFI_ARGUMENT);
  munit_assert_true(tc_test_all_value(&civ.report, sizeof civ.report, 0xa5));

  /* The call charges the caller's counter on success and on failure. */
  policies[0] = (TC_FFI_bytes){other_oid, sizeof other_oid};
  civ.trust.initial_policies = policies;
  size_t work = FIXTURE_WORK;
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, &work, &civ.workspace, &civ.report),
                   ==, TC_FFI_OK);
  munit_assert_size(work, ==, civ.report.remaining);
  munit_assert_size(work, <, FIXTURE_WORK);
  const size_t cost = FIXTURE_WORK - work;
  work = cost - 1;
  memset(&civ.report, 0xa5, sizeof civ.report);
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, &work, &civ.workspace, &civ.report),
                   ==, TC_FFI_LIMIT);
  munit_assert_size(work, <, cost - 1);
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, NULL, &civ.workspace, &civ.report),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, (size_t*)&civ.report,
                                        &civ.workspace, &civ.report),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_true(tc_test_all_value(&civ.report, sizeof civ.report, 0xa5));

  /* initial_policies alone is advisory for a path that demands no policy.
   * REQUIRE_EXPLICIT_POLICY enforces it (RFC 5280 section 6.1.5). */
  policies[0] = (TC_FFI_bytes){unrelated_oid, sizeof unrelated_oid};
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, &(size_t){FIXTURE_WORK},
                                        &civ.workspace, &civ.report),
                   ==, TC_FFI_OK);
  civ.trust.path_flags = TC_FFI_X509_PATH_REQUIRE_EXPLICIT_POLICY;
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, &(size_t){FIXTURE_WORK},
                                        &civ.workspace, &civ.report),
                   ==, TC_FFI_INVALID);
  policies[0] = (TC_FFI_bytes){civ_oid, sizeof civ_oid};
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, &(size_t){FIXTURE_WORK},
                                        &civ.workspace, &civ.report),
                   ==, TC_FFI_OK);
  civ.trust.path_flags = 0;
  memset(&civ.report, 0xa5, sizeof civ.report);

  /* A DER TrustAnchorList (RFC 5914 section 4) with the root as its one
   * certificate choice. */
  static uint8_t anchor_list[FIXTURE_FILE_BYTES + 4];
  anchor_list[0] = 0x30;
  anchor_list[1] = 0x82;
  anchor_list[2] = (uint8_t)(civ.root.length >> 8);
  anchor_list[3] = (uint8_t)civ.root.length;
  memcpy(anchor_list + 4, civ.root.data, civ.root.length);
  const TC_FFI_bytes listed = {anchor_list, civ.root.length + 4};
  civ.trust.anchors = &listed;
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, &(size_t){FIXTURE_WORK},
                                        &civ.workspace, &civ.report),
                   !=, TC_FFI_OK);
  civ.trust.path_flags = TC_FFI_TRUST_ANCHOR_LISTS;
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, &(size_t){FIXTURE_WORK},
                                        &civ.workspace, &civ.report),
                   ==, TC_FFI_OK);
  civ.trust.path_flags = 0;
  civ.trust.anchors = &civ.root;
  memset(&civ.report, 0xa5, sizeof civ.report);

  /* TC_X509_PATH_BASELINE_REQUIREMENTS applies to a plain certificate
   * validation. This signer is no TLS server, and credential checks reject the
   * bit. */
  civ.trust.initial_policy_count = 0;
  civ.trust.path_flags = TC_X509_PATH_BASELINE_REQUIREMENTS;
  munit_assert_int(civ_validate(&civ, civ.signer), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, &(size_t){FIXTURE_WORK},
                                        &civ.workspace, &civ.report),
                   ==, TC_ENABLE_X509_BASELINE_REQUIREMENTS ? TC_FFI_INVALID : TC_FFI_UNSUPPORTED);
  civ.trust.path_flags = 0;
  munit_assert_int(TC_FFI_x509_validate(civ.signer, &civ.trust, &(size_t){FIXTURE_WORK},
                                        &civ.workspace, &civ.report),
                   ==, TC_FFI_OK);
  memset(&civ.report, 0xa5, sizeof civ.report);
  civ.trust.initial_policy_count = 1;

  /* Operations without a use for the field. Path checks take their initial
   * policies as arguments. */
  policies[0] = (TC_FFI_bytes){other_oid, sizeof other_oid};
  civ.trust.initial_policies = policies;
  civ.trust.revocation = TC_FFI_REVOCATION_REQUIRED;
  size_t row[30];
  TC_FFI_bytes responder;
  munit_assert_int(TC_FFI_x509_path_check_revocation(&civ.other, 1, 0, &civ.trust, NULL, 0, 0, 0, 0,
                                                     0, 0, &(size_t){FIXTURE_WORK}, &civ.workspace,
                                                     row, 30),
                   ==, TC_FFI_ARGUMENT);
  /* Path revocation takes a validated path, so a depth limit has no use. */
  civ.trust.initial_policy_count = 0;
  civ.trust.has_max_depth = 1;
  munit_assert_int(TC_FFI_x509_path_check_revocation(&civ.other, 1, 0, &civ.trust, NULL, 0, 0, 0, 0,
                                                     0, 0, &(size_t){FIXTURE_WORK}, &civ.workspace,
                                                     row, 30),
                   ==, TC_FFI_ARGUMENT);
  civ.trust.has_max_depth = 0;
  civ.trust.initial_policy_count = 1;
  civ.trust.revocation = 0;
  const TC_FFI_limits limits = {4096, 4096, 512, 16};
  munit_assert_int(TC_FFI_x509_path_check(&civ.workspace, 0, civ.other, &civ.trust,
                                          (TC_FFI_bytes){0}, NULL, 0, 0, 0, limits,
                                          &(size_t){FIXTURE_WORK}, row, 30, NULL, 0),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_ocsp_response_verify(
                       &civ.workspace, civ.other, civ.other, &civ.trust, (TC_FFI_bytes){0}, 1, 0, 0,
                       1, 1, limits, &(size_t){FIXTURE_WORK}, row, 30, &responder),
                   ==, TC_FFI_ARGUMENT);
  free(civ.workspace.data);
  return MUNIT_OK;
}
#endif

#if TC_X509_NATIVE_SELECTED(MESSAGE) && TC_X509_NATIVE_SELECTED(DIGEST)
#define NOREVAVAIL_VECTORS TC_VECTOR_DIR "/cms/norevavail/"

/* A signer under noRevAvail (RFC 9608) has no CRL evidence. Every mode that
 * accepts it reports revocation_checked=0. */
TC_TEST(cms_no_rev_avail)
{
  static uint8_t root_bytes[FIXTURE_FILE_BYTES], signed_bytes[FIXTURE_FILE_BYTES];
  const TC_bytes root = fixture_read(NOREVAVAIL_VECTORS "root.der", root_bytes);
  const TC_bytes message = fixture_read(NOREVAVAIL_VECTORS "signed.p7s", signed_bytes);
  static const uint8_t data_oid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1};
  const TC_FFI_bytes anchor = {root.data, root.length};
  const TC_FFI_bytes encoded = {message.data, message.length};
  const TC_FFI_cms_request request = {.expected_type = {data_oid, sizeof data_oid}};
  TC_FFI_workspace workspace = {NULL, TC_FFI_validation_size()};
  workspace.data = malloc(workspace.capacity);
  munit_assert_not_null(workspace.data);
  TC_FFI_trust trust = {.anchors = &anchor, .anchor_count = 1, .year = 2027, .month = 1, .day = 1};
  const uint32_t accepting[] = {TC_FFI_REVOCATION_REQUIRED, TC_FFI_REVOCATION_WHEN_AVAILABLE};
  for (size_t i = 0; i < sizeof accepting / sizeof *accepting; ++i) {
    trust.revocation = accepting[i];
    TC_FFI_validation_report report = {0, 0, 1};
    munit_assert_int(TC_FFI_cms_validate(encoded, &request, &trust, &(size_t){FIXTURE_WORK},
                                         &workspace, &report),
                     ==, TC_FFI_OK);
    munit_assert_uint32(report.revocation_checked, ==, 0);
  }
  trust.revocation = TC_FFI_REVOCATION_REQUIRED_FOR_ALL;
  TC_FFI_validation_report report;
  memset(&report, 0xa5, sizeof report);
  munit_assert_int(
      TC_FFI_cms_validate(encoded, &request, &trust, &(size_t){FIXTURE_WORK}, &workspace, &report),
      !=, TC_FFI_OK);
  munit_assert_true(tc_test_all_value(&report, sizeof report, 0xa5));
  free(workspace.data);
  return MUNIT_OK;
}

/* An anchor index outside DER anchors is known before any parsing, so the
 * rejection leaves the work counter unchanged. */
TC_TEST(revocation_anchor_index)
{
  static uint8_t der[] = {0x30, 0};
  const TC_FFI_bytes encoded = {der, sizeof der};
  const TC_FFI_trust trust = {.anchors = &encoded,
                              .anchor_count = 1,
                              .year = 2027,
                              .month = 1,
                              .day = 1,
                              .revocation = TC_FFI_REVOCATION_REQUIRED};
  const size_t size = TC_FFI_validation_size();
  const TC_FFI_workspace workspace = {malloc(size), size};
  munit_assert_not_null(workspace.data);
  size_t row[19], work = 1000;
  munit_assert_int(TC_FFI_x509_path_check_revocation(&encoded, 1, 1, &trust, NULL, 0, 0, 0, 0, 0, 0,
                                                     &work, &workspace, row, 19),
                   ==, TC_FFI_ARGUMENT);
  free(workspace.data);
  munit_assert_size(work, ==, 1000);
  return MUNIT_OK;
}
#endif

static MunitTest tests[] = {
    {"/boundaries", boundaries, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if TC_X509_NATIVE_SELECTED(MESSAGE) && TC_ENABLE_CREDENTIAL
    {"/civ_initial_policies", civ_initial_policies, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_X509_NATIVE_SELECTED(MESSAGE) && TC_X509_NATIVE_SELECTED(DIGEST)
    {"/cms_no_rev_avail", cms_no_rev_avail, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/revocation_anchor_index", revocation_anchor_index, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ffi/validation", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char** argv)
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
