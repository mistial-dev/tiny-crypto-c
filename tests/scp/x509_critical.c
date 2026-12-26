/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "../../src/x509_path_internal.h"
#include "munit.h"
#include <tiny_crypto/scp.h>
#include <tiny_crypto/x509_crypto.h>
#include <string.h>

static MunitResult scp11_leaf_extensions(const MunitParameter params[], void* data)
{
  const uint8_t dn[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, 'A'};
  uint8_t encoded[] = {
      0x30, 0x46, 0x30, 0x16, 0x06, 0x0c, 0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 0x64, 0x00, 0x0a,
      0x02, 0x00, 0x02, 0x01, 0x01, 0xff, 0x04, 0x03, 0x04, 0x01, 0xa1, 0x30, 0x0e, 0x06, 0x03,
      0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x03, 0x08, 0x30, 0x1c, 0x06,
      0x03, 0x55, 0x1d, 0x20, 0x01, 0x01, 0xff, 0x04, 0x12, 0x30, 0x10, 0x30, 0x0e, 0x06, 0x0c,
      0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 0x64, 0x00, 0x0a, 0x02, 0x01, 0x00,
  };
  TC_X509_certificate certificates[2] = {0};
  const TC_TLV_limits limits = {1024, 1024, 64, 8};
  TC_X509_extension_summary summaries[3] = {0};
  tc_x509_path_input input = {certificates,
                              1,
                              2,
                              2048,
                              NULL,
                              NULL,
                              NULL,
                              &limits,
                              NULL,
                              NULL,
                              NULL,
                              summaries,
                              0,
                              0,
                              0,
                              TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS,
                              0};
  uint32_t left[32], right[32];
  uint8_t used[4];
  TC_TLV_frame frames[8];
  TC_bytes oids[4];
  TC_X509_name_workspace names = {left, right, 32, used, 4};
  tc_x509_extension_workspace workspace = {oids, 4, {{frames, 8}, &names}};
  tc_x509_path_usage usage = {0};
  const size_t initial_work = 100000;
  size_t work = initial_work;
  int accepted = 0;
  (void)params;
  (void)data;

  certificates[0].subject = (TC_bytes){dn, sizeof dn};
  certificates[0].issuer = certificates[0].subject;
  certificates[0].public_key.type = TC_KEY_EC;
  certificates[0].extensions = (TC_bytes){encoded, sizeof encoded};
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_UNSUPPORTED);
  usage.scp11_peer = TC_X509_PATH_SCP11_OCE;
  /* Allow the common extension pass, second extension walk, and role policy.
   * Parsing the nested SCP11 value requires its own budget. */
  const size_t outer_work = initial_work - work;
  work = outer_work + sizeof encoded + 3u + 18u;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_LIMIT);
  munit_assert_int(accepted, ==, 0);

  work = initial_work;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_OK);
  munit_assert_int(accepted, ==, 1);

  usage.scp11_peer = TC_X509_PATH_SCP11_SD;
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_INVALID);
  uint8_t sd_dn[] = {0x30, 13, 0x31, 11, 0x30, 9, 6, 3, 0x55, 4, 5, 0x13, 2, '0', 'A'};
  /* Use a matching SD role and subject so only the OCE extension is invalid. */
  encoded[sizeof encoded - 1] = 10;
  certificates[0].subject = (TC_bytes){sd_dn, sizeof sd_dn};
  certificates[0].issuer = certificates[0].subject;
  work = initial_work;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_INVALID);

  enum { private_extension_length = 24 };
  uint8_t sd_extensions[sizeof encoded - private_extension_length];
  sd_extensions[0] = 0x30;
  sd_extensions[1] = sizeof sd_extensions - 2;
  memcpy(sd_extensions + 2, encoded + 2 + private_extension_length, sizeof sd_extensions - 2);
  certificates[0].extensions = (TC_bytes){sd_extensions, sizeof sd_extensions};
  work = initial_work;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_OK);
  munit_assert_int(accepted, ==, 1);

  certificates[0].subject = (TC_bytes){dn, sizeof dn};
  certificates[0].issuer = certificates[0].subject;
  work = initial_work;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_INVALID);

  certificates[0].subject = (TC_bytes){sd_dn, sizeof sd_dn};
  certificates[0].issuer = certificates[0].subject;
  sd_dn[11] = 0x0c; /* UTF8String is a valid Name value, but SDIN requires PrintableString. */
  work = initial_work;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_INVALID);

  sd_dn[11] = 0x13;
  sd_dn[14] = 'G';
  work = initial_work;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_INVALID);
  sd_dn[14] = 'a';
  work = initial_work;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_OK);
  munit_assert_int(accepted, ==, 1);

  uint8_t long_sd_dn[13 + 66];
  memcpy(long_sd_dn, sd_dn, 13);
  memset(long_sd_dn + 13, '0', sizeof long_sd_dn - 13);
  const size_t lengths[] = {1, 64, 66};
  for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
    const size_t length = lengths[i];
    long_sd_dn[1] = (uint8_t)(length + 11u);
    long_sd_dn[3] = (uint8_t)(length + 9u);
    long_sd_dn[5] = (uint8_t)(length + 7u);
    long_sd_dn[12] = (uint8_t)length;
    certificates[0].subject = (TC_bytes){long_sd_dn, length + 13u};
    certificates[0].issuer = certificates[0].subject;
    work = initial_work;
    memset(summaries, 0, sizeof summaries);
    munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                     length == 64 ? TC_TLV_OK : TC_TLV_INVALID);
  }
  certificates[0].subject = (TC_bytes){sd_dn, sizeof sd_dn};
  certificates[0].issuer = certificates[0].subject;

  const uint8_t authorization_extension[] = {
      0x30, 0x17, 0x06, 0x0c, 0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 0x64, 0, 0x0a,
      0x02, 0,    0x01, 0x01, 0x01, 0xff, 0x04, 0x04, 0x04, 0x02, 0xe3, 0,
  };
  uint8_t with_authorization[sizeof sd_extensions + sizeof authorization_extension];
  with_authorization[0] = 0x30;
  with_authorization[1] = sizeof with_authorization - 2;
  memcpy(with_authorization + 2, authorization_extension, sizeof authorization_extension);
  memcpy(with_authorization + 2 + sizeof authorization_extension, sd_extensions + 2,
         sizeof sd_extensions - 2);
  certificates[0].extensions = (TC_bytes){with_authorization, sizeof with_authorization};
  work = initial_work;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_INVALID);

  with_authorization[sizeof with_authorization - 1] = 0;
  usage.scp11_peer = TC_X509_PATH_SCP11_OCE;
  work = initial_work;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_OK);
  munit_assert_int(accepted, ==, 1);

  certificates[0].extensions = (TC_bytes){encoded, sizeof encoded};
  encoded[sizeof encoded - 1] = 0;
  usage.scp11_peer = TC_X509_PATH_SCP11_OCE;
  encoded[23] = 5;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_INVALID);
  encoded[23] = 4;
  encoded[17] = 3;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_UNSUPPORTED);
  encoded[17] = 2;
  certificates[1].subject = certificates[0].subject;
  input.count = 2;
  memset(summaries, 0, sizeof summaries);
  munit_assert_int(tc_x509_path_extensions(&input, &usage, &workspace, &work, &accepted), ==,
                   TC_TLV_UNSUPPORTED);
  return MUNIT_OK;
}

static MunitResult scp11_x509_store_path(const MunitParameter params[], void* data)
{
  /* Synthetic P-256 chain signed with LibreSSL; BF21 contains the leaf. */
  const uint8_t fixture[] = {
      0xbf, 0x21, 0x82, 0x01, 0x72, 0x30, 0x82, 0x01, 0x6e, 0x30, 0x82, 0x01, 0x15, 0xa0, 0x03,
      0x02, 0x01, 0x02, 0x02, 0x01, 0x02, 0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
      0x04, 0x01, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04,
      0x52, 0x6f, 0x6f, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x37, 0x30,
      0x39, 0x33, 0x36, 0x30, 0x36, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x31, 0x32, 0x30, 0x34, 0x30,
      0x39, 0x33, 0x36, 0x30, 0x36, 0x5a, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55,
      0x04, 0x03, 0x0c, 0x04, 0x50, 0x65, 0x65, 0x72, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a,
      0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
      0x07, 0x03, 0x42, 0x00, 0x04, 0xed, 0x61, 0xb9, 0x06, 0x22, 0x06, 0xdd, 0x9f, 0x65, 0x4c,
      0x41, 0x22, 0x35, 0xca, 0x3b, 0x04, 0x7a, 0xaf, 0x9e, 0xc5, 0x33, 0x89, 0xad, 0x06, 0x8a,
      0xaa, 0x09, 0x64, 0xf5, 0xd3, 0xbc, 0xa8, 0x25, 0xff, 0x6a, 0x13, 0x66, 0xd3, 0x86, 0x95,
      0x40, 0x5a, 0x72, 0x5d, 0x30, 0x2a, 0xae, 0xfe, 0x44, 0x26, 0x4a, 0x42, 0xd4, 0xc5, 0xde,
      0xc0, 0xbb, 0x22, 0x13, 0xf2, 0x3e, 0x24, 0xb5, 0x4b, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x0c,
      0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06,
      0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x03, 0x08, 0x30, 0x09,
      0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x02, 0x30, 0x00, 0x30, 0x1c, 0x06, 0x03, 0x55, 0x1d,
      0x20, 0x01, 0x01, 0xff, 0x04, 0x12, 0x30, 0x10, 0x30, 0x0e, 0x06, 0x0c, 0x2a, 0x86, 0x48,
      0x86, 0xfc, 0x6b, 0x64, 0x00, 0x0a, 0x02, 0x01, 0x00, 0x30, 0x18, 0x06, 0x0c, 0x2a, 0x86,
      0x48, 0x86, 0xfc, 0x6b, 0x64, 0x00, 0x0a, 0x02, 0x00, 0x02, 0x01, 0x01, 0xff, 0x04, 0x05,
      0x04, 0x03, 0x11, 0x22, 0x33, 0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
      0x01, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x41, 0xda, 0x13, 0xf8, 0x17, 0x30, 0x65,
      0x4c, 0xaa, 0x55, 0x77, 0x16, 0xe0, 0x87, 0xd9, 0x27, 0x3e, 0xf9, 0xc2, 0xfc, 0xed, 0xa1,
      0x92, 0x36, 0x44, 0xbe, 0x30, 0xdc, 0x9f, 0xb4, 0x65, 0xa5, 0x02, 0x21, 0x00, 0x80, 0x60,
      0xf5, 0x66, 0xdc, 0x48, 0x0f, 0x0b, 0xd5, 0xb6, 0x90, 0xe8, 0x7f, 0xaa, 0x91, 0x70, 0xdc,
      0x5e, 0xaa, 0xa5, 0xf7, 0x59, 0xc7, 0x92, 0x5b, 0x5f, 0x56, 0x66, 0x5d, 0x6d, 0xb4, 0x0d,
  };
  const uint8_t root_point[] = {
      0x04, 0xa5, 0x84, 0xb4, 0xa1, 0xde, 0xfe, 0x79, 0xac, 0x02, 0x4d, 0x64, 0x5e,
      0xdd, 0x5f, 0xae, 0xfc, 0x8e, 0x7a, 0xfc, 0x83, 0xe4, 0xac, 0xe0, 0xa3, 0xf4,
      0x1e, 0xee, 0xf9, 0xd9, 0xf2, 0x63, 0x68, 0x1c, 0x1c, 0x09, 0x37, 0xd3, 0x40,
      0x56, 0x0c, 0x1b, 0xf5, 0x8d, 0x18, 0xdd, 0x16, 0x50, 0x28, 0xf4, 0x49, 0x11,
      0xa5, 0xfd, 0x1f, 0xa8, 0xa9, 0x14, 0xc4, 0x2d, 0x06, 0xe2, 0xd3, 0x0e, 0xb9,
  };
  const uint8_t root_name[] = {0x30, 15, 0x31, 13, 0x30, 11,  6,   3,  0x55,
                               4,    3,  0x0c, 4,  'R',  'o', 'o', 't'};
  TC_TLV_frame frames[16];
  TC_bytes oids[16], policies[8], chain[1];
  uint32_t left[64], right[64];
  uint8_t matched[8];
  TC_X509_policy_node nodes[8];
  TC_X509_policy_edge edges[16];
  TC_X509_policy_expected expected[16];
  TC_X509_policy_mapping mappings[8];
  TC_X509_certificate certificates[1];
  TC_X509_extension_summary summaries[1];
  const TC_X509_path_workspace workspace =
      TC_X509_PATH_WORKSPACE_INIT(frames, oids, left, right, matched, nodes, edges, expected,
                                  mappings, policies, certificates, summaries);
  TC_ECDSA_workspace ec;
  TC_X509_native_workspace native = {&ec, NULL, TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK, NULL, NULL};
  TC_X509_path_options options = {0};
  TC_X509_trust_anchor anchor = {0};
  TC_X509_path_report report;
  size_t count = 0;
  (void)params;
  (void)data;

  anchor.name = (TC_bytes){root_name, sizeof root_name};
  const uint8_t ec_oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1};
  const uint8_t p256[] = {6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
  anchor.public_key.algorithm.oid = (TC_bytes){ec_oid, sizeof ec_oid};
  anchor.public_key.algorithm.parameters = (TC_bytes){p256, sizeof p256};
  anchor.public_key.curve_oid = (TC_bytes){p256 + 2, sizeof p256 - 2};
  anchor.public_key.type = TC_KEY_EC;
  anchor.public_key.curve = TC_EC_P256;
  anchor.public_key.bits = 256;
  anchor.public_key.key = (TC_bytes){root_point, sizeof root_point};
  options.at = (TC_X509_time){2027, 1, 1, 0, 0, 0};
  options.parsing = (TC_TLV_limits){4096, 4096, 256, 16};
  options.max_certificates = 1;
  options.max_input = 4096;
  options.max_work = 1000000;
  options.signatures = TC_X509_native_provider(&native);
  /* The fixture is signed with ecdsa-with-SHA1. It follows the GlobalPlatform
   * certificate profile, which the generic path rejects. */
  options.flags = TC_X509_PATH_ALLOW_SHA1 | TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS;
  munit_assert_int(
      TC_SCP11_certificate_store_chain((TC_bytes){fixture, sizeof fixture}, chain, 1, &count), ==,
      TC_SCP_OK);
  munit_assert_int(TC_X509_path_validate(chain, count, &anchor, &options, &workspace, &report), ==,
                   TC_X509_PATH_UNSUPPORTED);
  options.flags = TC_X509_PATH_ALLOW_SHA1 | TC_X509_PATH_SCP11_SD;
  munit_assert_int(TC_X509_path_validate(chain, count, &anchor, &options, &workspace, &report), ==,
                   TC_X509_PATH_INVALID);
  options.flags = TC_X509_PATH_ALLOW_SHA1 | TC_X509_PATH_SCP11_OCE;
  munit_assert_int(TC_X509_path_validate(chain, count, &anchor, &options, &workspace, &report), ==,
                   TC_X509_PATH_VALID);
  munit_assert_int(report.public_key.type, ==, TC_KEY_EC);
  munit_assert_size(report.public_key.key.length, ==, 65);
  TC_TLV_reader reader;
  TC_X509_extension extension;
  unsigned subject_ids = 0;
  munit_assert_int(TC_X509_extensions_init(&reader, certificates[0].extensions, &options.parsing),
                   ==, TC_TLV_OK);
  TC_TLV_result result;
  while ((result = TC_X509_extension_next(&reader, &extension)) == TC_TLV_OK) {
    TC_SCP11_x509_extension decoded;
    TC_SCP_result parsed =
        TC_SCP11_x509_extension_parse(extension.oid, extension.critical, extension.value, &decoded);
    if (parsed == TC_SCP_UNSUPPORTED)
      continue;
    munit_assert_int(parsed, ==, TC_SCP_OK);
    munit_assert_int(decoded.kind, ==, TC_SCP11_X509_SUBJECT_ID);
    munit_assert_size(decoded.subject_id.length, ==, 3);
    munit_assert_memory_equal(3, ((uint8_t[]){0x11, 0x22, 0x33}), decoded.subject_id.data);
    ++subject_ids;
  }
  munit_assert_int(result, ==, TC_TLV_END);
  munit_assert_uint(subject_ids, ==, 1);
  return MUNIT_OK;
}

int main(int argc, char* argv[])
{
  static MunitTest tests[] = {
      {"/store_path", scp11_x509_store_path, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/leaf_extensions", scp11_leaf_extensions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  static const MunitSuite suite = {"/scp11/x509", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
