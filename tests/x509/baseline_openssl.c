/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Serial numbers under the CA/Browser Forum TLS Baseline Requirements profile.
 * Sections 7.1.2.1, 7.1.2.6 and 7.1.2.7 of version 2.3.2 ask for a number
 * above zero and below 2^159, one bit less than RFC 5280 section 4.1.2.2. */
#include "ocsp_fixture.h"
#include "openssl_fixture.h"
#include "test_util.h"
#include <tiny_crypto/x509_path.h>
#include <openssl/ec.h>

enum { DER_CAPACITY = 2048 };
static ocsp_fixture fixture;
static uint8_t root_der[DER_CAPACITY], leaf_der[DER_CAPACITY];
static const TC_X509_time at = {2026, 6, 15, 12, 0, 0};

/* Issue a certificate that meets the profile, with serial as its number. */
static TC_bytes issue(X509* certificate, EVP_PKEY* signer, const char* serial, int negative,
                      uint8_t* out)
{
  BIGNUM* number = NULL;
  munit_assert_int(BN_hex2bn(&number, serial), >, 0);
  BN_set_negative(number, negative);
  munit_assert_not_null(BN_to_ASN1_INTEGER(number, X509_get_serialNumber(certificate)));
  BN_free(number);
  return (TC_bytes){out, encode_certificate(certificate, signer, EVP_sha256(), out, DER_CAPACITY)};
}

static X509* make_root(EVP_PKEY* key)
{
  X509* root = make_certificate(key, "tiny-crypto-c TLS root", NULL);
  add_extension(root, NID_basic_constraints, "critical,CA:TRUE");
  add_extension(root, NID_key_usage, "critical,keyCertSign,cRLSign");
  return root;
}

static X509* make_server(EVP_PKEY* key, const X509* root)
{
  X509* leaf = make_certificate(key, "www.example.com", root);
  munit_assert_int(ASN1_TIME_set_string_X509(X509_getm_notBefore(leaf), "20260601000000Z"), ==, 1);
  munit_assert_int(ASN1_TIME_set_string_X509(X509_getm_notAfter(leaf), "20260801000000Z"), ==, 1);
  add_extension(leaf, NID_subject_alt_name, "DNS:www.example.com");
  add_extension(leaf, NID_ext_key_usage, "serverAuth");
  add_extension(leaf, NID_key_usage, "critical,digitalSignature");
  add_extension(leaf, NID_certificate_policies, "2.23.140.1.2.1");
  return leaf;
}

static TC_X509_path_status validate(TC_bytes leaf, const TC_X509_store_anchor* anchor,
                                    unsigned flags)
{
  TC_X509_path_options options = {0};
  TC_X509_path_report report;
  options.at = at;
  options.parsing = fixture.limits;
  options.max_certificates = 4;
  options.max_input = 4 * (size_t)OCSP_FILE_CAPACITY;
  options.max_work = 20000000;
  options.signatures = fixture.signatures;
  options.flags = flags;
  return TC_X509_path_validate_with_anchor(&leaf, 1, anchor, &options, &fixture.workspace, &report);
}

static TC_X509_store_anchor read_anchor(TC_bytes root)
{
  TC_X509_certificate view;
  TC_X509_store_anchor anchor;
  munit_assert_int(TC_X509_read(root, &fixture.limits, &fixture.parser, &view), ==, TC_TLV_OK);
  munit_assert_int(
      TC_X509_store_anchor_from_certificate(&view, &fixture.limits, &fixture.parser, &anchor), ==,
      TC_TLV_OK);
  return anchor;
}

TC_TEST(serial_numbers)
{
  static const struct {
    const char* serial;
    int negative;
    /* Under RFC 5280 in the path, and under the profile in both places. */
    TC_X509_path_status path, baseline;
  } cases[] = {
      {"01", 0, TC_X509_PATH_VALID, TC_X509_PATH_VALID},
      {"80", 0, TC_X509_PATH_VALID, TC_X509_PATH_VALID},
      /* 2^159 - 1, then 2^159, which still has 20 octets. */
      {"7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 0, TC_X509_PATH_VALID, TC_X509_PATH_VALID},
      {"8000000000000000000000000000000000000000", 0, TC_X509_PATH_VALID, TC_X509_PATH_INVALID},
      {"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 0, TC_X509_PATH_VALID, TC_X509_PATH_INVALID},
      {"010000000000000000000000000000000000000000", 0, TC_X509_PATH_INVALID, TC_X509_PATH_INVALID},
      {"00", 0, TC_X509_PATH_INVALID, TC_X509_PATH_INVALID},
      {"01", 1, TC_X509_PATH_INVALID, TC_X509_PATH_INVALID},
  };
  const unsigned lax = TC_X509_PATH_BASELINE_REQUIREMENTS | TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS;
  EVP_PKEY* root_key = EVP_EC_gen("prime256v1");
  EVP_PKEY* leaf_key = EVP_EC_gen("prime256v1");
  size_t i;
  munit_assert_not_null(root_key);
  munit_assert_not_null(leaf_key);
  ocsp_fixture_init(&fixture);
  for (i = 0; i < sizeof cases / sizeof *cases; ++i) {
    X509* root = make_root(root_key);
    X509* leaf = make_server(leaf_key, root);
    TC_X509_store_anchor anchor;
    TC_bytes encoded;
    munit_logf(MUNIT_LOG_DEBUG, "serial case %u", (unsigned)i);
    anchor = read_anchor(issue(root, root_key, "02", 0, root_der));
    encoded = issue(leaf, root_key, cases[i].serial, cases[i].negative, leaf_der);
    munit_assert_int(validate(encoded, &anchor, 0), ==, cases[i].path);
    munit_assert_int(validate(encoded, &anchor, TC_X509_PATH_BASELINE_REQUIREMENTS), ==,
                     cases[i].baseline);
    /* The profile exceptions leave the Baseline Requirements in force. */
    munit_assert_int(validate(encoded, &anchor, lax), ==, cases[i].baseline);

    /* The root's own serial number binds only under the profile. */
    encoded = issue(leaf, root_key, "03", 0, leaf_der);
    anchor = read_anchor(issue(root, root_key, cases[i].serial, cases[i].negative, root_der));
    munit_assert_int(validate(encoded, &anchor, 0), ==, TC_X509_PATH_VALID);
    munit_assert_int(validate(encoded, &anchor, TC_X509_PATH_BASELINE_REQUIREMENTS), ==,
                     cases[i].baseline);
    X509_free(leaf);
    X509_free(root);
  }
  EVP_PKEY_free(leaf_key);
  EVP_PKEY_free(root_key);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/serial-numbers", serial_numbers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/x509/baseline", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
