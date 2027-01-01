/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "ocsp_fixture.h"
#include "test_util.h"
#include "../../examples/x509_ocsp.h"

static const TC_X509_time captured_at = {2026, 9, 28, 6, 0, 0};

static TC_bytes read_fixture(const char* root, unsigned card, const char* suffix,
                             uint8_t bytes[OCSP_FILE_CAPACITY])
{
  char path[512];
  munit_assert_int(snprintf(path, sizeof path, "%s/card%02u_%s.der", root, card, suffix), >, 0);
  return ocsp_read_path(path, bytes);
}

static ocsp_fixture fixture;
static uint8_t issuer_bytes[OCSP_FILE_CAPACITY], response_bytes[OCSP_FILE_CAPACITY];
static uint8_t certificate_bytes[OCSP_FILE_CAPACITY], expected_bytes[OCSP_FILE_CAPACITY];

TC_TEST(captured_responses)
{
  const unsigned cards[] = {1, 2, 3, 4, 10};
  uint8_t request_bytes[512];
  ocsp_fixture_init(&fixture);

  for (size_t i = 0; i < sizeof cards / sizeof *cards; ++i) {
    const unsigned card = cards[i];
    char path[512];
    munit_assert_int(snprintf(path, sizeof path, "%s/card%02u_issuer.der", TC_SD33_OCSP_ROOT, card),
                     >, 0);
    const TC_X509_trust_anchor anchor = ocsp_read_anchor(&fixture, path, issuer_bytes);
    const TC_bytes response = read_fixture(TC_SD33_OCSP_ROOT, card, "response", response_bytes);
    TC_X509_ocsp_response parsed;
    size_t parse_work = 20000000;
    munit_assert_int(TC_X509_ocsp_response_read(response, &fixture.limits, fixture.parser.frames,
                                                16, &parse_work, &parsed),
                     ==, TC_TLV_OK);
    munit_assert_int(parsed.code, ==, TC_X509_OCSP_SUCCESSFUL);
    munit_assert_size(parsed.response_count, >=, 2);
    munit_assert_true(ocsp_span_within(parsed.signed_bytes, response));
    for (unsigned role = 0; role < 2; ++role) {
      TC_bytes certificate = read_fixture(
          TC_SD33_CERT_ROOT, card, role ? "card_auth_cert" : "piv_auth_cert", certificate_bytes);
      TC_X509_ocsp_verify_request request =
          ocsp_request(&fixture, response, certificate, &anchor, captured_at);
      if (card == 1 && role == 0) {
        const TC_hash_algorithm hashes[] = {TC_HASH_SHA1, TC_HASH_SHA256};
        const char* names[] = {"request_sha1", "request_sha256"};
        for (size_t j = 0; j < 2; ++j) {
          TC_bytes expected = read_fixture(TC_SD33_OCSP_ROOT, card, names[j], expected_bytes);
          size_t request_work = 20000000, request_length = 0;
          const TC_X509_ocsp_encode_request encode = {certificate, &anchor, hashes[j],
                                                      (TC_bytes){NULL, 0}, &fixture.limits};
          munit_assert_int(TC_X509_ocsp_request_encode(
                               &encode, &fixture.workspace, &request_work,
                               (TC_buffer){request_bytes, sizeof request_bytes}, &request_length),
                           ==, TC_TLV_OK);
          munit_assert_size(request_length, ==, expected.length);
          munit_assert_memory_equal(request_length, request_bytes, expected.data);
        }
      }
      size_t work = 20000000;
      TC_X509_ocsp_report result = {0};
      munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result),
                       ==, TC_TLV_OK);
      munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
      munit_assert_true(result.has_next_update);
      /* The SD 33 responders are delegates whose certificates are embedded. */
      munit_assert_true(ocsp_span_within(result.responder_certificate, response));
      request.max_responses = 1;
      work = 20000000;
      munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result),
                       ==, TC_TLV_LIMIT);
      ocsp_assert_wiped(&result);
      request.max_responses = 16;
      request.max_certificates = 0;
      work = 20000000;
      munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result),
                       ==, TC_TLV_LIMIT);
      ocsp_assert_wiped(&result);
      request.max_certificates = 4;
      request.time.at = (TC_X509_time){2026, 10, 1, 6, 0, 0};
      work = 20000000;
      munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result),
                       ==, TC_TLV_INVALID);
      ocsp_assert_wiped(&result);
      request.time.at = captured_at;
      uint8_t nonce[32] = {0};
      request.expected_nonce = (TC_bytes){nonce, sizeof nonce};
      work = 20000000;
      munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result),
                       ==, TC_TLV_INVALID);
      ocsp_assert_wiped(&result);
      request.expected_nonce = (TC_bytes){NULL, 0};
      work = 0;
      munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result),
                       ==, TC_TLV_LIMIT);
      ocsp_assert_wiped(&result);
      if (card == 1 && role == 0) {
        TC_X509_certificate changed;
        munit_assert_int(TC_X509_read(certificate, &fixture.limits, &fixture.parser, &changed), ==,
                         TC_TLV_OK);
        uint8_t* serial = (uint8_t*)changed.serial.data;
        serial[changed.serial.length - 1] ^= 1;
        work = 20000000;
        munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result),
                         ==, TC_TLV_INVALID);
        ocsp_assert_wiped(&result);
        serial[changed.serial.length - 1] ^= 1;
      }
    }
  }
  return MUNIT_OK;
}

/* The evaluation time is checked at entry, before any response field is
 * read. An unsuccessful responseStatus has no time fields, so it would expose
 * a late check. That response is UNSUPPORTED and zeroes the result. */
TC_TEST(time_arguments)
{
  static const uint8_t unavailable[] = {0x30, 0x03, 0x0a, 0x01, 0x03};
  ocsp_fixture_init(&fixture);
  char path[512];
  munit_assert_int(snprintf(path, sizeof path, "%s/card01_issuer.der", TC_SD33_OCSP_ROOT), >, 0);
  const TC_X509_trust_anchor anchor = ocsp_read_anchor(&fixture, path, issuer_bytes);
  const TC_bytes certificate =
      read_fixture(TC_SD33_CERT_ROOT, 1, "piv_auth_cert", certificate_bytes);
  TC_X509_ocsp_verify_request request = ocsp_request(
      &fixture, (TC_bytes){unavailable, sizeof unavailable}, certificate, &anchor, captured_at);
  TC_X509_ocsp_report result;
  memset(&result, 0x5a, sizeof result);
  size_t work = 20000000;

  request.time.at = (TC_X509_time){2026, 13, 1, 0, 0, 0};
  munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result), ==,
                   TC_TLV_ARGUMENT);
  ocsp_assert_untouched(&result);
  munit_assert_size(work, ==, 20000000);
  request.time.at = captured_at;
  munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result), ==,
                   TC_TLV_UNSUPPORTED);
  ocsp_assert_wiped(&result);
  return MUNIT_OK;
}

/* A short buffer, including an empty size query, reports the exact length. */
TC_TEST(request_sizing)
{
  uint8_t encoded[512], nonce[32];
  ocsp_fixture_init(&fixture);
  char path[512];
  munit_assert_int(snprintf(path, sizeof path, "%s/card01_issuer.der", TC_SD33_OCSP_ROOT), >, 0);
  const TC_X509_trust_anchor anchor = ocsp_read_anchor(&fixture, path, issuer_bytes);
  const TC_bytes certificate =
      read_fixture(TC_SD33_CERT_ROOT, 1, "piv_auth_cert", certificate_bytes);
  const TC_bytes expected = read_fixture(TC_SD33_OCSP_ROOT, 1, "request_sha1", expected_bytes);
  for (size_t i = 0; i < sizeof nonce; ++i)
    nonce[i] = (uint8_t)(0xa0 + i);
  TC_X509_ocsp_encode_request request = {
      certificate, &anchor, TC_HASH_SHA1, {NULL, 0}, &fixture.limits};
  size_t work = 20000000, length = 1;

  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){NULL, 0}, &length),
                   ==, TC_TLV_LIMIT);
  munit_assert_size(length, ==, expected.length);
  /* length and work are both written, so they must not share storage. */
  size_t shared = 20000000;
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &shared,
                                               (TC_buffer){NULL, 0}, &shared),
                   ==, TC_TLV_ARGUMENT);
  munit_assert_size(shared, ==, 20000000);
  /* The workspace arrays are written, so encoded must not share them. */
  munit_assert_int(TC_X509_ocsp_request_encode(
                       &request, &fixture.workspace, &work,
                       (TC_buffer){(uint8_t*)fixture.workspace.frames.data, expected.length},
                       &length),
                   ==, TC_TLV_ARGUMENT);
  memset(encoded, 0xa5, sizeof encoded);
  length = 0;
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){encoded, expected.length - 1}, &length),
                   ==, TC_TLV_LIMIT);
  munit_assert_size(length, ==, expected.length);
  for (size_t i = 0; i < sizeof encoded; ++i)
    munit_assert_uint8(encoded[i], ==, 0xa5);
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){encoded, expected.length}, &length),
                   ==, TC_TLV_OK);
  munit_assert_size(length, ==, expected.length);
  munit_assert_memory_equal(length, encoded, expected.data);

  /* The nonce extension adds [2] { Extension { id-pkix-ocsp-nonce, OCTET STRING
   * { OCTET STRING nonce } } } after requestList (RFC 6960 4.1.1, RFC 9654 2.1). */
  request.nonce = (TC_bytes){nonce, sizeof nonce};
  size_t required = 0;
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){NULL, 0}, &required),
                   ==, TC_TLV_LIMIT);
  munit_assert_size(required, ==, expected.length + 2 + 2 + 2 + 11 + 2 + 2 + sizeof nonce);
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){encoded, required - 1}, &length),
                   ==, TC_TLV_LIMIT);
  munit_assert_size(length, ==, required);
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){encoded, required}, &length),
                   ==, TC_TLV_OK);
  munit_assert_size(length, ==, required);
  munit_assert_memory_equal(sizeof nonce, encoded + length - sizeof nonce, nonce);

  /* Argument errors leave length unchanged. A later failure clears it. */
  request.nonce = (TC_bytes){nonce, 31};
  length = 77;
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){encoded, sizeof encoded}, &length),
                   ==, TC_TLV_ARGUMENT);
  munit_assert_size(length, ==, 77);
  request.nonce = (TC_bytes){nonce, sizeof nonce};
  length = 77;
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){certificate_bytes, sizeof encoded},
                                               &length),
                   ==, TC_TLV_ARGUMENT);
  munit_assert_size(length, ==, 77);
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){nonce + 8, sizeof encoded}, &length),
                   ==, TC_TLV_ARGUMENT);
  munit_assert_size(length, ==, 77);
  request.hash = TC_HASH_SHA384;
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){encoded, sizeof encoded}, &length),
                   ==, TC_TLV_UNSUPPORTED);
  munit_assert_size(length, ==, 0);
  request.hash = TC_HASH_SHA1;
  length = 77;
  work = 0;
  munit_assert_int(TC_X509_ocsp_request_encode(&request, &fixture.workspace, &work,
                                               (TC_buffer){encoded, sizeof encoded}, &length),
                   ==, TC_TLV_LIMIT);
  munit_assert_size(length, ==, 0);
  return MUNIT_OK;
}

#if TC_ENABLE_X509_OCSP_REQUEST
TC_TEST(request_from_cert_id)
{
  uint8_t encoded[160];
  const TC_bytes expected = read_fixture(TC_SD33_OCSP_ROOT, 1, "request_sha1", expected_bytes);
  TC_X509_ocsp_cert_id id = {
      TC_HASH_SHA1, {expected.data + 23, 20}, {expected.data + 45, 20}, {expected.data + 67, 2}};
  const TC_bytes absent = {NULL, 0};
  size_t length = 0;
  munit_assert_int(TC_X509_ocsp_request_write(&id, absent, (TC_buffer){NULL, 0}, &length), ==,
                   TC_TLV_LIMIT);
  munit_assert_size(length, ==, expected.length);
  munit_assert_int(
      TC_X509_ocsp_request_write(&id, absent, (TC_buffer){encoded, sizeof encoded}, &length), ==,
      TC_TLV_OK);
  munit_assert_memory_equal(length, encoded, expected.data);

  const uint8_t nonce[32] = {0xa5};
  munit_assert_int(TC_X509_ocsp_request_write(&id, (TC_bytes){nonce, sizeof nonce},
                                              (TC_buffer){encoded, sizeof encoded}, &length),
                   ==, TC_TLV_OK);
  munit_assert_size(length, >, expected.length + sizeof nonce);
  munit_assert_memory_equal(sizeof nonce, encoded + length - sizeof nonce, nonce);

  /* Reject an output overlapping a borrowed hash or the length destination. */
  length = 77;
  munit_assert_int(
      TC_X509_ocsp_request_write(&id, absent, (TC_buffer){expected_bytes, 128}, &length), ==,
      TC_TLV_ARGUMENT);
  munit_assert_int(TC_X509_ocsp_request_write(
                       &id, absent, (TC_buffer){(uint8_t*)&length, sizeof length}, &length),
                   ==, TC_TLV_ARGUMENT);
  munit_assert_size(length, ==, 77);
  return MUNIT_OK;
}
#endif

/* RFC 6960 section 4.1.1: issuerNameHash covers the DER of the issuer field
 * in the certificate being checked. A trust-anchor name that is DN-equal but
 * re-encodes one PrintableString as UTF8String gives the same request and
 * still matches the captured response. */
TC_TEST(issuer_name_encoding)
{
  static uint8_t name[OCSP_FILE_CAPACITY];
  uint8_t encoded[512];
  ocsp_fixture_init(&fixture);
  char path[512];
  munit_assert_int(snprintf(path, sizeof path, "%s/card01_issuer.der", TC_SD33_OCSP_ROOT), >, 0);
  TC_X509_trust_anchor anchor = ocsp_read_anchor(&fixture, path, issuer_bytes);
  const TC_bytes certificate =
      read_fixture(TC_SD33_CERT_ROOT, 1, "piv_auth_cert", certificate_bytes);
  const TC_bytes expected = read_fixture(TC_SD33_OCSP_ROOT, 1, "request_sha1", expected_bytes);
  const TC_bytes response = read_fixture(TC_SD33_OCSP_ROOT, 1, "response", response_bytes);

  /* Find an id-at attribute (06 03 55 04 xx) other than countryName, which is
   * PrintableString by definition, with a PrintableString value. */
  munit_assert_size(anchor.name.length, <=, sizeof name);
  memcpy(name, anchor.name.data, anchor.name.length);
  size_t tag = 0;
  for (size_t i = 0; i + 5 < anchor.name.length && !tag; ++i)
    if (name[i] == 0x06 && name[i + 1] == 3 && name[i + 2] == 0x55 && name[i + 3] == 4 &&
        name[i + 4] != 6 && name[i + 5] == 0x13)
      tag = i + 5;
  munit_assert_size(tag, !=, 0);
  name[tag] = 0x0c;
  anchor.name = (TC_bytes){name, anchor.name.length};

  TC_X509_ocsp_encode_request encode = {
      certificate, &anchor, TC_HASH_SHA1, {NULL, 0}, &fixture.limits};
  size_t work = 20000000, length = 0;
  munit_assert_int(TC_X509_ocsp_request_encode(&encode, &fixture.workspace, &work,
                                               (TC_buffer){encoded, sizeof encoded}, &length),
                   ==, TC_TLV_OK);
  munit_assert_size(length, ==, expected.length);
  munit_assert_memory_equal(length, encoded, expected.data);

  TC_X509_ocsp_verify_request request =
      ocsp_request(&fixture, response, certificate, &anchor, captured_at);
  TC_X509_ocsp_report result = {0};
  work = 20000000;
  munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result), ==,
                   TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  return MUNIT_OK;
}

static ExampleX509Workspace example_storage;

/* The example encodes a nonce request and maps each verification status. */
TC_TEST(example)
{
  uint8_t nonce[EXAMPLE_OCSP_NONCE_LENGTH], encoded[EXAMPLE_OCSP_REQUEST_CAPACITY];
  ocsp_fixture_init(&fixture);
  const TC_X509_trust_anchor anchor =
      ocsp_read_anchor(&fixture, TC_SD33_OCSP_ROOT "/card04_issuer.der", issuer_bytes);
  const TC_bytes certificate =
      read_fixture(TC_SD33_CERT_ROOT, 4, "piv_auth_cert", certificate_bytes);
  for (size_t i = 0; i < sizeof nonce; ++i)
    nonce[i] = (uint8_t)(0x30 + i);
  size_t length = 0;
  munit_assert_int(example_ocsp_request(certificate, &anchor, nonce, &example_storage,
                                        (TC_buffer){NULL, 0}, &length),
                   ==, TC_TLV_LIMIT);
  munit_assert_size(length, >, 0);
  munit_assert_size(length, <=, sizeof encoded);
  munit_assert_int(example_ocsp_request(certificate, &anchor, nonce, &example_storage,
                                        (TC_buffer){encoded, sizeof encoded}, &length),
                   ==, TC_TLV_OK);
  munit_assert_memory_equal(sizeof nonce, encoded + length - sizeof nonce, nonce);

  /* The captured responses were produced without a nonce. */
  ExampleOcspCheck check = {
      certificate, &anchor,
      {NULL, 0},   read_fixture(TC_SD33_OCSP_ROOT, 4, "response", response_bytes),
      captured_at, &fixture.signatures,
      NULL};
  TC_X509_ocsp_report result;
  munit_assert_int(example_ocsp_check(&check, &example_storage, &result), ==, EXAMPLE_OCSP_GOOD);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  munit_assert_true(result.responder_nocheck);
  check.nonce = (TC_bytes){nonce, sizeof nonce};
  munit_assert_int(example_ocsp_check(&check, &example_storage, &result), ==,
                   EXAMPLE_OCSP_REJECTED);
  ocsp_assert_wiped(&result);
  check.nonce = (TC_bytes){NULL, 0};
  check.at = (TC_X509_time){2027, 1, 1, 0, 0, 0};
  munit_assert_int(example_ocsp_check(&check, &example_storage, &result), ==,
                   EXAMPLE_OCSP_REJECTED);
  static const uint8_t try_later[] = {0x30, 0x03, 0x0a, 0x01, 0x03};
  check.at = captured_at;
  check.response = (TC_bytes){try_later, sizeof try_later};
  munit_assert_int(example_ocsp_check(&check, &example_storage, &result), ==,
                   EXAMPLE_OCSP_NO_DECISION);
  check.response = (TC_bytes){NULL, 0};
  munit_assert_int(example_ocsp_check(&check, &example_storage, &result), ==, EXAMPLE_OCSP_ERROR);
  ocsp_assert_wiped(&result);
  memset(&result, 0x5a, sizeof result);
  munit_assert_int(example_ocsp_check(NULL, &example_storage, &result), ==, EXAMPLE_OCSP_ERROR);
  ocsp_assert_untouched(&result);

  /* The example storage and work limit cover every SD 33 issuer, including
   * RSA 4096 (card02). */
  const unsigned cards[] = {1, 2, 3, 10};
  for (size_t i = 0; i < sizeof cards / sizeof *cards; ++i) {
    char path[512];
    munit_assert_int(
        snprintf(path, sizeof path, "%s/card%02u_issuer.der", TC_SD33_OCSP_ROOT, cards[i]), >, 0);
    const TC_X509_trust_anchor issuer = ocsp_read_anchor(&fixture, path, issuer_bytes);
    check.issuer = &issuer;
    check.certificate =
        read_fixture(TC_SD33_CERT_ROOT, cards[i], "piv_auth_cert", certificate_bytes);
    check.response = read_fixture(TC_SD33_OCSP_ROOT, cards[i], "response", response_bytes);
    const ExampleOcspStatus status = example_ocsp_check(&check, &example_storage, &result);
    const int unchecked_delegate = result.responder_certificate.data && !result.responder_nocheck;
    munit_assert_int(status, ==,
                     unchecked_delegate ? EXAMPLE_OCSP_CHECK_RESPONDER : EXAMPLE_OCSP_GOOD);
    munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  }
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/captured-responses", captured_responses, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/time-arguments", time_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/request-sizing", request_sizing, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if TC_ENABLE_X509_OCSP_REQUEST
      {"/request-from-cert-id", request_from_cert_id, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
      {"/issuer-name-encoding", issuer_name_encoding, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/example", example, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/x509/ocsp/sd33", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
