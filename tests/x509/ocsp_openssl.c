/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * OCSP responses generated with OpenSSL from throwaway P-256 keys. The cases
 * cover CA-signed and delegated responders, delegate rejections, response
 * structure, nonces, work limits and CRL fallback in the composed path check.
 * Every certificate, CRL and OCSP time is an offset from the fixed epoch
 * 2026-06-15T12:00:00Z, which is also the evaluation time. */
#include "ocsp_fixture.h"
#include "openssl_ocsp.h"
#include "test_util.h"
#include "openssl_fixture.h"
#include "../../src/x509_revocation_coverage_internal.h"
#include "../../src/x509_time_internal.h"
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <time.h>

static ocsp_fixture fixture;

enum { DAY = 86400, TARGET_SERIAL = 0x1234, OTHER_SERIAL = 0x4321, DELEGATE_SERIAL = 7 };

/* The fixed epoch 2026-06-15T12:00:00Z as Unix seconds and as the evaluation
 * time. hierarchy_init checks that the two agree. */
static time_t epoch = 1781524800;
static const TC_X509_time epoch_time = {2026, 6, 15, 12, 0, 0};

/* out, or a new ASN1_TIME when out is NULL, set to epoch + seconds. */
static ASN1_TIME* epoch_offset(ASN1_TIME* out, long seconds)
{
  ASN1_TIME* value = X509_time_adj_ex(out, 0, seconds, &epoch);
  munit_assert_not_null(value);
  return value;
}

typedef struct {
  EVP_PKEY *ca_key, *responder_key, *other_key;
  X509 *ca, *target, *other_ca;
  uint8_t ca_der[OCSP_FILE_CAPACITY], target_der[OCSP_FILE_CAPACITY];
  TC_bytes ca_bytes, target_bytes;
  TC_X509_trust_anchor anchor;
  TC_X509_time at;
} hierarchy;

static hierarchy pki;
static uint8_t response_bytes[OCSP_FILE_CAPACITY], delegate_bytes[OCSP_FILE_CAPACITY];

/* One certificate below issuer, or self-signed when issuer is NULL. signer
 * signs it, normally the issuer key. */
typedef struct {
  EVP_PKEY* key;
  const char* name;
  X509* issuer;
  EVP_PKEY* signer;
  long serial;
  int expired;
  int ca;
  const char* key_usage;
  const char* extended_key_usage;
  int nocheck;
  int unknown_critical;
  /* A critical cRLDistributionPoints. */
  int critical_distribution;
  int no_rev_avail, no_rev_avail_critical;
  /* OpenSSL extension values, or NULL to omit the extension. */
  const char* subject_alt_name;
  const char* name_constraints;
  /* Signature hash, or NULL for SHA-256. */
  const EVP_MD* digest;
} certificate_spec;

/* An extension that holds NULL. */
static X509_EXTENSION* null_extension(const char* name, int critical)
{
  ASN1_OBJECT* oid = OBJ_txt2obj(name, 1);
  ASN1_OCTET_STRING* value = ASN1_OCTET_STRING_new();
  munit_assert_not_null(oid);
  munit_assert_not_null(value);
  munit_assert_int(ASN1_OCTET_STRING_set(value, (const unsigned char*)"\x05\x00", 2), ==, 1);
  X509_EXTENSION* extension = X509_EXTENSION_create_by_OBJ(NULL, oid, critical, value);
  munit_assert_not_null(extension);
  ASN1_OBJECT_free(oid);
  ASN1_OCTET_STRING_free(value);
  return extension;
}

static X509_EXTENSION* unknown_extension(int critical)
{
  return null_extension("1.3.6.1.4.1.55555.1", critical);
}

static X509* issue(const certificate_spec* spec)
{
  X509* certificate = make_certificate(spec->key, spec->name, spec->issuer);
  munit_assert_int(ASN1_INTEGER_set(X509_get_serialNumber(certificate), spec->serial), ==, 1);
  epoch_offset(X509_getm_notBefore(certificate), spec->expired ? -60L * DAY : -30L * DAY);
  epoch_offset(X509_getm_notAfter(certificate), spec->expired ? -1L * DAY : 365L * DAY);
  if (spec->ca)
    add_extension(certificate, NID_basic_constraints, "critical,CA:TRUE");
  if (spec->key_usage)
    add_extension(certificate, NID_key_usage, spec->key_usage);
  if (spec->extended_key_usage)
    add_extension(certificate, NID_ext_key_usage, spec->extended_key_usage);
  if (spec->nocheck)
    add_extension(certificate, NID_id_pkix_OCSP_noCheck, "ignored");
  if (spec->subject_alt_name)
    add_extension(certificate, NID_subject_alt_name, spec->subject_alt_name);
  if (spec->name_constraints)
    add_extension(certificate, NID_name_constraints, spec->name_constraints);
  if (spec->critical_distribution)
    add_extension(certificate, NID_crl_distribution_points,
                  "critical,URI:http://crl.example/ca.crl");
  if (spec->unknown_critical) {
    X509_EXTENSION* extension = unknown_extension(1);
    munit_assert_int(X509_add_ext(certificate, extension, -1), ==, 1);
    X509_EXTENSION_free(extension);
  }
  if (spec->no_rev_avail) {
    X509_EXTENSION* extension = null_extension("2.5.29.56", spec->no_rev_avail_critical);
    munit_assert_int(X509_add_ext(certificate, extension, -1), ==, 1);
    X509_EXTENSION_free(extension);
  }
  add_key_identifiers(certificate, spec->signer);
  munit_assert_int(X509_sign(certificate, spec->signer, spec->digest ? spec->digest : EVP_sha256()),
                   >, 0);
  return certificate;
}

static TC_bytes certificate_der(X509* certificate, uint8_t der[OCSP_FILE_CAPACITY])
{
  unsigned char* cursor = der;
  const int length = i2d_X509(certificate, NULL);
  munit_assert_int(length, >, 0);
  munit_assert_int(length, <=, OCSP_FILE_CAPACITY);
  munit_assert_int(i2d_X509(certificate, &cursor), ==, length);
  return (TC_bytes){der, (size_t)length};
}

/* A CA, a target it issued with serial 0x1234 and an unrelated CA. */
static void hierarchy_init(void)
{
  ocsp_fixture_init(&fixture);
  pki.ca_key = EVP_EC_gen("prime256v1");
  pki.responder_key = EVP_EC_gen("prime256v1");
  pki.other_key = EVP_EC_gen("prime256v1");
  munit_assert_not_null(pki.ca_key);
  munit_assert_not_null(pki.responder_key);
  munit_assert_not_null(pki.other_key);
  const certificate_spec ca = {.key = pki.ca_key,
                               .name = "tiny-crypto-c OCSP CA",
                               .signer = pki.ca_key,
                               .serial = 1,
                               .ca = 1,
                               .key_usage = "critical,keyCertSign,cRLSign"};
  pki.ca = issue(&ca);
  const certificate_spec other = {.key = pki.other_key,
                                  .name = "tiny-crypto-c other CA",
                                  .signer = pki.other_key,
                                  .serial = 1,
                                  .ca = 1,
                                  .key_usage = "critical,keyCertSign,cRLSign"};
  pki.other_ca = issue(&other);
  EVP_PKEY* target_key = EVP_EC_gen("prime256v1");
  munit_assert_not_null(target_key);
  const certificate_spec target = {.key = target_key,
                                   .name = "tiny-crypto-c OCSP target",
                                   .issuer = pki.ca,
                                   .signer = pki.ca_key,
                                   .serial = TARGET_SERIAL,
                                   .key_usage = "critical,digitalSignature"};
  pki.target = issue(&target);
  EVP_PKEY_free(target_key);
  pki.ca_bytes = certificate_der(pki.ca, pki.ca_der);
  pki.target_bytes = certificate_der(pki.target, pki.target_der);
  TC_X509_certificate view;
  munit_assert_int(TC_X509_read(pki.ca_bytes, &fixture.limits, &fixture.parser, &view), ==,
                   TC_TLV_OK);
  pki.anchor = (TC_X509_trust_anchor){view.subject, view.public_key};
  int64_t seconds = 0;
  munit_assert_int(TC_X509_time_to_unix(&epoch_time, &seconds), ==, TC_TLV_OK);
  munit_assert_int64(seconds, ==, (int64_t)epoch);
  pki.at = epoch_time;
}

static void hierarchy_free(void)
{
  X509_free(pki.ca);
  X509_free(pki.target);
  X509_free(pki.other_ca);
  EVP_PKEY_free(pki.ca_key);
  EVP_PKEY_free(pki.responder_key);
  EVP_PKEY_free(pki.other_key);
  memset(&pki, 0, sizeof pki);
}

/* An OCSP delegate for the CA. The default authorizes it (RFC 6960
 * 4.2.2.2). Tests adjust one field per rejection. */
static certificate_spec delegate_spec(void)
{
  const certificate_spec spec = {.key = pki.responder_key,
                                 .name = "tiny-crypto-c OCSP responder",
                                 .issuer = pki.ca,
                                 .signer = pki.ca_key,
                                 .serial = DELEGATE_SERIAL,
                                 .key_usage = "critical,digitalSignature",
                                 .extended_key_usage = "OCSPSigning"};
  return spec;
}

/* A further SingleResponse for the target, with its own CertID hash, status
 * and thisUpdate age in seconds. */
typedef struct {
  const EVP_MD* hash;
  int status;
  long age;
  /* nextUpdate ahead of the epoch, 0 for a day, or NEVER, and the revocation reason. */
  long next_update;
  int reason;
} extra_entry;

/* The target SingleResponse and its surroundings. The default is a GOOD
 * status with a SHA-1 CertID, thisUpdate one hour ago and nextUpdate a day
 * ahead, signed by signer and key with the signer certificate embedded. */
typedef struct {
  X509* signer;
  EVP_PKEY* key;
  unsigned long flags;
  const EVP_MD* cert_id_hash;
  /* The response signature hash, by default SHA-256. */
  const EVP_MD* signature_hash;
  /* CertID subject and issuer, by default the target and the CA. */
  X509* cert_id_subject;
  X509* cert_id_issuer;
  int status, reason;
  int copies, other_first, no_next_update;
  const uint8_t* nonce;
  size_t nonce_length;
  OCSP_REQUEST* request;
  /* Extensions for responseExtensions, the target entry and the entry that
   * other_first adds. */
  int response_extension, single_extension, other_extension;
  int corrupt_signature;
  /* Entries placed before the target's own when extra_first is set, else after. */
  extra_entry extra[2];
  int extra_count, extra_first;
} response_spec;

static response_spec response_by(X509* signer, EVP_PKEY* key)
{
  response_spec spec;
  memset(&spec, 0, sizeof spec);
  spec.signer = signer;
  spec.key = key;
  spec.status = V_OCSP_CERTSTATUS_GOOD;
  spec.reason = OCSP_REVOKED_STATUS_NOSTATUS;
  return spec;
}

/* Extension selectors for response_extension and single_extension. */
enum { NO_EXTENSION, NONCRITICAL_UNKNOWN, CRITICAL_UNKNOWN, CRITICAL_NONCE };

static void add_extensions(int kind, OCSP_BASICRESP* basic, OCSP_SINGLERESP* single)
{
  X509_EXTENSION* extension = NULL;
  if (kind == NONCRITICAL_UNKNOWN || kind == CRITICAL_UNKNOWN)
    extension = unknown_extension(kind == CRITICAL_UNKNOWN);
  if (kind == CRITICAL_NONCE) {
    /* extnValue OCTET STRING { OCTET STRING nonce } (RFC 9654 2.1). */
    static const uint8_t value[] = {4,  32, 1,  2,  3,  4,  5,  6,  7,  8,  9,  10,
                                    11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                                    23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
    ASN1_OCTET_STRING* octets = ASN1_OCTET_STRING_new();
    munit_assert_not_null(octets);
    munit_assert_int(ASN1_OCTET_STRING_set(octets, value, sizeof value), ==, 1);
    extension = X509_EXTENSION_create_by_NID(NULL, NID_id_pkix_OCSP_Nonce, 1, octets);
    ASN1_OCTET_STRING_free(octets);
  }
  if (!extension)
    return;
  if (single)
    munit_assert_int(OCSP_SINGLERESP_add_ext(single, extension, -1), ==, 1);
  else
    munit_assert_int(OCSP_BASICRESP_add_ext(basic, extension, -1), ==, 1);
  X509_EXTENSION_free(extension);
}

enum { NEVER = -1 }; /* An entry without nextUpdate. */

static OCSP_SINGLERESP* add_status_at(OCSP_BASICRESP* basic, OCSP_CERTID* id,
                                      const response_spec* spec, int status, long age, long next,
                                      int reason)
{
  ASN1_TIME* this_update = epoch_offset(NULL, -age);
  ASN1_TIME* next_update =
      spec->no_next_update || next == NEVER ? NULL : epoch_offset(NULL, next ? next : DAY);
  ASN1_TIME* revoked = epoch_offset(NULL, -7L * DAY);
  OCSP_SINGLERESP* single =
      OCSP_basic_add1_status(basic, id, status, reason, revoked, this_update, next_update);
  munit_assert_not_null(single);
  ASN1_TIME_free(this_update);
  ASN1_TIME_free(next_update);
  ASN1_TIME_free(revoked);
  return single;
}

static OCSP_SINGLERESP* add_status(OCSP_BASICRESP* basic, OCSP_CERTID* id,
                                   const response_spec* spec)
{
  return add_status_at(basic, id, spec, spec->status, 3600, 0, spec->reason);
}

static void add_extra_entries(OCSP_BASICRESP* basic, const response_spec* spec)
{
  for (int i = 0; i < spec->extra_count; ++i) {
    const extra_entry* extra = &spec->extra[i];
    OCSP_CERTID* id = OCSP_cert_to_id(extra->hash, pki.target, pki.ca);
    munit_assert_not_null(id);
    add_status_at(basic, id, spec, extra->status, extra->age, extra->next_update, extra->reason);
    OCSP_CERTID_free(id);
  }
}

static TC_bytes build_response(const response_spec* spec, uint8_t out[OCSP_FILE_CAPACITY])
{
  const EVP_MD* hash = spec->cert_id_hash ? spec->cert_id_hash : EVP_sha1();
  OCSP_BASICRESP* basic = OCSP_BASICRESP_new();
  munit_assert_not_null(basic);
  if (spec->other_first) {
    ASN1_INTEGER* serial = ASN1_INTEGER_new();
    munit_assert_not_null(serial);
    munit_assert_int(ASN1_INTEGER_set(serial, OTHER_SERIAL), ==, 1);
    OCSP_CERTID* other = OCSP_cert_id_new(hash, X509_get_subject_name(pki.ca),
                                          X509_get0_pubkey_bitstr(pki.ca), serial);
    munit_assert_not_null(other);
    add_extensions(spec->other_extension, basic, add_status(basic, other, spec));
    OCSP_CERTID_free(other);
    ASN1_INTEGER_free(serial);
  }
  if (spec->extra_first)
    add_extra_entries(basic, spec);
  OCSP_CERTID* id =
      OCSP_cert_to_id(hash, spec->cert_id_subject ? spec->cert_id_subject : pki.target,
                      spec->cert_id_issuer ? spec->cert_id_issuer : pki.ca);
  munit_assert_not_null(id);
  OCSP_SINGLERESP* single = NULL;
  for (int i = 0; i < (spec->copies ? spec->copies : 1); ++i)
    single = add_status(basic, id, spec);
  OCSP_CERTID_free(id);
  add_extensions(spec->single_extension, basic, single);
  if (!spec->extra_first)
    add_extra_entries(basic, spec);
  if (spec->nonce_length)
    munit_assert_int(OCSP_basic_add1_nonce(basic, (unsigned char*)(uintptr_t)spec->nonce,
                                           (int)spec->nonce_length),
                     ==, 1);
  if (spec->request)
    munit_assert_int(OCSP_copy_nonce(basic, spec->request), ==, 1);
  add_extensions(spec->response_extension, basic, NULL);
  const EVP_MD* signature_hash = spec->signature_hash ? spec->signature_hash : EVP_sha256();
  munit_assert_int(
      OCSP_basic_sign(basic, spec->signer, spec->key, signature_hash, NULL, spec->flags), ==, 1);
  tc_test_ocsp_set_produced_at(basic, epoch, spec->key, signature_hash);
  OCSP_RESPONSE* response = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic);
  munit_assert_not_null(response);
  OCSP_BASICRESP_free(basic);
  unsigned char* cursor = out;
  const int length = i2d_OCSP_RESPONSE(response, NULL);
  munit_assert_int(length, >, 0);
  munit_assert_int(length, <=, OCSP_FILE_CAPACITY);
  munit_assert_int(i2d_OCSP_RESPONSE(response, &cursor), ==, length);
  OCSP_RESPONSE_free(response);
  if (spec->corrupt_signature) {
    /* Without embedded certificates the signature BIT STRING ends the DER. */
    munit_assert_true(spec->flags & OCSP_NOCERTS);
    out[length - 1] ^= 1;
  }
  return (TC_bytes){out, (size_t)length};
}

static TC_X509_ocsp_verify_request target_request(TC_bytes response)
{
  return ocsp_request(&fixture, response, pki.target_bytes, &pki.anchor, pki.at);
}

/* Verify and check the documented output state: a wiped result on failure. */
static TC_TLV_result verify_with(const TC_X509_ocsp_verify_request* request,
                                 TC_X509_ocsp_report* result)
{
  size_t work = 20000000;
  memset(result, 0x5a, sizeof *result);
  const TC_TLV_result status =
      TC_X509_ocsp_response_verify(request, &fixture.workspace, &work, result);
  if (status != TC_TLV_OK)
    ocsp_assert_wiped(result);
  return status;
}

static TC_TLV_result verify(const response_spec* spec, const TC_X509_store_source* store,
                            TC_X509_ocsp_report* result)
{
  TC_X509_ocsp_verify_request request = target_request(build_response(spec, response_bytes));
  request.certificates = store;
  return verify_with(&request, result);
}

/* Compare the fields of two times. */
static void assert_time_equal(const TC_X509_time* actual, const TC_X509_time* expected)
{
  munit_assert_uint(actual->year, ==, expected->year);
  munit_assert_uint(actual->month, ==, expected->month);
  munit_assert_uint(actual->day, ==, expected->day);
  munit_assert_uint(actual->hour, ==, expected->hour);
  munit_assert_uint(actual->minute, ==, expected->minute);
  munit_assert_uint(actual->second, ==, expected->second);
}

/* A response signed by the CA itself, identified byName or byKey (RFC 6960
 * 4.2.1 and 4.2.2.2), reports its status and no delegate. */
TC_TEST(ca_signed)
{
  const unsigned long forms[] = {OCSP_NOCERTS, OCSP_NOCERTS | OCSP_RESPID_KEY, 0};
  TC_X509_ocsp_report result;
  hierarchy_init();
  for (size_t i = 0; i < sizeof forms / sizeof *forms; ++i) {
    response_spec spec = response_by(pki.ca, pki.ca_key);
    spec.flags = forms[i];
    munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
    munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
    munit_assert_true(result.has_next_update);
    munit_assert_false(result.has_reason);
    munit_assert_null(result.responder_certificate.data);
    munit_assert_false(result.responder_nocheck);
    /* producedAt is the epoch and the status times are fixed offsets. */
    const TC_X509_time this_update = {2026, 6, 15, 11, 0, 0};
    const TC_X509_time next_update = {2026, 6, 16, 12, 0, 0};
    assert_time_equal(&result.produced_at, &epoch_time);
    assert_time_equal(&result.this_update, &this_update);
    assert_time_equal(&result.next_update, &next_update);
  }

  /* revokedInfo with and without a CRLReason (RFC 6960 4.2.1). */
  response_spec spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  spec.status = V_OCSP_CERTSTATUS_REVOKED;
  spec.reason = OCSP_REVOKED_STATUS_KEYCOMPROMISE;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  munit_assert_true(result.has_reason);
  munit_assert_uint(result.reason, ==, 1);
  const TC_X509_time week_ago = {2026, 6, 8, 12, 0, 0};
  assert_time_equal(&result.revocation_time, &week_ago);
  spec.reason = OCSP_REVOKED_STATUS_NOSTATUS;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  munit_assert_false(result.has_reason);
  /* removeFromCRL belongs to delta CRLs only (RFC 5280 5.3.1). */
  spec.reason = OCSP_REVOKED_STATUS_REMOVEFROMCRL;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
  /* An authenticated unknown status is its own outcome (RFC 6960 2.2). */
  spec.status = V_OCSP_CERTSTATUS_UNKNOWN;
  spec.reason = OCSP_REVOKED_STATUS_NOSTATUS;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_UNKNOWN);

  /* Without nextUpdate the response needs a max_age_seconds bound. */
  spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  spec.no_next_update = 1;
  TC_X509_ocsp_verify_request request = target_request(build_response(&spec, response_bytes));
  request.time.max_age_seconds = 0;
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_INVALID);
  request.time.max_age_seconds = 7200;
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
  munit_assert_false(result.has_next_update);
  request.time.max_age_seconds = 600;
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_INVALID);
  /* The evaluation time must follow producedAt within the clock skew. */
  request.time.max_age_seconds = 0;
  request.time.at = (TC_X509_time){2026, 6, 15, 10, 0, 0};
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_INVALID);

  /* A bad signature under the matching issuer name finds no signer. */
  spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  spec.corrupt_signature = 1;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
  spec.flags = OCSP_NOCERTS | OCSP_RESPID_KEY;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
  /* SHA-1 signatures are legacy use in SP 800-131A Rev. 2 Table 8. */
  spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  spec.signature_hash = EVP_sha1();
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
  request = target_request(build_response(&spec, response_bytes));
  request.path_flags = TC_X509_PATH_ALLOW_SHA1;
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
  /* A responder path is no TLS server path. */
  request.path_flags |= TC_X509_PATH_BASELINE_REQUIREMENTS;
  size_t work = 20000000;
  memset(&result, 0x5a, sizeof result);
  munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result), ==,
                   TC_TLV_ARGUMENT);
  ocsp_assert_untouched(&result);
  /* The unrelated CA signs byName with its own name: no authorized signer. */
  spec = response_by(pki.other_ca, pki.other_key);
  spec.flags = OCSP_NOCERTS;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
  spec.flags = 0;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
  hierarchy_free();
  return MUNIT_OK;
}

/* CertID hashes: SHA-1 and SHA-256 are supported. Any other hash is
 * UNSUPPORTED. A CertID naming another issuer covers no certificate. */
TC_TEST(cert_id)
{
  TC_X509_ocsp_report result;
  hierarchy_init();
  response_spec spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  spec.cert_id_hash = EVP_sha256();
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  spec.cert_id_hash = EVP_sha384();
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_UNSUPPORTED);
  spec.cert_id_hash = EVP_sha512();
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_UNSUPPORTED);
  spec.cert_id_hash = NULL;
  spec.cert_id_issuer = pki.other_ca;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
  hierarchy_free();
  return MUNIT_OK;
}

/* Delegates embedded in the response or supplied through the store, named
 * byName or byKey. The result reports the delegate and id-pkix-ocsp-nocheck
 * (RFC 6960 4.2.2.2 and 4.2.2.2.1). */
TC_TEST(delegates)
{
  const unsigned long forms[] = {0, OCSP_RESPID_KEY};
  TC_X509_ocsp_report result;
  hierarchy_init();
  for (int nocheck = 0; nocheck < 2; ++nocheck) {
    certificate_spec authorized = delegate_spec();
    authorized.nocheck = nocheck;
    X509* delegate = issue(&authorized);
    const TC_bytes delegate_der = certificate_der(delegate, delegate_bytes);
    const TC_X509_store_array array = {&delegate_der, 1, NULL, 0};
    TC_X509_store_source store;
    munit_assert_int(TC_X509_store_array_source(&array, &store), ==, TC_TLV_OK);
    for (size_t i = 0; i < 2; ++i) {
      response_spec spec = response_by(delegate, pki.responder_key);
      spec.flags = forms[i];
      munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
      munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
      munit_assert_true(ocsp_span_within(result.responder_certificate,
                                         (TC_bytes){response_bytes, sizeof response_bytes}));
      munit_assert_size(result.responder_certificate.length, ==, delegate_der.length);
      munit_assert_memory_equal(delegate_der.length, result.responder_certificate.data,
                                delegate_der.data);
      munit_assert_int(result.responder_nocheck, ==, nocheck);

      spec.flags = forms[i] | OCSP_NOCERTS;
      munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
      munit_assert_int(verify(&spec, &store, &result), ==, TC_TLV_OK);
      munit_assert_ptr_equal(result.responder_certificate.data, delegate_der.data);
      munit_assert_int(result.responder_nocheck, ==, nocheck);
      /* A store candidate inside the parser scratch is rejected before parsing. */
      {
        munit_assert_size(delegate_der.length, <=, sizeof fixture.frames);
        memcpy(fixture.frames, delegate_der.data, delegate_der.length);
        const TC_bytes aliased_der = {(const uint8_t*)fixture.frames, delegate_der.length};
        const TC_X509_store_array aliased = {&aliased_der, 1, NULL, 0};
        TC_X509_store_source aliased_store;
        munit_assert_int(TC_X509_store_array_source(&aliased, &aliased_store), ==, TC_TLV_OK);
        munit_assert_int(verify(&spec, &aliased_store, &result), ==, TC_TLV_ARGUMENT);
      }
      /* A signature by the delegate that does not verify. */
      spec.corrupt_signature = 1;
      munit_assert_int(verify(&spec, &store, &result), ==, TC_TLV_INVALID);
    }
    X509_free(delegate);
  }
  /* A present keyUsage is optional for a delegate. */
  certificate_spec no_key_usage = delegate_spec();
  no_key_usage.key_usage = NULL;
  X509* delegate = issue(&no_key_usage);
  response_spec spec = response_by(delegate, pki.responder_key);
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  X509_free(delegate);
  /* RFC 5280 permits critical EKU and multiple purposes. RFC 6960 requires
   * only that the delegate's list contain id-kp-OCSPSigning. */
  const char* const accepted_eku[] = {"critical,OCSPSigning", "serverAuth,OCSPSigning",
                                      "anyExtendedKeyUsage,OCSPSigning",
                                      "critical,serverAuth,OCSPSigning"};
  for (size_t i = 0; i < sizeof accepted_eku / sizeof *accepted_eku; ++i) {
    certificate_spec fields = delegate_spec();
    fields.extended_key_usage = accepted_eku[i];
    delegate = issue(&fields);
    const TC_bytes delegate_der = certificate_der(delegate, delegate_bytes);
    const TC_X509_store_array array = {&delegate_der, 1, NULL, 0};
    TC_X509_store_source store;
    munit_assert_int(TC_X509_store_array_source(&array, &store), ==, TC_TLV_OK);
    spec = response_by(delegate, pki.responder_key);
    munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
    spec.flags = OCSP_NOCERTS | OCSP_RESPID_KEY;
    munit_assert_int(verify(&spec, &store, &result), ==, TC_TLV_OK);
    X509_free(delegate);
  }
  hierarchy_free();
  return MUNIT_OK;
}

/* A delegate must be issued by the CA, carry id-kp-OCSPSigning, be valid at
 * the evaluation time, allow digitalSignature when keyUsage is present and
 * have no unknown critical extension (RFC 6960 4.2.2.2, RFC 5280 4.2). Each
 * rejected delegate leaves the response without an authorized signer. */
TC_TEST(delegate_rejections)
{
  enum { CASES = 8 };
  TC_X509_ocsp_report result;
  hierarchy_init();
  for (int i = 0; i < CASES; ++i) {
    certificate_spec rejected = delegate_spec();
    switch (i) {
    case 0:
      rejected.extended_key_usage = NULL;
      break;
    case 1:
      rejected.extended_key_usage = "serverAuth,clientAuth";
      break;
    case 2:
      rejected.extended_key_usage = "anyExtendedKeyUsage";
      break;
    case 3:
      /* Issued by another CA under its own name. */
      rejected.issuer = pki.other_ca;
      rejected.signer = pki.other_key;
      break;
    case 4:
      /* Names the CA as issuer but carries another key's signature. */
      rejected.signer = pki.other_key;
      break;
    case 5:
      rejected.expired = 1;
      break;
    case 6:
      rejected.key_usage = "critical,keyAgreement";
      break;
    default:
      rejected.unknown_critical = 1;
      break;
    }
    X509* delegate = issue(&rejected);
    const TC_bytes delegate_der = certificate_der(delegate, delegate_bytes);
    const TC_X509_store_array array = {&delegate_der, 1, NULL, 0};
    TC_X509_store_source store;
    munit_assert_int(TC_X509_store_array_source(&array, &store), ==, TC_TLV_OK);
    response_spec spec = response_by(delegate, pki.responder_key);
    /* An unknown critical extension leaves the delegate unprocessed. */
    const TC_TLV_result expected = rejected.unknown_critical ? TC_TLV_UNSUPPORTED : TC_TLV_INVALID;
    munit_assert_int(verify(&spec, NULL, &result), ==, expected);
    spec.flags = OCSP_NOCERTS | OCSP_RESPID_KEY;
    munit_assert_int(verify(&spec, &store, &result), ==, expected);
    X509_free(delegate);
  }
  hierarchy_free();
  return MUNIT_OK;
}

/* responses may hold other certificates' SingleResponses. The target must
 * appear once. max_responses bounds every SingleResponse read. */
TC_TEST(single_responses)
{
  TC_X509_ocsp_report result;
  hierarchy_init();
  response_spec spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  spec.other_first = 1;
  TC_X509_ocsp_verify_request request = target_request(build_response(&spec, response_bytes));
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
  request.max_responses = 2;
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
  request.max_responses = 1;
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_LIMIT);

  spec.other_first = 0;
  /* Repeated entries that agree are one answer. */
  spec.copies = 2;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  spec.copies = 3;
  spec.status = V_OCSP_CERTSTATUS_REVOKED;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  hierarchy_free();
  return MUNIT_OK;
}

/* RFC 9919 section 3.2.1 lets a responder put a SHA-1 and a SHA-256 entry for
 * one certificate in a response. Revoked outranks every other status, any
 * other disagreement gives no decision, and freshness applies to the entry
 * used. Each case runs with the second entry before and after the first. */
TC_TEST(matching_entries)
{
  enum { GOOD = V_OCSP_CERTSTATUS_GOOD, REVOKED = V_OCSP_CERTSTATUS_REVOKED };
  enum { UNKNOWN = V_OCSP_CERTSTATUS_UNKNOWN, STALE = 2 * DAY, AGE_BOUND = DAY, FRESH = 60 };
  static const struct {
    int first, second;
    long second_age;
    TC_TLV_result expected;
    TC_X509_revocation_status status;
  } cases[] = {
      {GOOD, GOOD, FRESH, TC_TLV_OK, TC_X509_REVOCATION_GOOD},
      {GOOD, REVOKED, FRESH, TC_TLV_OK, TC_X509_REVOCATION_REVOKED},
      {UNKNOWN, REVOKED, FRESH, TC_TLV_OK, TC_X509_REVOCATION_REVOKED},
      {GOOD, UNKNOWN, FRESH, TC_TLV_UNSUPPORTED, TC_X509_REVOCATION_UNDETERMINED},
      {GOOD, GOOD, STALE, TC_TLV_OK, TC_X509_REVOCATION_GOOD},
      /* A stale revocation still wins, and a stale entry is not accepted. */
      {GOOD, REVOKED, STALE, TC_TLV_INVALID, TC_X509_REVOCATION_UNDETERMINED},
  };
  TC_X509_ocsp_report result;
  hierarchy_init();
  for (unsigned i = 0; i < sizeof cases / sizeof *cases; ++i)
    for (int first = 0; first < 2; ++first) {
      munit_logf(MUNIT_LOG_DEBUG, "matching entries case %u order %d", i, first);
      response_spec spec = response_by(pki.ca, pki.ca_key);
      spec.flags = OCSP_NOCERTS;
      spec.status = cases[i].first;
      spec.extra[0] = (extra_entry){EVP_sha256(), cases[i].second, cases[i].second_age, 0, 0};
      spec.extra_count = 1;
      spec.extra_first = first;
      TC_X509_ocsp_verify_request request = target_request(build_response(&spec, response_bytes));
      request.time.max_age_seconds = AGE_BOUND;
      munit_assert_int(verify_with(&request, &result), ==, cases[i].expected);
      if (cases[i].expected == TC_TLV_OK)
        munit_assert_int(result.status, ==, cases[i].status);
    }
  /* Entries alike in status and times still differ in nextUpdate or reason. The
   * earlier nextUpdate wins, then the reason CRL evidence would prefer, in
   * either order. The target's own entry is an hour old. */
  static const struct {
    int reason, other;
    long other_next;
    int has_reason, expected;
  } ties[] = {
      {1, 1, 2 * DAY, 1, 1}, {4, 1, 0, 1, 1},  {6, 4, 0, 1, 4},     {6, 9, 0, 1, 9},
      {-1, 6, 0, 1, 6},      {4, -1, 0, 1, 4}, {4, 1, NEVER, 1, 4},
  };
  for (unsigned i = 0; i < sizeof ties / sizeof *ties; ++i)
    for (int first = 0; first < 2; ++first) {
      munit_logf(MUNIT_LOG_DEBUG, "tied entries case %u order %d", i, first);
      response_spec spec = response_by(pki.ca, pki.ca_key);
      spec.flags = OCSP_NOCERTS;
      spec.status = REVOKED;
      spec.reason = ties[i].reason;
      spec.extra[0] = (extra_entry){EVP_sha256(), REVOKED, 3600, ties[i].other_next, ties[i].other};
      spec.extra_count = 1;
      spec.extra_first = first;
      munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
      munit_assert_int(result.has_reason, ==, ties[i].has_reason);
      munit_assert_int(result.reason, ==, ties[i].expected);
      int64_t updated, next;
      munit_assert_int(tc_x509_time_to_unix(&result.this_update, &updated), ==, TC_TLV_OK);
      munit_assert_int(tc_x509_time_to_unix(&result.next_update, &next), ==, TC_TLV_OK);
      munit_assert_int64(next - updated, ==, DAY + 3600);
    }
  /* An entry with an unsupported CertID hash is skipped beside a supported
   * one. Revoked or unknown in it withholds good, and keeps a revocation. */
  static const struct {
    int status, skipped;
    TC_TLV_result expected;
  } skipped_cases[] = {{GOOD, GOOD, TC_TLV_OK},
                       {GOOD, REVOKED, TC_TLV_UNSUPPORTED},
                       {GOOD, UNKNOWN, TC_TLV_UNSUPPORTED},
                       {REVOKED, GOOD, TC_TLV_OK}};
  for (unsigned i = 0; i < sizeof skipped_cases / sizeof *skipped_cases; ++i)
    for (int first = 0; first < 2; ++first) {
      response_spec spec = response_by(pki.ca, pki.ca_key);
      spec.flags = OCSP_NOCERTS;
      spec.status = skipped_cases[i].status;
      spec.extra[0] = (extra_entry){EVP_sha384(), skipped_cases[i].skipped, FRESH, 0, 0};
      spec.extra_count = 1;
      spec.extra_first = first;
      munit_assert_int(verify(&spec, NULL, &result), ==, skipped_cases[i].expected);
      if (skipped_cases[i].expected == TC_TLV_OK)
        munit_assert_int(result.status, ==,
                         skipped_cases[i].status == REVOKED ? TC_X509_REVOCATION_REVOKED
                                                            : TC_X509_REVOCATION_GOOD);
    }
  hierarchy_free();
  return MUNIT_OK;
}

/* RFC 5280 section 4.2.1.3: digitalSignature or nonRepudiation lets a key
 * sign responses, and a certificate without keyUsage is unrestricted. */
TC_TEST(delegate_key_usage)
{
  static const char* const accepted[] = {"critical,nonRepudiation",
                                         "critical,digitalSignature,nonRepudiation", NULL};
  TC_X509_ocsp_report result;
  hierarchy_init();
  for (unsigned i = 0; i < sizeof accepted / sizeof *accepted; ++i) {
    certificate_spec allowed = delegate_spec();
    allowed.key_usage = accepted[i];
    X509* delegate = issue(&allowed);
    response_spec spec = response_by(delegate, pki.responder_key);
    munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
    X509_free(delegate);
  }
  hierarchy_free();
  return MUNIT_OK;
}

/* A delegate that needs an unsupported algorithm leaves the response
 * UNSUPPORTED when no other delegate verifies it. A supported delegate still
 * authorizes, and a bad signature under supported algorithms is INVALID. */
TC_TEST(delegate_unsupported)
{
  TC_X509_ocsp_report result;
  hierarchy_init();
  certificate_spec base = delegate_spec();
  certificate_spec unsupported_spec = base, expired_spec = base;
  unsupported_spec.digest = EVP_sha3_256();
  expired_spec.expired = 1;
  X509* good = issue(&base);
  X509* unsupported = issue(&unsupported_spec);
  X509* expired = issue(&expired_spec);
  const TC_bytes good_der = certificate_der(good, delegate_bytes);
  uint8_t unsupported_bytes[sizeof delegate_bytes], expired_bytes[sizeof delegate_bytes];
  const TC_bytes unsupported_der = certificate_der(unsupported, unsupported_bytes);
  const TC_bytes expired_der = certificate_der(expired, expired_bytes);
  const struct {
    TC_bytes delegates[2];
    TC_TLV_result expected;
  } cases[] = {
      {{unsupported_der, unsupported_der}, TC_TLV_UNSUPPORTED},
      {{unsupported_der, expired_der}, TC_TLV_UNSUPPORTED},
      {{expired_der, unsupported_der}, TC_TLV_UNSUPPORTED},
      {{unsupported_der, good_der}, TC_TLV_OK},
      {{expired_der, expired_der}, TC_TLV_INVALID},
  };
  for (unsigned i = 0; i < sizeof cases / sizeof *cases; ++i) {
    munit_logf(MUNIT_LOG_DEBUG, "unsupported delegate case %u", i);
    const TC_X509_store_array array = {cases[i].delegates, 2, NULL, 0};
    TC_X509_store_source store;
    munit_assert_int(TC_X509_store_array_source(&array, &store), ==, TC_TLV_OK);
    response_spec spec = response_by(good, pki.responder_key);
    spec.flags = OCSP_NOCERTS | OCSP_RESPID_KEY;
    munit_assert_int(verify(&spec, &store, &result), ==, cases[i].expected);
    if (cases[i].expected == TC_TLV_OK) {
      spec.corrupt_signature = 1;
      munit_assert_int(verify(&spec, &store, &result), ==, TC_TLV_UNSUPPORTED);
    }
  }
  X509_free(good);
  X509_free(unsupported);
  X509_free(expired);
  hierarchy_free();
  return MUNIT_OK;
}

/* Unknown noncritical extensions are ignored. An unknown critical extension
 * in responseExtensions or singleExtensions is UNSUPPORTED (RFC 6960 4.4,
 * RFC 5280 4.2). A nonce is noncritical and only in responseExtensions
 * (RFC 9654 2.1). */
TC_TEST(extensions)
{
  TC_X509_ocsp_report result;
  hierarchy_init();
  response_spec spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  spec.response_extension = NONCRITICAL_UNKNOWN;
  spec.single_extension = NONCRITICAL_UNKNOWN;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  spec.single_extension = CRITICAL_UNKNOWN;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_UNSUPPORTED);
  spec.single_extension = NO_EXTENSION;
  spec.response_extension = CRITICAL_UNKNOWN;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_UNSUPPORTED);
  /* A critical unknown extension on another certificate's entry. */
  spec.response_extension = NO_EXTENSION;
  spec.other_first = 1;
  spec.other_extension = NONCRITICAL_UNKNOWN;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  spec.other_extension = CRITICAL_UNKNOWN;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_UNSUPPORTED);
  spec.other_first = 0;
  spec.single_extension = CRITICAL_NONCE;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
  spec.single_extension = NO_EXTENSION;
  spec.response_extension = CRITICAL_NONCE;
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_INVALID);
  hierarchy_free();
  return MUNIT_OK;
}

/* Encode a request with a nonce, answer it with OpenSSL copying the nonce
 * and verify the echo (RFC 6960 4.1.1, RFC 9654 2.1). Nonces outside
 * 32..128 octets are argument errors, and a missing or different echo is
 * INVALID. */
TC_TEST(nonce)
{
  uint8_t nonce_bytes[130], encoded[512];
  TC_X509_ocsp_report result;
  hierarchy_init();
  for (size_t i = 0; i < sizeof nonce_bytes; ++i)
    nonce_bytes[i] = (uint8_t)(0x40 + i);
  const size_t lengths[] = {32, 33, 128};
  for (size_t i = 0; i < sizeof lengths / sizeof *lengths; ++i) {
    const TC_bytes sent = {nonce_bytes, lengths[i]};
    const TC_X509_ocsp_encode_request encode = {pki.target_bytes, &pki.anchor, TC_HASH_SHA256, sent,
                                                &fixture.limits};
    size_t work = 20000000, length = 0;
    munit_assert_int(TC_X509_ocsp_request_encode(&encode, &fixture.workspace, &work,
                                                 (TC_buffer){encoded, sizeof encoded}, &length),
                     ==, TC_TLV_OK);
    /* OpenSSL reads the same CertID and nonce. */
    const unsigned char* cursor = encoded;
    OCSP_REQUEST* parsed = d2i_OCSP_REQUEST(NULL, &cursor, (long)length);
    munit_assert_not_null(parsed);
    munit_assert_ptr_equal(cursor, encoded + length);
    munit_assert_int(OCSP_request_onereq_count(parsed), ==, 1);
    OCSP_CERTID* expected = OCSP_cert_to_id(EVP_sha256(), pki.target, pki.ca);
    munit_assert_int(
        OCSP_id_cmp(OCSP_onereq_get0_id(OCSP_request_onereq_get0(parsed, 0)), expected), ==, 0);
    OCSP_CERTID_free(expected);

    response_spec spec = response_by(pki.ca, pki.ca_key);
    spec.flags = OCSP_NOCERTS;
    spec.cert_id_hash = EVP_sha256();
    spec.request = parsed;
    TC_X509_ocsp_verify_request request = target_request(build_response(&spec, response_bytes));
    request.expected_nonce = sent;
    munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
    /* A response nonce is accepted without an expected one. */
    request.expected_nonce = (TC_bytes){NULL, 0};
    munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
    uint8_t changed[128];
    memcpy(changed, nonce_bytes, lengths[i]);
    changed[lengths[i] - 1] ^= 1;
    request.expected_nonce = (TC_bytes){changed, lengths[i]};
    munit_assert_int(verify_with(&request, &result), ==, TC_TLV_INVALID);
    /* The optional mode tolerates a missing nonce and still rejects a wrong
     * one. */
    request.nonce_mode = TC_X509_OCSP_NONCE_OPTIONAL;
    munit_assert_int(verify_with(&request, &result), ==, TC_TLV_INVALID);
    request.expected_nonce = sent;
    munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
    OCSP_REQUEST_free(parsed);
  }

  /* No echo, or an echo of another length. */
  response_spec spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  TC_X509_ocsp_verify_request request = target_request(build_response(&spec, response_bytes));
  request.expected_nonce = (TC_bytes){nonce_bytes, 32};
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_INVALID);
  /* RFC 9919 section 5: a responder without nonce support sends none. */
  request.nonce_mode = TC_X509_OCSP_NONCE_OPTIONAL;
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  request.nonce_mode = (TC_X509_ocsp_nonce_mode)2;
  {
    size_t work = 20000000;
    munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result), ==,
                     TC_TLV_ARGUMENT);
  }
  request.nonce_mode = TC_X509_OCSP_NONCE_REQUIRED;
  spec.nonce = nonce_bytes;
  spec.nonce_length = 16;
  request = target_request(build_response(&spec, response_bytes));
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
  request.expected_nonce = (TC_bytes){nonce_bytes, 32};
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_INVALID);
  /* RFC 9654 2.1 limits the nonce to 128 octets. */
  spec.nonce_length = 129;
  request = target_request(build_response(&spec, response_bytes));
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_INVALID);

  /* Expected nonces outside 32..128 octets fail at entry with the result
   * and work unchanged. */
  const size_t bad[] = {1, 31, 129};
  for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
    request.expected_nonce = (TC_bytes){nonce_bytes, bad[i]};
    memset(&result, 0x5a, sizeof result);
    size_t work = 1000;
    munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result), ==,
                     TC_TLV_ARGUMENT);
    ocsp_assert_untouched(&result);
    munit_assert_size(work, ==, 1000);
  }
  hierarchy_free();
  return MUNIT_OK;
}

/* Run request with budget and require LIMIT with a wiped result. */
static void assert_work_limit(const TC_X509_ocsp_verify_request* request, size_t budget)
{
  TC_X509_ocsp_report result;
  memset(&result, 0x5a, sizeof result);
  size_t work = budget;
  munit_assert_int(TC_X509_ocsp_response_verify(request, &fixture.workspace, &work, &result), ==,
                   TC_TLV_LIMIT);
  ocsp_assert_wiped(&result);
}

/* Work is charged in stages: response bytes, the target certificate and
 * issuer Name, CertID hashing, extensions, the ResponderID, the delegate
 * path and its signature, then the response signature. A budget one short of
 * the full cost, and budgets spread across every stage, are LIMIT. Workspace
 * and parsing capacities are LIMIT too. */
TC_TEST(work_limits)
{
  TC_X509_ocsp_report result;
  hierarchy_init();
  X509* delegate;
  {
    const certificate_spec authorized = delegate_spec();
    delegate = issue(&authorized);
  }
  response_spec spec = response_by(delegate, pki.responder_key);
  spec.other_first = 1;
  spec.response_extension = NONCRITICAL_UNKNOWN;
  spec.nonce = (const uint8_t*)"0123456789abcdef0123456789abcdef";
  spec.nonce_length = 32;
  TC_X509_ocsp_verify_request request = target_request(build_response(&spec, response_bytes));
  request.expected_nonce = (TC_bytes){spec.nonce, 32};
  size_t work = 20000000;
  munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result), ==,
                   TC_TLV_OK);
  const size_t required = 20000000 - work;
  work = required;
  munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &result), ==,
                   TC_TLV_OK);
  munit_assert_size(work, ==, 0);
  enum { SAMPLES = 512 };
  for (size_t i = 0; i < SAMPLES; ++i)
    assert_work_limit(&request, required * i / SAMPLES);
  for (size_t budget = required - 32; budget < required; ++budget)
    assert_work_limit(&request, budget);

  /* Overlapping out and request->response rejects without clobbering input. */
  {
    uint8_t saved[sizeof(TC_X509_ocsp_report)];
    TC_X509_ocsp_verify_request overlap = request;
    size_t overlap_work = 20000000;
    munit_assert_size(overlap.response.length, >=, sizeof saved);
    memcpy(saved, overlap.response.data, sizeof saved);
    munit_assert_int(TC_X509_ocsp_response_verify(&overlap, &fixture.workspace, &overlap_work,
                                                  (TC_X509_ocsp_report*)(void*)response_bytes),
                     ==, TC_TLV_ARGUMENT);
    munit_assert_size(overlap_work, ==, 20000000);
    munit_assert_memory_equal(sizeof saved, overlap.response.data, saved);

    /* Name scratch inside the response is a write range like the frames. */
    const TC_X509_path_workspace full = fixture.workspace;
    fixture.workspace.names.left = (uint32_t*)(void*)response_bytes;
    memcpy(saved, overlap.response.data, sizeof saved);
    overlap_work = 20000000;
    munit_assert_int(
        TC_X509_ocsp_response_verify(&overlap, &fixture.workspace, &overlap_work, &result), ==,
        TC_TLV_ARGUMENT);
    munit_assert_memory_equal(sizeof saved, overlap.response.data, saved);
    fixture.workspace = full;

    /* Every borrowed span of the issuer key is an input, not only the key. */
    TC_X509_trust_anchor issuer = *request.issuer;
    munit_assert_size(issuer.public_key.algorithm.oid.length, <=, sizeof fixture.left);
    memcpy(fixture.left, issuer.public_key.algorithm.oid.data,
           issuer.public_key.algorithm.oid.length);
    issuer.public_key.algorithm.oid.data = (const uint8_t*)fixture.left;
    overlap.issuer = &issuer;
    overlap_work = 20000000;
    munit_assert_int(
        TC_X509_ocsp_response_verify(&overlap, &fixture.workspace, &overlap_work, &result), ==,
        TC_TLV_ARGUMENT);
    munit_assert_memory_equal(request.issuer->public_key.algorithm.oid.length, fixture.left,
                              request.issuer->public_key.algorithm.oid.data);
    munit_assert_size(overlap_work, ==, 20000000);
  }
  /* Frame and OID capacity, and the parsing limits. */
  const TC_X509_path_workspace full = fixture.workspace;
  fixture.workspace.frames.capacity = 4;
  assert_work_limit(&request, 20000000);
  fixture.workspace = full;
  fixture.workspace.oid_capacity = 1;
  assert_work_limit(&request, 20000000);
  fixture.workspace = full;
  TC_TLV_limits limits = fixture.limits;
  limits.max_input = request.response.length - 1;
  request.parsing = &limits;
  assert_work_limit(&request, 20000000);
  limits = fixture.limits;
  limits.max_elements = 40;
  assert_work_limit(&request, 20000000);
  request.parsing = &fixture.limits;
  request.max_certificates = 0;
  assert_work_limit(&request, 20000000);
  X509_free(delegate);
  hierarchy_free();
  return MUNIT_OK;
}

/* Unsuccessful responses carry no status (RFC 6960 4.2.1). malformedRequest
 * reports bad data, the others give no decision, and value 4 is unused. */
TC_TEST(unsuccessful)
{
  const TC_TLV_result expected[] = {TC_TLV_INVALID, TC_TLV_UNSUPPORTED, TC_TLV_UNSUPPORTED,
                                    TC_TLV_INVALID, TC_TLV_UNSUPPORTED, TC_TLV_UNSUPPORTED};
  TC_X509_ocsp_report result;
  hierarchy_init();
  for (int status = 1; status <= 6; ++status) {
    OCSP_RESPONSE* response = OCSP_response_create(status, NULL);
    munit_assert_not_null(response);
    unsigned char* cursor = response_bytes;
    const int length = i2d_OCSP_RESPONSE(response, &cursor);
    munit_assert_int(length, >, 0);
    OCSP_RESPONSE_free(response);
    const TC_X509_ocsp_verify_request request =
        target_request((TC_bytes){response_bytes, (size_t)length});
    munit_assert_int(verify_with(&request, &result), ==, expected[status - 1]);
  }
  hierarchy_free();
  return MUNIT_OK;
}

/* CRL contents for check_path. */
enum {
  NO_CRL,
  EMPTY_CRL,
  CRL_REVOKES_TARGET,
  CRL_REVOKES_DELEGATE,
  /* Lists the target and has no cRLNumber. */
  CRL_UNNUMBERED_REVOKES_TARGET
};

/* A complete CRL for the CA name, with an optional user-certificate scope.
 * A zero serial leaves the CRL empty. numbered adds cRLNumber. */
static TC_bytes crl_der(EVP_PKEY* key, long serial, int user_only, int numbered,
                        uint8_t out[OCSP_FILE_CAPACITY])
{
  X509_CRL* crl = X509_CRL_new();
  munit_assert_not_null(crl);
  munit_assert_int(X509_CRL_set_version(crl, 1), ==, 1);
  munit_assert_int(X509_CRL_set_issuer_name(crl, X509_get_subject_name(pki.ca)), ==, 1);
  ASN1_TIME* last = epoch_offset(NULL, -3600);
  ASN1_TIME* next = epoch_offset(NULL, DAY);
  munit_assert_int(X509_CRL_set1_lastUpdate(crl, last), ==, 1);
  munit_assert_int(X509_CRL_set1_nextUpdate(crl, next), ==, 1);
  if (serial) {
    X509_REVOKED* entry = X509_REVOKED_new();
    ASN1_INTEGER* number = ASN1_INTEGER_new();
    munit_assert_not_null(entry);
    munit_assert_not_null(number);
    munit_assert_int(ASN1_INTEGER_set(number, serial), ==, 1);
    munit_assert_int(X509_REVOKED_set_serialNumber(entry, number), ==, 1);
    ASN1_INTEGER_free(number);
    munit_assert_int(X509_REVOKED_set_revocationDate(entry, last), ==, 1);
    munit_assert_int(X509_CRL_add0_revoked(crl, entry), ==, 1);
  }
  if (numbered) {
    ASN1_INTEGER* number = ASN1_INTEGER_new();
    munit_assert_not_null(number);
    munit_assert_int(ASN1_INTEGER_set(number, 1), ==, 1);
    munit_assert_int(X509_CRL_add1_ext_i2d(crl, NID_crl_number, number, 0, 0), ==, 1);
    ASN1_INTEGER_free(number);
  }
  ASN1_TIME_free(last);
  ASN1_TIME_free(next);
  munit_assert_int(X509_CRL_sort(crl), ==, 1);
  if (user_only) {
    ISSUING_DIST_POINT* scope = ISSUING_DIST_POINT_new();
    munit_assert_not_null(scope);
    scope->onlyuser = 0xff;
    munit_assert_int(X509_CRL_add1_ext_i2d(crl, NID_issuing_distribution_point, scope, 1, 0), ==,
                     1);
    ISSUING_DIST_POINT_free(scope);
  }
  munit_assert_int(X509_CRL_sign(crl, key, EVP_sha256()), >, 0);
  unsigned char* cursor = out;
  const int length = i2d_X509_CRL(crl, &cursor);
  munit_assert_int(length, >, 0);
  munit_assert_int(length, <=, OCSP_FILE_CAPACITY);
  X509_CRL_free(crl);
  return (TC_bytes){out, (size_t)length};
}

static ocsp_revocation revocation;
static uint8_t crl_bytes[OCSP_FILE_CAPACITY];

/* Revocation inputs below anchor with a CRL selector from the enum above and
 * one OCSP response span per path member, or none. The anchor record stays
 * in revocation.anchor for adjustment before the check. */
static TC_X509_revocation_options revocation_inputs(TC_bytes anchor, const TC_bytes* candidates,
                                                    size_t candidate_count, int crl,
                                                    const TC_bytes* responses,
                                                    size_t response_count)
{
  const int unnumbered = crl == CRL_UNNUMBERED_REVOKES_TARGET;
  const long serial = crl == CRL_REVOKES_TARGET || unnumbered ? TARGET_SERIAL
                      : crl == CRL_REVOKES_DELEGATE           ? DELEGATE_SERIAL
                                                              : 0;
  const TC_bytes crls[] = {crl != NO_CRL ? crl_der(pki.ca_key, serial, 0, !unnumbered, crl_bytes)
                                         : (TC_bytes){NULL, 0}};
  ocsp_revocation_init(&revocation, &fixture, anchor, candidates, candidate_count, crls,
                       crl != NO_CRL, pki.at);
  return ocsp_revocation_options(&revocation, pki.at, responses, response_count);
}

/* Check chain, anchor-issued first. */
static TC_TLV_result check_revocation(const TC_bytes* chain, size_t count,
                                      const TC_X509_revocation_options* options,
                                      TC_X509_revocation_report* result)
{
  size_t work = 20000000;
  memset(result, 0xa5, sizeof *result);
  return TC_X509_path_check_revocation(chain, count, options, &revocation.workspace, &work, result);
}

/* Check the one-certificate path CA -> target. delegate, when present, is a
 * source candidate. */
static TC_TLV_result check_path(TC_bytes response, int crl, const TC_bytes* delegate,
                                TC_X509_revocation_report* result)
{
  /* The CA signs its CRLs, so it is also a signer candidate. */
  const TC_bytes candidates[] = {pki.ca_bytes, delegate ? *delegate : (TC_bytes){NULL, 0}};
  const TC_X509_revocation_options options =
      revocation_inputs(pki.ca_bytes, candidates, delegate ? 2 : 1, crl, &response, 1);
  return check_revocation(&pki.target_bytes, 1, &options, result);
}

/* The status a two-member path reports: unknown outranks a member without
 * evidence and an exempt one, whichever comes first. */
TC_TEST(path_unknown_order)
{
  static uint8_t intermediate_der[OCSP_FILE_CAPACITY], leaf_der[OCSP_FILE_CAPACITY];
  static uint8_t responses_der[2][OCSP_FILE_CAPACITY];
  hierarchy_init();
  const certificate_spec intermediate_fields = {.key = pki.other_key,
                                                .name = "tiny-crypto-c intermediate",
                                                .issuer = pki.ca,
                                                .signer = pki.ca_key,
                                                .serial = OTHER_SERIAL,
                                                .ca = 1,
                                                .key_usage = "critical,keyCertSign,cRLSign"};
  X509* intermediate = issue(&intermediate_fields);
  for (int exempt = 0; exempt <= 1; ++exempt)
    for (unsigned unknown = 0; unknown < 4; ++unknown) {
      const certificate_spec leaf_fields = {.key = pki.responder_key,
                                            .name = "tiny-crypto-c OCSP leaf",
                                            .issuer = intermediate,
                                            .signer = pki.other_key,
                                            .serial = 4,
                                            .key_usage = "critical,digitalSignature",
                                            .no_rev_avail = exempt};
      X509* leaf = issue(&leaf_fields);
      const TC_bytes chain[] = {certificate_der(intermediate, intermediate_der),
                                certificate_der(leaf, leaf_der)};
      TC_bytes responses[] = {{NULL, 0}, {NULL, 0}};
      for (unsigned i = 0; i < 2; ++i) {
        if (!(unknown & 1u << i))
          continue;
        response_spec spec = response_by(i ? intermediate : pki.ca, i ? pki.other_key : pki.ca_key);
        spec.flags = OCSP_NOCERTS;
        spec.cert_id_subject = i ? leaf : intermediate;
        spec.cert_id_issuer = i ? intermediate : pki.ca;
        spec.status = V_OCSP_CERTSTATUS_UNKNOWN;
        responses[i] = build_response(&spec, responses_der[i]);
      }
      const TC_X509_revocation_options options =
          revocation_inputs(pki.ca_bytes, &pki.ca_bytes, 1, NO_CRL, responses, 2);
      TC_X509_revocation_report result;
      size_t work = 20000000;
      munit_logf(MUNIT_LOG_DEBUG, "exempt %d unknown members %u", exempt, unknown);
      munit_assert_int(tc_x509_path_revocation_coverage(chain, 2, &options, &revocation.workspace,
                                                        &work, &result),
                       ==, TC_TLV_OK);
      const int reported = unknown & 1 || (unknown && !exempt);
      munit_assert_int(result.status, ==,
                       reported ? TC_X509_REVOCATION_UNKNOWN : TC_X509_REVOCATION_UNDETERMINED);
      munit_assert_size(result.certificate_index, ==, unknown == 2 && !exempt);
      X509_free(leaf);
    }
  X509_free(intermediate);
  hierarchy_free();
  return MUNIT_OK;
}

/* Authenticated revocation from either source wins. An unchecked delegate may
 * report REVOKED, while GOOD requires proof that the delegate is unrevoked. */
TC_TEST(path_fallback)
{
  TC_X509_revocation_report result;
  hierarchy_init();
  response_spec spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  const TC_bytes good = build_response(&spec, response_bytes);
  munit_assert_int(check_path(good, NO_CRL, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  /* A revoking CRL overrides an accepted GOOD response. */
  munit_assert_int(check_path(good, CRL_REVOKES_TARGET, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  /* thisUpdate ranks a CRL without cRLNumber, so its listing counts. */
  munit_assert_int(check_path(good, CRL_UNNUMBERED_REVOKES_TARGET, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  /* Ordering by number leaves that CRL unranked, and it blocks GOOD. */
  TC_X509_revocation_options by_number =
      revocation_inputs(pki.ca_bytes, &pki.ca_bytes, 1, CRL_UNNUMBERED_REVOKES_TARGET, &good, 1);
  by_number.order_policy = TC_X509_CRL_ORDER_NUMBER;
  munit_assert_int(check_revocation(&pki.target_bytes, 1, &by_number, &result), ==,
                   TC_TLV_UNSUPPORTED);

  /* An unauthorized responder falls back to the CRL, which decides. */
  certificate_spec unauthorized = delegate_spec();
  unauthorized.extended_key_usage = NULL;
  X509* rejected = issue(&unauthorized);
  spec = response_by(rejected, pki.responder_key);
  const TC_bytes unauthorized_response = build_response(&spec, response_bytes);
  munit_assert_int(check_path(unauthorized_response, CRL_REVOKES_TARGET, NULL, &result), ==,
                   TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  munit_assert_size(result.certificate_index, ==, 0);
  munit_assert_int(check_path(unauthorized_response, EMPTY_CRL, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  munit_assert_int(check_path(unauthorized_response, NO_CRL, NULL, &result), ==,
                   TC_TLV_UNSUPPORTED);
  X509_free(rejected);

  /* A delegate without nocheck, supplied through the source. */
  const certificate_spec authorized = delegate_spec();
  X509* delegate = issue(&authorized);
  const TC_bytes delegate_der = certificate_der(delegate, delegate_bytes);
  spec = response_by(delegate, pki.responder_key);
  spec.flags = OCSP_NOCERTS;
  spec.status = V_OCSP_CERTSTATUS_REVOKED;
  spec.reason = OCSP_REVOKED_STATUS_SUPERSEDED;
  const TC_bytes revoked = build_response(&spec, response_bytes);
  munit_assert_int(check_path(revoked, NO_CRL, &delegate_der, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  munit_assert_int(check_path(revoked, EMPTY_CRL, &delegate_der, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  munit_assert_uint(result.evidence.revocation.reason, ==, OCSP_REVOKED_STATUS_SUPERSEDED);
  /* A revoked delegate leaves the target to the CRL, which lists nothing
   * for it. Accepting the delegate would report REVOKED. */
  munit_assert_int(check_path(revoked, CRL_REVOKES_DELEGATE, &delegate_der, &result), ==,
                   TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  X509_free(delegate);

  /* A nocheck delegate needs no CRL, even one that lists it. */
  certificate_spec exempt = delegate_spec();
  exempt.nocheck = 1;
  delegate = issue(&exempt);
  const TC_bytes exempt_der = certificate_der(delegate, delegate_bytes);
  spec = response_by(delegate, pki.responder_key);
  spec.flags = OCSP_NOCERTS;
  spec.status = V_OCSP_CERTSTATUS_REVOKED;
  spec.reason = OCSP_REVOKED_STATUS_SUPERSEDED;
  const TC_bytes exempt_revoked = build_response(&spec, response_bytes);
  munit_assert_int(check_path(exempt_revoked, NO_CRL, &exempt_der, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  munit_assert_int(check_path(exempt_revoked, CRL_REVOKES_DELEGATE, &exempt_der, &result), ==,
                   TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  X509_free(delegate);
  hierarchy_free();
  return MUNIT_OK;
}

/* noRevAvail excuses missing evidence (RFC 9608 section 4). An authenticated
 * REVOKED answer still decides, "unknown" leaves the member exempt, a critical
 * extension is invalid (section 2), and a member that cannot be read is a failure. */
TC_TEST(path_no_rev_avail)
{
  TC_X509_revocation_report result, saved;
  uint8_t der[OCSP_FILE_CAPACITY];
  memset(&saved, 0xa5, sizeof saved);
  hierarchy_init();
  enum { ACCEPTED, MARKED_CRITICAL, OTHER_CRITICAL };
  for (int kind = ACCEPTED; kind <= OTHER_CRITICAL; ++kind) {
    const certificate_spec fields = {.key = pki.responder_key,
                                     .name = "tiny-crypto-c exempt target",
                                     .issuer = pki.ca,
                                     .signer = pki.ca_key,
                                     .serial = OTHER_SERIAL,
                                     .key_usage = "critical,digitalSignature",
                                     .no_rev_avail = 1,
                                     .no_rev_avail_critical = kind == MARKED_CRITICAL,
                                     .unknown_critical = kind == OTHER_CRITICAL};
    X509* target = issue(&fields);
    const TC_bytes chain = certificate_der(target, der);
    static const int statuses[] = {V_OCSP_CERTSTATUS_GOOD, V_OCSP_CERTSTATUS_REVOKED,
                                   V_OCSP_CERTSTATUS_UNKNOWN};
    for (size_t i = 0; i <= sizeof statuses / sizeof *statuses; ++i) {
      TC_bytes response = {NULL, 0};
      if (i < sizeof statuses / sizeof *statuses) {
        response_spec spec = response_by(pki.ca, pki.ca_key);
        spec.flags = OCSP_NOCERTS;
        spec.cert_id_subject = target;
        spec.status = statuses[i];
        spec.reason = OCSP_REVOKED_STATUS_KEYCOMPROMISE;
        response = build_response(&spec, response_bytes);
      }
      const int revoked = i == 1;
      const TC_X509_revocation_options options =
          revocation_inputs(pki.ca_bytes, &pki.ca_bytes, 1, NO_CRL, &response, 1);
      const TC_TLV_result checked = check_revocation(&chain, 1, &options, &result);
      if (kind != ACCEPTED) {
        munit_assert_int(checked, ==,
                         kind == MARKED_CRITICAL ? TC_TLV_INVALID : TC_TLV_UNSUPPORTED);
        munit_assert_memory_equal(sizeof result, &result, &saved);
        continue;
      }
      munit_assert_int(checked, ==, TC_TLV_OK);
      munit_assert_int(result.status, ==,
                       revoked ? TC_X509_REVOCATION_REVOKED : TC_X509_REVOCATION_NOT_AVAILABLE);
      munit_assert_size(result.certificate_index, ==, 0);
      munit_assert_int(result.evidence.revocation.found, ==, revoked);
    }
    X509_free(target);
  }

  /* Too little work for the response must not hide its REVOKED answer behind
   * the exemption. */
  {
    const certificate_spec fields = {.key = pki.responder_key,
                                     .name = "tiny-crypto-c exempt target",
                                     .issuer = pki.ca,
                                     .signer = pki.ca_key,
                                     .serial = OTHER_SERIAL,
                                     .key_usage = "critical,digitalSignature",
                                     .no_rev_avail = 1};
    X509* target = issue(&fields);
    const TC_bytes chain = certificate_der(target, der);
    response_spec spec = response_by(pki.ca, pki.ca_key);
    spec.flags = OCSP_NOCERTS;
    spec.cert_id_subject = target;
    spec.status = V_OCSP_CERTSTATUS_REVOKED;
    const TC_bytes response = build_response(&spec, response_bytes);
    const TC_X509_revocation_options options =
        revocation_inputs(pki.ca_bytes, &pki.ca_bytes, 1, NO_CRL, &response, 1);
    enum { ENOUGH = 20000000, STEPS = 400 };
    size_t work = ENOUGH;
    munit_assert_int(
        TC_X509_path_check_revocation(&chain, 1, &options, &revocation.workspace, &work, &result),
        ==, TC_TLV_OK);
    munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
    const size_t required = ENOUGH - work;
    for (size_t step = 0; step < STEPS; ++step) {
      work = required / STEPS * step;
      memset(&result, 0xa5, sizeof result);
      munit_assert_int(
          TC_X509_path_check_revocation(&chain, 1, &options, &revocation.workspace, &work, &result),
          ==, TC_TLV_LIMIT);
      munit_assert_memory_equal(sizeof result, &result, &saved);
    }
    X509_free(target);
  }

  /* A CRL revokes the ordinary target. Cutting its bytes short must not turn
   * that answer into an exemption. */
  for (int strict = 0; strict <= 1; ++strict)
    for (size_t removed = 0; removed < pki.target_bytes.length; ++removed) {
      const TC_bytes chain = {pki.target_bytes.data, pki.target_bytes.length - removed};
      TC_X509_revocation_options options =
          revocation_inputs(pki.ca_bytes, &pki.ca_bytes, 1, CRL_REVOKES_TARGET, NULL, 0);
      options.require_no_rev_avail_evidence = (uint8_t)strict;
      const TC_TLV_result checked = check_revocation(&chain, 1, &options, &result);
      if (!removed) {
        munit_assert_int(checked, ==, TC_TLV_OK);
        munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
        continue;
      }
      munit_assert_int(checked, !=, TC_TLV_OK);
      munit_assert_memory_equal(sizeof result, &result, &saved);
    }
  hierarchy_free();
  return MUNIT_OK;
}

static TC_X509_revocation_status target_coverage(const TC_X509_revocation_options* options)
{
  TC_X509_revocation_report result;
  size_t work = 20000000;
  munit_assert_int(tc_x509_path_revocation_coverage(&pki.target_bytes, 1, options,
                                                    &revocation.workspace, &work, &result),
                   ==, TC_TLV_OK);
  return result.status;
}

/* "unknown" leaves the CRL to decide. Without CRL evidence the path reports it,
 * also from a delegate whose own status is unestablished. */
TC_TEST(path_unknown)
{
  TC_X509_revocation_report result;
  hierarchy_init();
  response_spec spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  spec.status = V_OCSP_CERTSTATUS_UNKNOWN;
  const TC_bytes unknown = build_response(&spec, response_bytes);
  munit_assert_int(check_path(unknown, NO_CRL, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_UNKNOWN);
  munit_assert_size(result.certificate_index, ==, 0);
  munit_assert_int(result.evidence.revocation.found, ==, 0);
  munit_assert_int(check_path(unknown, EMPTY_CRL, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  munit_assert_int(check_path(unknown, CRL_REVOKES_TARGET, NULL, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_REVOKED);
  {
    const TC_bytes candidates[] = {pki.ca_bytes};
    const TC_X509_revocation_options options =
        revocation_inputs(pki.ca_bytes, candidates, 1, NO_CRL, &unknown, 1);
    munit_assert_int(target_coverage(&options), ==, TC_X509_REVOCATION_UNKNOWN);
  }

  const certificate_spec authorized = delegate_spec();
  X509* delegate = issue(&authorized);
  const TC_bytes delegate_der = certificate_der(delegate, delegate_bytes);
  spec = response_by(delegate, pki.responder_key);
  spec.flags = OCSP_NOCERTS;
  spec.status = V_OCSP_CERTSTATUS_UNKNOWN;
  const TC_bytes delegated = build_response(&spec, response_bytes);
  munit_assert_int(check_path(delegated, NO_CRL, &delegate_der, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_UNKNOWN);
  X509_free(delegate);

  /* A clean CRL whose signer has no revocation evidence cannot settle an
   * unknown member. The signer has the CA's name and another key. */
  {
    static uint8_t signer_der[OCSP_FILE_CAPACITY], signed_crl[OCSP_FILE_CAPACITY];
    const certificate_spec signer_fields = {.key = pki.other_key,
                                            .name = "tiny-crypto-c OCSP CA",
                                            .issuer = pki.ca,
                                            .signer = pki.ca_key,
                                            .serial = OTHER_SERIAL,
                                            .ca = 1,
                                            .key_usage = "critical,keyCertSign,cRLSign"};
    X509* signer = issue(&signer_fields);
    const TC_bytes candidates[] = {pki.ca_bytes, certificate_der(signer, signer_der)};
    /* The user-only scope leaves the signer itself uncovered. */
    const TC_bytes crls[] = {crl_der(pki.other_key, 0, 1, 1, signed_crl)};
    for (int answered = 0; answered <= 1; ++answered) {
      const TC_bytes none = {NULL, 0};
      spec = response_by(pki.ca, pki.ca_key);
      spec.flags = OCSP_NOCERTS;
      spec.status = V_OCSP_CERTSTATUS_UNKNOWN;
      const TC_bytes response = answered ? build_response(&spec, response_bytes) : none;
      ocsp_revocation_init(&revocation, &fixture, pki.ca_bytes, candidates, 2, crls, 1, pki.at);
      const TC_X509_revocation_options options =
          ocsp_revocation_options(&revocation, pki.at, &response, 1);
      munit_assert_int(target_coverage(&options), ==,
                       answered ? TC_X509_REVOCATION_UNKNOWN : TC_X509_REVOCATION_UNDETERMINED);
    }
    X509_free(signer);
  }
  hierarchy_free();
  return MUNIT_OK;
}

/* A scoped CRL's signer can lack its own revocation evidence. Issuer-signed
 * OCSP GOOD still covers the target when that CRL reports no revocation. */
TC_TEST(path_coverage)
{
  hierarchy_init();
  const certificate_spec signer_fields = {.key = pki.other_key,
                                          .name = "tiny-crypto-c OCSP CA",
                                          .issuer = pki.ca,
                                          .signer = pki.ca_key,
                                          .serial = OTHER_SERIAL,
                                          .ca = 1,
                                          .key_usage = "critical,cRLSign"};
  X509* signer = issue(&signer_fields);
  const TC_bytes candidates[] = {certificate_der(signer, delegate_bytes)};
  TC_bytes crl = crl_der(pki.other_key, 0, 1, 1, crl_bytes);
  ocsp_revocation_init(&revocation, &fixture, pki.ca_bytes, candidates, 1, &crl, 1, pki.at);

  TC_X509_revocation_options options = ocsp_revocation_options(&revocation, pki.at, NULL, 0);
  munit_assert_int(target_coverage(&options), ==, TC_X509_REVOCATION_UNDETERMINED);

  response_spec spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  const TC_bytes good = build_response(&spec, response_bytes);
  options = ocsp_revocation_options(&revocation, pki.at, &good, 1);
  munit_assert_int(target_coverage(&options), ==, TC_X509_REVOCATION_GOOD);

  /* The same CRL scope leaves a delegate's revocation evidence incomplete. */
  const certificate_spec delegate_fields = delegate_spec();
  X509* delegate = issue(&delegate_fields);
  spec = response_by(delegate, pki.responder_key);
  static uint8_t delegated_bytes[OCSP_FILE_CAPACITY];
  const TC_bytes delegated = build_response(&spec, delegated_bytes);
  TC_X509_ocsp_report verified;
  const TC_X509_ocsp_verify_request request = target_request(delegated);
  munit_assert_int(verify_with(&request, &verified), ==, TC_TLV_OK);
  munit_assert_int(verified.status, ==, TC_X509_REVOCATION_GOOD);
  munit_assert_false(verified.responder_nocheck);
  options = ocsp_revocation_options(&revocation, pki.at, &delegated, 1);
  munit_assert_int(target_coverage(&options), ==, TC_X509_REVOCATION_UNDETERMINED);
  X509_free(delegate);

  /* An authenticated CRL revocation still takes precedence over OCSP GOOD. */
  crl = crl_der(pki.other_key, TARGET_SERIAL, 1, 1, crl_bytes);
  ocsp_revocation_init(&revocation, &fixture, pki.ca_bytes, candidates, 1, &crl, 1, pki.at);
  options = ocsp_revocation_options(&revocation, pki.at, &good, 1);
  munit_assert_int(target_coverage(&options), ==, TC_X509_REVOCATION_REVOKED);
  X509_free(signer);
  hierarchy_free();
  return MUNIT_OK;
}

/* A store certificate with the anchor's name and key, issued by an unrelated
 * CA, is the anchor itself as a CRL signer with an empty path (RFC 5280
 * section 6.3.3 (f)). It signs CRLs only when the anchor carries
 * TC_X509_ANCHOR_USAGE_CRL_SIGN (RFC 10007 section 4) and its complete
 * SubjectPublicKeyInfo matches the anchor key. */
TC_TEST(anchored_crl_signer)
{
  static uint8_t anchor_der[OCSP_FILE_CAPACITY], signer_der[OCSP_FILE_CAPACITY];
  /* secp384r1 namedCurve parameters (RFC 5480 section 2.1.1.1). */
  static const uint8_t secp384r1[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22};
  TC_X509_revocation_report result;
  hierarchy_init();
  const certificate_spec restricted = {.key = pki.ca_key,
                                       .name = "tiny-crypto-c OCSP CA",
                                       .signer = pki.ca_key,
                                       .serial = 2,
                                       .ca = 1,
                                       .key_usage = "critical,keyCertSign"};
  X509* anchor = issue(&restricted);
  const certificate_spec pinned = {.key = pki.ca_key,
                                   .name = "tiny-crypto-c OCSP CA",
                                   .issuer = pki.other_ca,
                                   .signer = pki.other_key,
                                   .serial = 3,
                                   .ca = 1,
                                   .key_usage = "critical,keyCertSign,cRLSign"};
  X509* signer = issue(&pinned);
  const TC_bytes anchor_bytes = certificate_der(anchor, anchor_der);
  const TC_bytes candidates[] = {certificate_der(signer, signer_der)};
  const TC_X509_revocation_options options =
      revocation_inputs(anchor_bytes, candidates, 1, EMPTY_CRL, NULL, 0);

  /* The anchor keyUsage omits cRLSign, so the anchor key signs no CRL. */
  munit_assert_uint(revocation.anchor.usage, ==, 0);
  munit_assert_int(check_revocation(&pki.target_bytes, 1, &options, &result), ==, TC_TLV_INVALID);

  /* With CRL_SIGN authorized the signer is the anchor. The P-384 curve makes
   * the direct anchor signature check fail, so the CRL reaches the signer
   * search and the anchored signer path. */
  revocation.anchor.usage = TC_X509_ANCHOR_USAGE_CRL_SIGN;
  revocation.anchor.trust.public_key.curve = TC_EC_P384;
  munit_assert_int(check_revocation(&pki.target_bytes, 1, &options, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);

  /* The same key bits under other curve parameters are a different key. */
  revocation.anchor.trust.public_key.algorithm.parameters = (TC_bytes){secp384r1, sizeof secp384r1};
  munit_assert_int(check_revocation(&pki.target_bytes, 1, &options, &result), ==, TC_TLV_INVALID);

  /* An expired pinned signer signs CRLs only under
   * TC_X509_PATH_ALLOW_EXPIRED_ANCHOR. */
  certificate_spec expired = pinned;
  expired.expired = 1;
  X509* old_signer = issue(&expired);
  const TC_bytes old_candidates[] = {certificate_der(old_signer, signer_der)};
  const TC_X509_revocation_options old_options =
      revocation_inputs(anchor_bytes, old_candidates, 1, EMPTY_CRL, NULL, 0);
  revocation.anchor.usage = TC_X509_ANCHOR_USAGE_CRL_SIGN;
  revocation.anchor.trust.public_key.curve = TC_EC_P384;
  munit_assert_int(check_revocation(&pki.target_bytes, 1, &old_options, &result), ==,
                   TC_TLV_INVALID);
  revocation.signer.flags |= TC_X509_PATH_ALLOW_EXPIRED_ANCHOR;
  munit_assert_int(check_revocation(&pki.target_bytes, 1, &old_options, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  X509_free(old_signer);
  X509_free(anchor);
  X509_free(signer);
  hierarchy_free();
  return MUNIT_OK;
}

/* A delegated responder is validated under the selected anchor's
 * CertPathControls and below the validated path to its issuer (RFC 5937
 * section 3.1, RFC 5914 section 2.5). A delegate outside a permitted
 * dNSName subtree signs no accepted response, so the member falls back to
 * CRLs, and none are held for it. */
TC_TEST(delegate_path_controls)
{
  static uint8_t anchor_der[OCSP_FILE_CAPACITY], intermediate_der[OCSP_FILE_CAPACITY],
      leaf_der[OCSP_FILE_CAPACITY], responses_der[2][OCSP_FILE_CAPACITY];
  const char* const names[] = {"DNS:good.example", "DNS:evil.example"};
  const char* constraint = "critical,permitted;DNS:good.example";
  TC_X509_revocation_report result;
  hierarchy_init();

  /* The anchor's nameConstraints bind a delegate for the first member. */
  certificate_spec constrained = {.key = pki.ca_key,
                                  .name = "tiny-crypto-c OCSP CA",
                                  .signer = pki.ca_key,
                                  .serial = 2,
                                  .ca = 1,
                                  .key_usage = "critical,keyCertSign,cRLSign",
                                  .name_constraints = constraint};
  X509* anchor = issue(&constrained);
  const TC_bytes anchor_bytes = certificate_der(anchor, anchor_der);
  for (size_t i = 0; i < 2; ++i) {
    certificate_spec delegate_fields = delegate_spec();
    delegate_fields.nocheck = 1;
    delegate_fields.subject_alt_name = names[i];
    X509* delegate = issue(&delegate_fields);
    const TC_bytes candidates[] = {certificate_der(delegate, delegate_bytes)};
    response_spec spec = response_by(delegate, pki.responder_key);
    spec.flags = OCSP_NOCERTS;
    const TC_bytes response = build_response(&spec, response_bytes);
    const TC_X509_revocation_options options =
        revocation_inputs(anchor_bytes, candidates, 1, NO_CRL, &response, 1);
    const TC_TLV_result status = check_revocation(&pki.target_bytes, 1, &options, &result);
    if (i) {
      munit_assert_int(status, ==, TC_TLV_UNSUPPORTED);
    } else {
      munit_assert_int(status, ==, TC_TLV_OK);
      munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
    }
    X509_free(delegate);
  }

  /* An intermediate's nameConstraints bind a delegate for the member it
   * issued. Its serverAuth EKU does not constrain the delegate's authorized
   * purpose. The CA's empty CRL settles the intermediate. */
  EVP_PKEY* intermediate_key = EVP_EC_gen("prime256v1");
  EVP_PKEY* leaf_key = EVP_EC_gen("prime256v1");
  munit_assert_not_null(intermediate_key);
  munit_assert_not_null(leaf_key);
  const char* const issuer_eku[] = {NULL,
                                    "serverAuth",
                                    "OCSPSigning",
                                    "serverAuth,OCSPSigning",
                                    "anyExtendedKeyUsage",
                                    "critical,serverAuth",
                                    "critical,anyExtendedKeyUsage"};
  const size_t search_capacity = revocation.search.capacity;
  for (size_t eku = 0; eku < sizeof issuer_eku / sizeof *issuer_eku; ++eku) {
    const certificate_spec intermediate_fields = {.key = intermediate_key,
                                                  .name = "tiny-crypto-c OCSP intermediate",
                                                  .issuer = pki.ca,
                                                  .signer = pki.ca_key,
                                                  .serial = 3,
                                                  .ca = 1,
                                                  .key_usage = "critical,keyCertSign,cRLSign",
                                                  .extended_key_usage = issuer_eku[eku],
                                                  .name_constraints = constraint};
    X509* intermediate = issue(&intermediate_fields);
    const certificate_spec leaf_fields = {.key = leaf_key,
                                          .name = "tiny-crypto-c OCSP leaf",
                                          .issuer = intermediate,
                                          .signer = intermediate_key,
                                          .serial = 4,
                                          .key_usage = "critical,digitalSignature",
                                          .subject_alt_name = "DNS:good.example"};
    X509* leaf = issue(&leaf_fields);
    const TC_bytes chain[] = {certificate_der(intermediate, intermediate_der),
                              certificate_der(leaf, leaf_der)};
    for (size_t i = 0; i < 2; ++i) {
      certificate_spec delegate_fields = delegate_spec();
      delegate_fields.issuer = intermediate;
      delegate_fields.signer = intermediate_key;
      delegate_fields.nocheck = 1;
      delegate_fields.subject_alt_name = names[i];
      X509* delegate = issue(&delegate_fields);
      const TC_bytes candidates[] = {pki.ca_bytes, certificate_der(delegate, delegate_bytes)};
      response_spec spec = response_by(delegate, pki.responder_key);
      spec.flags = OCSP_NOCERTS;
      spec.cert_id_subject = leaf;
      spec.cert_id_issuer = intermediate;
      const TC_bytes responses[] = {{NULL, 0}, build_response(&spec, responses_der[i])};
      const TC_X509_revocation_options options =
          revocation_inputs(pki.ca_bytes, candidates, 2, EMPTY_CRL, responses, 2);
      const TC_TLV_result status = check_revocation(chain, 2, &options, &result);
      if (i) {
        munit_assert_int(status, ==, TC_TLV_UNSUPPORTED);
      } else {
        munit_assert_int(status, ==, TC_TLV_OK);
        munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
        if (!eku) {
          /* A chain stored in the search scratch is an argument error: the
           * delegate path is assembled there. */
          munit_assert_size(revocation.search.capacity, >=, 2);
          revocation.search.path[0] = chain[0];
          revocation.search.path[1] = chain[1];
          munit_assert_int(check_revocation(revocation.search.path, 2, &options, &result), ==,
                           TC_TLV_ARGUMENT);
          /* The delegate path below the intermediate needs two search spans. */
          revocation.search.capacity = 1;
          munit_assert_int(check_revocation(chain, 2, &options, &result), ==, TC_TLV_LIMIT);
          revocation.search.capacity = search_capacity;
        }
      }
      X509_free(delegate);
    }
    X509_free(leaf);
    X509_free(intermediate);
  }
  X509_free(anchor);
  EVP_PKEY_free(leaf_key);
  EVP_PKEY_free(intermediate_key);
  hierarchy_free();
  return MUNIT_OK;
}

/* The CRL signer policy's exceptions also apply to the OCSP checks of a path
 * (NIST SP 800-131A Rev. 2 Table 8 limits SHA-1 verification to legacy use). */
TC_TEST(path_exceptions)
{
  TC_X509_revocation_report result;
  hierarchy_init();
  response_spec spec = response_by(pki.ca, pki.ca_key);
  spec.flags = OCSP_NOCERTS;
  spec.signature_hash = EVP_sha1();
  const TC_bytes response = build_response(&spec, response_bytes);
  const TC_X509_revocation_options options =
      revocation_inputs(pki.ca_bytes, &pki.ca_bytes, 1, NO_CRL, &response, 1);
  munit_assert_int(check_revocation(&pki.target_bytes, 1, &options, &result), !=, TC_TLV_OK);
  revocation.signer.flags |= TC_X509_PATH_ALLOW_SHA1;
  munit_assert_int(check_revocation(&pki.target_bytes, 1, &options, &result), ==, TC_TLV_OK);
  munit_assert_int(result.status, ==, TC_X509_REVOCATION_GOOD);
  hierarchy_free();
  return MUNIT_OK;
}

/* path_flags reaches the delegated responder's certificate path: the response
 * is signed with SHA-256 and only the delegate certificate uses SHA-1. */
TC_TEST(delegate_exceptions)
{
  TC_X509_ocsp_report result;
  hierarchy_init();
  certificate_spec fields = delegate_spec();
  fields.digest = EVP_sha1();
  X509* delegate = issue(&fields);
  const response_spec spec = response_by(delegate, pki.responder_key);
  TC_X509_ocsp_verify_request request = target_request(build_response(&spec, response_bytes));
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_INVALID);
  request.path_flags = TC_X509_PATH_ALLOW_SHA1;
  munit_assert_int(verify_with(&request, &result), ==, TC_TLV_OK);
  X509_free(delegate);
  hierarchy_free();
  return MUNIT_OK;
}

/* RFC 5280 section 4.2.1.13 allows a critical cRLDistributionPoints, which
 * revocation checking processes. OCSP verification reports the delegate, and
 * the path check then needs a CRL that proves it unrevoked. */
TC_TEST(delegate_critical_distribution)
{
  TC_X509_ocsp_report result;
  TC_X509_revocation_report path;
  hierarchy_init();
  certificate_spec fields = delegate_spec();
  fields.critical_distribution = 1;
  X509* delegate = issue(&fields);
  const TC_bytes delegate_der = certificate_der(delegate, delegate_bytes);
  response_spec spec = response_by(delegate, pki.responder_key);
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_OK);
  munit_assert_size(result.responder_certificate.length, ==, delegate_der.length);
  munit_assert_int(result.responder_nocheck, ==, 0);

  const TC_bytes good = build_response(&spec, response_bytes);
  munit_assert_int(check_path(good, EMPTY_CRL, NULL, &path), ==, TC_TLV_OK);
  munit_assert_int(path.status, ==, TC_X509_REVOCATION_GOOD);
  munit_assert_int(check_path(good, NO_CRL, NULL, &path), ==, TC_TLV_UNSUPPORTED);
  /* A revoked delegate decides nothing, so its REVOKED answer is dropped and
   * the CRL, which lists only the delegate, clears the target. */
  spec.status = V_OCSP_CERTSTATUS_REVOKED;
  spec.reason = OCSP_REVOKED_STATUS_SUPERSEDED;
  const TC_bytes revoked = build_response(&spec, response_bytes);
  munit_assert_int(check_path(revoked, NO_CRL, NULL, &path), ==, TC_TLV_OK);
  munit_assert_int(path.status, ==, TC_X509_REVOCATION_REVOKED);
  munit_assert_int(check_path(revoked, CRL_REVOKES_DELEGATE, NULL, &path), ==, TC_TLV_OK);
  munit_assert_int(path.status, ==, TC_X509_REVOCATION_GOOD);
  X509_free(delegate);

  /* ocsp-nocheck skips the revocation check that would process the critical
   * extension, so the pair stays unsupported. */
  fields.nocheck = 1;
  delegate = issue(&fields);
  spec = response_by(delegate, pki.responder_key);
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_UNSUPPORTED);
  munit_assert_int(check_path(build_response(&spec, response_bytes), NO_CRL, NULL, &path), ==,
                   TC_TLV_UNSUPPORTED);
  X509_free(delegate);
  fields.nocheck = 0;

  /* Any other critical extension the library cannot process still refuses it. */
  fields.unknown_critical = 1;
  delegate = issue(&fields);
  spec = response_by(delegate, pki.responder_key);
  munit_assert_int(verify(&spec, NULL, &result), ==, TC_TLV_UNSUPPORTED);
  X509_free(delegate);
  hierarchy_free();
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/ca-signed", ca_signed, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/cert-id", cert_id, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/delegates", delegates, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/delegate-rejections", delegate_rejections, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/single-responses", single_responses, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/delegate-key-usage", delegate_key_usage, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/delegate-unsupported", delegate_unsupported, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/matching-entries", matching_entries, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/extensions", extensions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/path_unknown", path_unknown, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/nonce", nonce, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/work-limits", work_limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/unsuccessful", unsuccessful, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/path-fallback", path_fallback, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/path-unknown-order", path_unknown_order, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/path-no-rev-avail", path_no_rev_avail, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/path-coverage", path_coverage, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/anchored-crl-signer", anchored_crl_signer, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/delegate-path-controls", delegate_path_controls, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/path-exceptions", path_exceptions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/delegate-critical-distribution", delegate_critical_distribution, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/delegate-exceptions", delegate_exceptions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/x509/ocsp/openssl", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
