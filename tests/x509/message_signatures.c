/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Certificate, CRL, OCSP and CMS signatures of the algorithms that sign the
 * message: Ed25519 and Ed448 (RFC 8410, RFC 8419) and ML-DSA (RFC 9881,
 * RFC 9882). The same source is built
 * with the algorithms enabled and disabled. Fixtures come from
 * tools/generate_signature_x509_fixtures.py and use the evaluation time
 * 2026-06-15T12:00:00Z. */
#include "ocsp_fixture.h"
#include "test_util.h"
#include "../support/eddsa_x509_fixtures.h"
#include "../support/mldsa_x509_fixtures.h"
#include "../support/mldsa_cms_x509_fixtures.h"
#include <tiny_crypto/cms.h>
#include <tiny_crypto/hash.h>
#include <tiny_crypto/cms_validation.h>

static const TC_X509_time evaluated_at = {2026, 6, 15, 12, 0, 0};

typedef struct {
  const char* name;
  int enabled;
  TC_bytes ca, leaf, other_key, crl, ocsp;
  TC_bytes attributes, protected_attributes, protected_other, direct, detached, constructed,
      parameters, wrong_digest;
  /* 1 when the signer digests with SHA-512, which the external digest entry takes. */
  int sha512_digest;
} algorithm_case;

#define SPAN(array) {array, sizeof array}
#define ALGORITHM(prefix, name, enabled, sha512_digest)                                            \
  {name,                                                                                           \
   enabled,                                                                                        \
   SPAN(prefix##_ca),                                                                              \
   SPAN(prefix##_leaf),                                                                            \
   SPAN(prefix##_other_key),                                                                       \
   SPAN(prefix##_crl),                                                                             \
   SPAN(prefix##_ocsp),                                                                            \
   SPAN(prefix##_cms_attributes),                                                                  \
   SPAN(prefix##_cms_protected),                                                                   \
   SPAN(prefix##_cms_protected_other),                                                             \
   SPAN(prefix##_cms_direct),                                                                      \
   SPAN(prefix##_cms_detached),                                                                    \
   SPAN(prefix##_cms_constructed),                                                                 \
   SPAN(prefix##_cms_parameters),                                                                  \
   SPAN(prefix##_cms_wrong_digest),                                                                \
   sha512_digest}
/* The longer ML-DSA signatures carry one of each structure. */
#define SHORT_ALGORITHM(prefix, name, enabled)                                                     \
  {name,                                                                                           \
   enabled,                                                                                        \
   SPAN(prefix##_ca),                                                                              \
   SPAN(prefix##_leaf),                                                                            \
   SPAN(prefix##_other_key),                                                                       \
   SPAN(prefix##_crl),                                                                             \
   SPAN(prefix##_ocsp),                                                                            \
   SPAN(prefix##_cms_attributes),                                                                  \
   {NULL, 0},                                                                                      \
   {NULL, 0},                                                                                      \
   {NULL, 0},                                                                                      \
   {NULL, 0},                                                                                      \
   {NULL, 0},                                                                                      \
   {NULL, 0},                                                                                      \
   SPAN(prefix##_cms_wrong_digest),                                                                \
   1}

static const algorithm_case cases[] = {ALGORITHM(ed25519, "Ed25519", TC_ENABLE_ED25519, 1),
                                       ALGORITHM(ed448, "Ed448", TC_ENABLE_ED448, 0),
                                       ALGORITHM(mldsa44, "ML-DSA-44", TC_MLDSA_ENABLE_44, 1),
                                       SHORT_ALGORITHM(mldsa65, "ML-DSA-65", TC_MLDSA_ENABLE_65),
                                       SHORT_ALGORITHM(mldsa87, "ML-DSA-87", TC_MLDSA_ENABLE_87)};
/* COPY_CAPACITY holds the largest certificate, response or signature. */
enum { CASE_COUNT = sizeof cases / sizeof *cases, COPY_CAPACITY = 16384, WORK = 20000000 };

static const uint8_t content[] = {'a', 'b', 'c', '\n'};

static ocsp_fixture fixture;
#if TC_ENABLE_ED25519 || TC_ENABLE_ED448
static TC_EdDSA_workspace eddsa;
#endif
#if TC_ENABLE_ML_DSA
static TC_MLDSA_workspace mldsa;
#endif
static uint8_t copy[COPY_CAPACITY];

static void setup(void)
{
  ocsp_fixture_init(&fixture);
  /* ML-DSA structures are longer than the OCSP fixture's default input limit. */
  fixture.limits.max_input = COPY_CAPACITY;
  fixture.limits.max_value = COPY_CAPACITY;
#if TC_ENABLE_ED25519 || TC_ENABLE_ED448
  fixture.native.eddsa = &eddsa;
#endif
#if TC_ENABLE_ML_DSA
  fixture.native.mldsa = &mldsa;
#endif
}

/* encoded with one bit changed at the byte the span part points to. */
static TC_bytes altered(TC_bytes encoded, const uint8_t* part)
{
  munit_assert_size(encoded.length, <=, sizeof copy);
  memcpy(copy, encoded.data, encoded.length);
  copy[part - encoded.data] ^= 1;
  return (TC_bytes){copy, encoded.length};
}

static TC_X509_certificate read_certificate(TC_bytes encoded)
{
  TC_X509_certificate certificate;
  munit_assert_int(TC_X509_read(encoded, &fixture.limits, &fixture.parser, &certificate), ==,
                   TC_TLV_OK);
  return certificate;
}

static TC_X509_public_key other_key(const algorithm_case* item)
{
  TC_X509_public_key key;
  munit_assert_int(TC_X509_subject_public_key(item->other_key, &key), ==, TC_TLV_OK);
  return key;
}

static TC_X509_signature_result certificate_verify(const TC_X509_certificate* certificate,
                                                   const TC_X509_public_key* key, size_t work)
{
  return TC_X509_signature_verify(certificate, key, &fixture.signatures, &work);
}

/* RFC 8410 section 10: the section 10.1 Ed25519 public key signed the section 10.2
 * certificate, which holds an X25519 key. */
static const uint8_t rfc8410_signer[] = {
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x19, 0xbf, 0x44,
    0x09, 0x69, 0x84, 0xcd, 0xfe, 0x85, 0x41, 0xba, 0xc1, 0x67, 0xdc, 0x3b, 0x96, 0xc8, 0x50,
    0x86, 0xaa, 0x30, 0xb6, 0xb6, 0xcb, 0x0c, 0x5c, 0x38, 0xad, 0x70, 0x31, 0x66, 0xe1};
static const uint8_t rfc8410_certificate[] = {
    0x30, 0x82, 0x01, 0x2c, 0x30, 0x81, 0xdf, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x56, 0x01,
    0x47, 0x4a, 0x2a, 0x8d, 0xc3, 0x30, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x19, 0x31,
    0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0e, 0x49, 0x45, 0x54, 0x46, 0x20, 0x54,
    0x65, 0x73, 0x74, 0x20, 0x44, 0x65, 0x6d, 0x6f, 0x30, 0x1e, 0x17, 0x0d, 0x31, 0x36, 0x30, 0x38,
    0x30, 0x31, 0x31, 0x32, 0x31, 0x39, 0x32, 0x34, 0x5a, 0x17, 0x0d, 0x34, 0x30, 0x31, 0x32, 0x33,
    0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5a, 0x30, 0x19, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0c, 0x0e, 0x49, 0x45, 0x54, 0x46, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x44,
    0x65, 0x6d, 0x6f, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00, 0x85,
    0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d,
    0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a, 0xa3,
    0x45, 0x30, 0x43, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30,
    0x03, 0x01, 0x01, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0x00, 0x04, 0x04,
    0x03, 0x02, 0x03, 0x08, 0x30, 0x20, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x01, 0x01, 0x00, 0x04, 0x16,
    0x04, 0x14, 0x9b, 0x1f, 0x5e, 0xed, 0xed, 0x04, 0x33, 0x85, 0xe4, 0xf7, 0xbc, 0x62, 0x3c, 0x59,
    0x75, 0xb9, 0x0b, 0xc8, 0xbb, 0x3b, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00,
    0xaf, 0x23, 0x01, 0xfe, 0xdd, 0xc9, 0xe6, 0xff, 0xc1, 0xcc, 0xa7, 0x3d, 0x74, 0xd6, 0x48, 0xa4,
    0x39, 0x80, 0x82, 0xcd, 0xdb, 0x69, 0xb1, 0x4e, 0x4d, 0x06, 0xec, 0xf8, 0x1a, 0x25, 0xce, 0x50,
    0xd4, 0xc2, 0xc3, 0xeb, 0x74, 0x6c, 0x4e, 0xdd, 0x83, 0x46, 0x85, 0x6e, 0xc8, 0x6f, 0x3d, 0xce,
    0x1a, 0x18, 0x65, 0xc5, 0x7a, 0xc2, 0x7b, 0x50, 0xa0, 0xc3, 0x50, 0x07, 0xf5, 0xe7, 0xd9, 0x07};

TC_TEST(rfc_example)
{
  setup();
  /* The example encodes default values, which the strict certificate reader rejects. The
   * signed bytes and the 64-octet signature that ends the certificate go to the provider. */
  TC_X509_certificate certificate = read_certificate(cases[0].ca);
  certificate.tbs = (TC_bytes){rfc8410_certificate + 4, 226};
  certificate.signature = (TC_bytes){rfc8410_certificate + sizeof rfc8410_certificate - 64, 64};
  TC_X509_public_key key;
  munit_assert_int(
      TC_X509_subject_public_key((TC_bytes){rfc8410_signer, sizeof rfc8410_signer}, &key), ==,
      TC_TLV_OK);
  munit_assert_int(certificate_verify(&certificate, &key, WORK), ==,
                   TC_ENABLE_ED25519 ? TC_X509_SIGNATURE_VALID : TC_X509_SIGNATURE_UNSUPPORTED);
  return MUNIT_OK;
}

/* RFC 9881 appendix C.3: each certificate is signed with its own key. */
TC_TEST(rfc9881_examples)
{
  const TC_bytes examples[] = {{rfc9881_mldsa44, sizeof rfc9881_mldsa44},
                               {rfc9881_mldsa65, sizeof rfc9881_mldsa65},
                               {rfc9881_mldsa87, sizeof rfc9881_mldsa87}};
  for (size_t i = 0; i < sizeof examples / sizeof *examples; ++i) {
    setup();
    const TC_X509_certificate certificate = read_certificate(examples[i]);
    munit_assert_int(certificate_verify(&certificate, &certificate.public_key, WORK), ==,
                     cases[2 + i].enabled ? TC_X509_SIGNATURE_VALID
                                          : TC_X509_SIGNATURE_UNSUPPORTED);
  }
  return MUNIT_OK;
}

/* der with removed bytes at offset at replaced by count bytes of inserted, and the
 * length of every TLV around them adjusted. One-byte tags. A grown or shrunk
 * length keeps its form. The result stays in copy. */
static TC_bytes der_splice(TC_bytes der, size_t at, size_t removed, const uint8_t* inserted,
                           size_t count)
{
  const size_t length = der.length - removed + count;
  size_t start = 0;
  munit_assert_size(length, <=, sizeof copy);
  memcpy(copy, der.data, at);
  if (count)
    memcpy(copy + at, inserted, count);
  memcpy(copy + at + count, der.data + at + removed, der.length - at - removed);
  for (;;) {
    const size_t form = copy[start + 1] & 0x80 ? copy[start + 1] & 0x7f : 0;
    const size_t body = start + 2 + form;
    size_t value = form ? 0 : copy[start + 1];
    for (size_t i = 0; i < form; ++i)
      value = value << 8 | copy[start + 2 + i];
    const int constructed = (copy[start] & 0x20) != 0;
    if (at < body || at > body + value || (!constructed && at == body + value)) {
      start = body + value;
      if (start >= at)
        break;
      continue;
    }
    value = value + count - removed;
    if (!form)
      copy[start + 1] = (uint8_t)value;
    for (size_t i = 0; i < form; ++i)
      copy[start + 2 + i] = (uint8_t)(value >> (8 * (form - 1 - i)));
    if (!constructed || at == body + value - count + removed)
      break;
    start = body;
  }
  return (TC_bytes){copy, length};
}

static TC_TLV_result read_result(TC_bytes encoded)
{
  TC_X509_certificate certificate;
  return TC_X509_read(encoded, &fixture.limits, &fixture.parser, &certificate);
}

/* RFC 9881 sections 2 and 4 and FIPS 204 section 4, Table 2: absent parameters and
 * exact lengths, for each parameter set. */
TC_TEST(mldsa_encodings)
{
  const TC_bytes examples[] = {{rfc9881_mldsa44, sizeof rfc9881_mldsa44},
                               {rfc9881_mldsa65, sizeof rfc9881_mldsa65},
                               {rfc9881_mldsa87, sizeof rfc9881_mldsa87}};
  static const uint8_t der_null[] = {0x05, 0x00};
  for (size_t i = 0; i < sizeof examples / sizeof *examples; ++i) {
    setup();
    const TC_bytes der = examples[i];
    const TC_X509_certificate certificate = read_certificate(der);
    /* A build without ML-DSA reads an unknown key and applies none of its rules. */
    if (!TC_ENABLE_ML_DSA) {
      munit_assert_int(certificate.public_key.type, ==, TC_KEY_UNKNOWN);
      continue;
    }
    /* The OID names the TBS signature, the subject key and the outer signature,
     * in that order. */
    const TC_bytes oid = certificate.signature_algorithm.oid;
    size_t inner = 0, outer = 0;
    for (size_t at = 0; at + oid.length <= der.length; ++at)
      if (!memcmp(der.data + at, oid.data, oid.length)) {
        if (!inner)
          inner = at + oid.length;
        outer = at + oid.length;
      }
    munit_assert_size(outer, >, inner);
    /* Both signature AlgorithmIdentifiers carry NULL, so they still agree. */
    static uint8_t first[COPY_CAPACITY];
    const TC_bytes once = der_splice(der, outer, 0, der_null, sizeof der_null);
    memcpy(first, once.data, once.length);
    munit_assert_int(read_result(der_splice((TC_bytes){first, once.length}, inner, 0, der_null,
                                            sizeof der_null)),
                     ==, TC_TLV_INVALID);
    /* NULL in the subject key's AlgorithmIdentifier. */
    const TC_bytes key_oid = certificate.public_key.algorithm.oid;
    munit_assert_int(read_result(der_splice(der, (size_t)(key_oid.data - der.data) + key_oid.length,
                                            0, der_null, sizeof der_null)),
                     ==, TC_TLV_INVALID);
    /* The key and the signature one byte short and one byte long. */
    const TC_bytes fields[] = {certificate.public_key.key, certificate.signature};
    for (size_t field = 0; field < 2; ++field) {
      const size_t last = (size_t)(fields[field].data - der.data) + fields[field].length - 1;
      const uint8_t longer[] = {der.data[last], 0};
      munit_assert_int(read_result(der_splice(der, last, 1, NULL, 0)), ==, TC_TLV_INVALID);
      munit_assert_int(read_result(der_splice(der, last, 1, longer, sizeof longer)), ==,
                       TC_TLV_INVALID);
    }
    /* Unchanged bytes through the same edit still read. */
    const uint8_t same[] = {der.data[outer - 1]};
    munit_assert_int(read_result(der_splice(der, outer - 1, 1, same, 1)), ==, TC_TLV_OK);
    /* A signature OID takes a key of its own parameter set. */
    TC_X509_public_key key = certificate.public_key;
    const TC_key_type others[] = {TC_KEY_RSA, TC_KEY_EC, i ? TC_KEY_ML_DSA_44 : TC_KEY_ML_DSA_65};
    for (size_t j = 0; j < sizeof others / sizeof *others; ++j) {
      key.type = others[j];
      munit_assert_int(certificate_verify(&certificate, &key, WORK), ==, TC_X509_SIGNATURE_INVALID);
    }
  }
  return MUNIT_OK;
}

/* A parameter set the build leaves out is unsupported, whatever scratch the
 * caller supplies. */
TC_TEST(mldsa_disabled_sets)
{
  const TC_bytes examples[] = {{rfc9881_mldsa44, sizeof rfc9881_mldsa44},
                               {rfc9881_mldsa65, sizeof rfc9881_mldsa65},
                               {rfc9881_mldsa87, sizeof rfc9881_mldsa87}};
  for (size_t i = 0; i < sizeof examples / sizeof *examples; ++i) {
    if (!TC_ENABLE_ML_DSA || cases[2 + i].enabled)
      continue;
    setup();
    const TC_X509_certificate certificate = read_certificate(examples[i]);
#if TC_ENABLE_ML_DSA
    fixture.native.mldsa = NULL;
#endif
    munit_assert_int(certificate_verify(&certificate, &certificate.public_key, WORK), ==,
                     TC_X509_SIGNATURE_UNSUPPORTED);
  }
  return MUNIT_OK;
}

TC_TEST(certificates)
{
  for (size_t i = 0; i < CASE_COUNT; ++i) {
    const algorithm_case* item = &cases[i];
    setup();
    const TC_X509_certificate ca = read_certificate(item->ca);
    const TC_X509_certificate leaf = read_certificate(item->leaf);
    if (!item->enabled) {
      munit_assert_int(certificate_verify(&leaf, &ca.public_key, WORK), ==,
                       TC_X509_SIGNATURE_UNSUPPORTED);
      continue;
    }
    munit_assert_int(certificate_verify(&ca, &ca.public_key, WORK), ==, TC_X509_SIGNATURE_VALID);
    munit_assert_int(certificate_verify(&leaf, &ca.public_key, WORK), ==, TC_X509_SIGNATURE_VALID);

    TC_X509_certificate changed = leaf;
    changed.tbs.data = altered(item->leaf, leaf.tbs.data).data + (leaf.tbs.data - item->leaf.data);
    copy[leaf.serial.data - item->leaf.data] ^= 2;
    munit_assert_int(certificate_verify(&changed, &ca.public_key, WORK), ==,
                     TC_X509_SIGNATURE_INVALID);
    changed = leaf;
    changed.signature.data =
        altered(item->leaf, leaf.signature.data).data + (leaf.signature.data - item->leaf.data);
    munit_assert_int(certificate_verify(&changed, &ca.public_key, WORK), ==,
                     TC_X509_SIGNATURE_INVALID);
    const TC_X509_public_key wrong = other_key(item);
    munit_assert_int(certificate_verify(&leaf, &wrong, WORK), ==, TC_X509_SIGNATURE_INVALID);
    /* RFC 8410 section 3: the parameters are absent. */
    static const uint8_t null_parameters[] = {0x05, 0x00};
    changed = leaf;
    changed.signature_algorithm.parameters = (TC_bytes){null_parameters, sizeof null_parameters};
    munit_assert_int(certificate_verify(&changed, &ca.public_key, WORK), ==,
                     TC_X509_SIGNATURE_INVALID);

    munit_assert_int(certificate_verify(&leaf, &ca.public_key, 500), ==, TC_X509_SIGNATURE_LIMIT);
    fixture.native.signature_work = 500;
    munit_assert_int(certificate_verify(&leaf, &ca.public_key, WORK), ==, TC_X509_SIGNATURE_LIMIT);
    fixture.native.signature_work = TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK;
#if TC_ENABLE_ED25519 || TC_ENABLE_ED448
    fixture.native.eddsa = NULL;
#endif
#if TC_ENABLE_ML_DSA
    fixture.native.mldsa = NULL;
#endif
    munit_assert_int(certificate_verify(&leaf, &ca.public_key, WORK), ==, TC_X509_SIGNATURE_ERROR);
  }
  return MUNIT_OK;
}

TC_TEST(crl)
{
  for (size_t i = 0; i < CASE_COUNT; ++i) {
    const algorithm_case* item = &cases[i];
    setup();
    const TC_bytes chain[] = {item->leaf};
    static ocsp_revocation revocation;
    for (unsigned change = 0; change < 2; ++change) {
      /* The last byte of the CRL belongs to its signature. */
      const TC_bytes list =
          change ? altered(item->crl, item->crl.data + item->crl.length - 1) : item->crl;
      ocsp_revocation_init(&revocation, &fixture, item->ca, &item->ca, 1, &list, 1, evaluated_at);
      const TC_X509_revocation_options options =
          ocsp_revocation_options(&revocation, evaluated_at, NULL, 0);
      TC_X509_revocation_report report;
      size_t work = WORK;
      const TC_TLV_result result =
          TC_X509_path_check_revocation(chain, 1, &options, &revocation.workspace, &work, &report);
      if (!item->enabled)
        munit_assert_int(result, !=, TC_TLV_OK);
      else if (change)
        munit_assert_true(result != TC_TLV_OK || report.status != TC_X509_REVOCATION_GOOD);
      else {
        munit_assert_int(result, ==, TC_TLV_OK);
        munit_assert_int(report.status, ==, TC_X509_REVOCATION_GOOD);
      }
    }
  }
  return MUNIT_OK;
}

TC_TEST(ocsp)
{
  for (size_t i = 0; i < CASE_COUNT; ++i) {
    const algorithm_case* item = &cases[i];
    setup();
    const TC_X509_certificate ca = read_certificate(item->ca);
    const TC_X509_trust_anchor anchor = {ca.subject, ca.public_key};
    TC_X509_ocsp_report report;
    size_t work = WORK;
    TC_X509_ocsp_verify_request request =
        ocsp_request(&fixture, item->ocsp, item->leaf, &anchor, evaluated_at);
    TC_TLV_result result =
        TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &report);
    if (!item->enabled) {
      munit_assert_int(result, !=, TC_TLV_OK);
      continue;
    }
    munit_assert_int(result, ==, TC_TLV_OK);
    munit_assert_int(report.status, ==, TC_X509_REVOCATION_GOOD);
    request.response = altered(item->ocsp, item->ocsp.data + item->ocsp.length - 1);
    work = WORK;
    munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &report), ==,
                     TC_TLV_INVALID);
    TC_X509_trust_anchor wrong = {ca.subject, other_key(item)};
    request = ocsp_request(&fixture, item->ocsp, item->leaf, &wrong, evaluated_at);
    work = WORK;
    munit_assert_int(TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &report), !=,
                     TC_TLV_OK);
  }
  return MUNIT_OK;
}

typedef struct {
  TC_CMS_signed_data data;
  TC_CMS_signer_info signer;
  TC_X509_certificate certificate;
} message_view;

/* BER envelopes and DER attributes. */
static const TC_CMS_verification_policy policy = {.envelope = TC_CMS_ENVELOPE_BER};

static message_view read_message(const algorithm_case* item, TC_bytes encoded)
{
  message_view view;
  size_t work = WORK;
  TC_TLV_reader signers;
  const TC_TLV_frames frames = fixture.parser.frames;
  munit_assert_int(
      TC_CMS_signed_data_read(encoded, &policy, &fixture.limits, frames, &work, &view.data), ==,
      TC_TLV_OK);
  munit_assert_int(
      TC_CMS_signers_init(view.data.signers, &policy, &fixture.limits, frames, &work, &signers), ==,
      TC_TLV_OK);
  munit_assert_int(TC_CMS_signer_next(&signers, frames, &work, &view.signer), ==, TC_TLV_OK);
  view.certificate = read_certificate(item->leaf);
  return view;
}

/* Verify view's signer over input: content, the content OCTET STRING or, when
 * digest is set, an external digest. */
static TC_X509_signature_result verify_signer(const message_view* view,
                                              const TC_X509_public_key* key, TC_bytes input,
                                              int digest, TC_CMS_content_encoding encoding,
                                              size_t work)
{
  uint8_t signature[128];
  const TC_CMS_signature_workspace workspace = {fixture.parser.frames, signature, sizeof signature};
  const TC_CMS_signer_verify_request request = {
      &view->signer,       view->data.content_type, policy,   key,
      &fixture.signatures, &fixture.limits,         {NULL, 0}};
  return digest ? TC_CMS_signer_verify_digest(&request, input, &workspace, &work)
                : TC_CMS_signer_verify_content(&request, input, encoding, &workspace, &work);
}

TC_TEST(cms_signers)
{
  const TC_bytes raw = {content, sizeof content};
  static const uint8_t other_content[] = {'a', 'b', 'd', '\n'};
  const TC_bytes changed = {other_content, sizeof other_content};
  for (size_t i = 0; i < CASE_COUNT; ++i) {
    const algorithm_case* item = &cases[i];
    setup();
    message_view view = read_message(item, item->attributes);
    const TC_X509_public_key* key = &view.certificate.public_key;
    if (!item->enabled) {
      munit_assert_int(verify_signer(&view, key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
                       TC_X509_SIGNATURE_UNSUPPORTED);
      continue;
    }
    const TC_X509_public_key wrong = other_key(item);
    /* attributes selects a SignerInfo with signed attributes or without. */
    for (unsigned attributes = item->direct.length ? 0 : 1; attributes < 2; ++attributes) {
      view = read_message(item, attributes ? item->attributes : item->direct);
      key = &view.certificate.public_key;
      munit_assert_int(verify_signer(&view, key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
                       TC_X509_SIGNATURE_VALID);
      munit_assert_int(
          verify_signer(&view, key, view.data.content, 0, TC_CMS_CONTENT_BER_OCTETS, WORK), ==,
          TC_X509_SIGNATURE_VALID);
      munit_assert_int(verify_signer(&view, key, changed, 0, TC_CMS_CONTENT_RAW, WORK), ==,
                       TC_X509_SIGNATURE_INVALID);
      munit_assert_int(verify_signer(&view, &wrong, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
                       TC_X509_SIGNATURE_INVALID);
      munit_assert_int(verify_signer(&view, key, raw, 0, TC_CMS_CONTENT_RAW, 500), ==,
                       TC_X509_SIGNATURE_LIMIT);
      message_view damaged = view;
      munit_assert_size(view.signer.signature.length, <=, sizeof copy);
      memcpy(copy, view.signer.signature.data, view.signer.signature.length);
      copy[view.signer.signature.length - 1] ^= 1;
      damaged.signer.signature.data = copy;
      munit_assert_int(verify_signer(&damaged, key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
                       TC_X509_SIGNATURE_INVALID);
    }
    /* RFC 6211 section 3: the protected digestAlgorithm is the SignerInfo one. */
    if (item->protected_attributes.length) {
      view = read_message(item, item->protected_attributes);
      munit_assert_int(
          verify_signer(&view, &view.certificate.public_key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
          TC_X509_SIGNATURE_VALID);
      view = read_message(item, item->protected_other);
      munit_assert_int(
          verify_signer(&view, &view.certificate.public_key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
          TC_X509_SIGNATURE_INVALID);
    }
    /* A digest carries the message only through signed attributes. */
    TC_hash_algorithm listed;
    uint8_t digest[64];
    size_t work = WORK;
    view = read_message(item, item->attributes);
    key = &view.certificate.public_key;
    munit_assert_int(TC_CMS_digest_algorithms_check(&view.data, &view.signer.digest_algorithm,
                                                    &fixture.limits, fixture.parser.frames, &work,
                                                    &listed),
                     ==, item->sha512_digest ? TC_TLV_OK : TC_TLV_UNSUPPORTED);
    if (item->sha512_digest) {
      munit_assert_int(TC_SHA512_digest((TC_bytes){content, sizeof content}, digest), ==, TC_OK);
      munit_assert_int(
          verify_signer(&view, key, (TC_bytes){digest, 64}, 1, TC_CMS_CONTENT_RAW, WORK), ==,
          TC_X509_SIGNATURE_VALID);
    }
    if (item->direct.length) {
      view = read_message(item, item->direct);
      memset(digest, 0, sizeof digest);
      munit_assert_int(verify_signer(&view, &view.certificate.public_key, (TC_bytes){digest, 64}, 1,
                                     TC_CMS_CONTENT_RAW, WORK),
                       ==, TC_X509_SIGNATURE_UNSUPPORTED);
      /* Constructed content has no single span for the message. */
      view = read_message(item, item->constructed);
      munit_assert_int(verify_signer(&view, &view.certificate.public_key, view.data.content, 0,
                                     TC_CMS_CONTENT_BER_OCTETS, WORK),
                       ==, TC_X509_SIGNATURE_UNSUPPORTED);
    }
    const TC_bytes rejected[] = {item->parameters, item->wrong_digest};
    for (size_t j = 0; j < 2; ++j) {
      if (!rejected[j].length)
        continue;
      view = read_message(item, rejected[j]);
      munit_assert_int(
          verify_signer(&view, &view.certificate.public_key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
          TC_X509_SIGNATURE_INVALID);
    }
  }
  return MUNIT_OK;
}

static const uint8_t data_oid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1};

/* Build the signer's path for encoded under item's anchor. */
static TC_X509_path_status cms_path_status(const algorithm_case* item, TC_bytes encoded,
                                           const TC_bytes* parts, size_t count)
{
  setup();
  static ocsp_revocation trust;
  ocsp_revocation_init(&trust, &fixture, item->ca, &item->ca, 1, NULL, 0, evaluated_at);
  TC_CMS_path_options options = {0};
  options.path = trust.signer;
  options.max_candidates = 4;
  options.max_candidate_bytes = 4 * OCSP_FILE_CAPACITY;
  options.verification = policy;
  TC_bytes indexed[4];
  uint8_t signature[128], signed_digest[TC_CMS_SIGNED_DIGEST_BYTES];
  const TC_CMS_path_workspace workspace = {
      fixture.workspace, trust.search,     indexed,       4,
      signature,         sizeof signature, signed_digest, sizeof signed_digest};
  const TC_CMS_validation_request request = {encoded, 0,     {data_oid, sizeof data_oid},
                                             parts,   count, {NULL, 0}};
  TC_X509_search_report report;
  size_t work = WORK;
  return TC_CMS_signed_data_path_build(&request, &trust.source, &options, &workspace, &work,
                                       &report);
}

/* The hash selections of a build bound the CMS digests it accepts. Ed448 pairs
 * SHAKE256 and Ed25519 with SHA-512. The SignerInfo names that digest with and
 * without signed attributes (RFC 8419 sections 3.1 and 3.2). */
TC_TEST(cms_hash_selection)
{
  const TC_bytes raw = {content, sizeof content};
  int checked = 0;
  setup();
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const algorithm_case* item = &cases[i];
    const unsigned bit = !strcmp(item->name, "Ed448")     ? 64u
                         : !strcmp(item->name, "Ed25519") ? 16u
                                                          : 0;
    if (!item->enabled || !bit)
      continue;
    const int selected = TC_CMS_VERIFY_CONTENT_HASH_ALGORITHMS == TC_CMS_VERIFY_ALL_HASHES ||
                         (TC_CMS_VERIFY_CONTENT_HASH_ALGORITHMS & bit) != 0;
    munit_logf(MUNIT_LOG_DEBUG, "%s, selected %d", item->name, selected);
    ++checked;
    message_view view = read_message(item, item->attributes);
    munit_assert_int(
        verify_signer(&view, &view.certificate.public_key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
        selected ? TC_X509_SIGNATURE_VALID : TC_X509_SIGNATURE_UNSUPPORTED);
    munit_assert_int(cms_path_status(item, item->attributes, NULL, 0), ==,
                     selected ? TC_X509_PATH_VALID : TC_X509_PATH_UNSUPPORTED);
    view = read_message(item, item->direct);
    munit_assert_int(
        verify_signer(&view, &view.certificate.public_key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
        selected ? TC_X509_SIGNATURE_VALID : TC_X509_SIGNATURE_UNSUPPORTED);
  }
  munit_assert_int(checked, ==, TC_ENABLE_ED25519 + TC_ENABLE_ED448);
  return MUNIT_OK;
}

static TC_X509_signature_result accept_message(void* context, const TC_bytes* message, size_t parts,
                                               const TC_DER_algorithm* algorithm,
                                               TC_bytes signature, const TC_X509_public_key* key,
                                               size_t* work)
{
  (void)context, (void)message, (void)parts, (void)signature, (void)algorithm, (void)key,
      (void)work;
  return TC_X509_SIGNATURE_VALID;
}

/* The SignerInfo checks come before the provider: one that accepts everything
 * still sees no signer with parameters or a key of another type. */
TC_TEST(cms_signer_checks)
{
  const algorithm_case* item = &cases[2];
  if (!item->enabled)
    return MUNIT_OK;
  setup();
  fixture.signatures.verify = accept_message;
  const TC_bytes raw = {content, sizeof content};
  message_view view = read_message(item, item->attributes);
  TC_X509_public_key key = view.certificate.public_key;
  munit_assert_int(verify_signer(&view, &key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
                   TC_X509_SIGNATURE_VALID);
  const TC_key_type others[] = {TC_KEY_RSA, TC_KEY_EC, TC_KEY_ML_DSA_65};
  for (size_t j = 0; j < sizeof others / sizeof *others; ++j) {
    key.type = others[j];
    munit_assert_int(verify_signer(&view, &key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
                     TC_X509_SIGNATURE_INVALID);
  }
  view = read_message(item, item->parameters);
  munit_assert_int(
      verify_signer(&view, &view.certificate.public_key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
      TC_X509_SIGNATURE_INVALID);
  return MUNIT_OK;
}

/* RFC 9882 section 3.3 for ML-DSA and RFC 8419 section 3.2 for EdDSA. */
TC_TEST(cms_digests)
{
  const TC_bytes raw = {content, sizeof content};
  algorithm_case item = cases[2];
  item.ca = (TC_bytes){mldsa44_digest_ca, sizeof mldsa44_digest_ca};
  item.leaf = (TC_bytes){mldsa44_digest_leaf, sizeof mldsa44_digest_leaf};
  const struct {
    TC_bytes encoded;
    TC_X509_signature_result signer;
    TC_X509_path_status path;
  } runs[] = {
      /* Without signed attributes the digestAlgorithm has no meaning. */
      {SPAN(mldsa44_digest_cms_direct_sha1), TC_X509_SIGNATURE_VALID, TC_X509_PATH_VALID},
      {SPAN(mldsa44_digest_cms_direct_sha256), TC_X509_SIGNATURE_VALID, TC_X509_PATH_VALID},
      {SPAN(mldsa44_digest_cms_direct_sha3), TC_X509_SIGNATURE_VALID, TC_X509_PATH_VALID},
      /* id-shake256 takes absent parameters, and id-shake256-len is Ed448's. */
      {SPAN(mldsa44_digest_cms_shake), TC_X509_SIGNATURE_VALID, TC_X509_PATH_VALID},
      {SPAN(mldsa44_digest_cms_shake_parameters), TC_X509_SIGNATURE_INVALID, TC_X509_PATH_INVALID},
      {SPAN(mldsa44_digest_cms_shake_length), TC_X509_SIGNATURE_INVALID, TC_X509_PATH_INVALID}};
  for (size_t i = 0; i < sizeof runs / sizeof *runs; ++i) {
    setup();
    const message_view view = read_message(&item, runs[i].encoded);
    munit_assert_int(
        verify_signer(&view, &view.certificate.public_key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
        item.enabled ? runs[i].signer : TC_X509_SIGNATURE_UNSUPPORTED);
    /* Without ML-DSA the SHA-1 rule rejects the first run before its algorithm. */
    const TC_X509_path_status disabled = i ? TC_X509_PATH_UNSUPPORTED : TC_X509_PATH_INVALID;
    munit_assert_int(cms_path_status(&item, runs[i].encoded, NULL, 0), ==,
                     item.enabled ? runs[i].path : disabled);
  }
  /* The identifier itself rejects id-shake256 with parameters (RFC 8702). */
  if (item.enabled) {
    setup();
    const message_view view =
        read_message(&item, (TC_bytes){mldsa44_digest_cms_shake_parameters,
                                       sizeof mldsa44_digest_cms_shake_parameters});
    TC_hash_algorithm listed;
    size_t work = WORK;
    munit_assert_int(TC_CMS_digest_algorithms_check(&view.data, &view.signer.digest_algorithm,
                                                    &fixture.limits, fixture.parser.frames, &work,
                                                    &listed),
                     ==, TC_TLV_INVALID);
  }
  /* RFC 8419 keeps the digestAlgorithm of an EdDSA signer without signed
   * attributes. The signature covers the content alone, so only the two
   * digestAlgorithm fields change here. */
  const algorithm_case* ed25519 = &cases[0];
  if (ed25519->enabled) {
    setup();
    static uint8_t renamed[2048];
    static const uint8_t sha512[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3};
    unsigned changed = 0;
    munit_assert_size(ed25519->direct.length, <=, sizeof renamed);
    memcpy(renamed, ed25519->direct.data, ed25519->direct.length);
    for (size_t i = 0; i + sizeof sha512 <= ed25519->direct.length; ++i)
      if (!memcmp(renamed + i, sha512, sizeof sha512)) {
        renamed[i + sizeof sha512 - 1] = 1; /* id-sha256 */
        ++changed;
      }
    munit_assert_uint(changed, ==, 2);
    const message_view view = read_message(ed25519, (TC_bytes){renamed, ed25519->direct.length});
    munit_assert_int(
        verify_signer(&view, &view.certificate.public_key, raw, 0, TC_CMS_CONTENT_RAW, WORK), ==,
        TC_X509_SIGNATURE_INVALID);
  }
  return MUNIT_OK;
}

TC_TEST(cms_paths)
{
  const TC_bytes detached[] = {{content, 2}, {content + 2, sizeof content - 2}};
  const TC_bytes short_content[] = {{content, 2}};
  for (size_t i = 0; i < CASE_COUNT; ++i) {
    const algorithm_case* item = &cases[i];
    const struct {
      TC_bytes encoded;
      const TC_bytes* parts;
      size_t count;
      TC_X509_path_status expected;
    } runs[] = {{item->attributes, NULL, 0, TC_X509_PATH_VALID},
                {item->direct, NULL, 0, TC_X509_PATH_VALID},
                {item->detached, detached, 2, TC_X509_PATH_VALID},
                {item->detached, short_content, 1, TC_X509_PATH_INVALID},
                {item->constructed, NULL, 0, TC_X509_PATH_UNSUPPORTED}};
    for (size_t j = 0; j < sizeof runs / sizeof *runs; ++j) {
      if (!runs[j].encoded.length)
        continue;
      munit_assert_int(cms_path_status(item, runs[j].encoded, runs[j].parts, runs[j].count), ==,
                       item->enabled ? runs[j].expected : TC_X509_PATH_UNSUPPORTED);
    }
  }
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/certificates", certificates, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/rfc8410", rfc_example, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/rfc9881", rfc9881_examples, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/crl", crl, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/ocsp", ocsp, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/cms-signers", cms_signers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/cms-hash-selection", cms_hash_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/mldsa-disabled-sets", mldsa_disabled_sets, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/mldsa-encodings", mldsa_encodings, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/cms-signer-checks", cms_signer_checks, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/cms-paths", cms_paths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/cms-digests", cms_digests, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/x509/message-signatures", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
