/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_TEST_X509_OPENSSL_FIXTURE_H_
#define TC_TEST_X509_OPENSSL_FIXTURE_H_
#include "munit.h"
#include <tiny_crypto/common.h>
#include <string.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/conf.h>
#include <openssl/err.h>

/* OpenSSL 4.1 deprecates ASN1_STRING_set and ASN1_STRING_length, and OpenSSL 3
 * lacks their replacements. These two helpers cover both. */
static inline void set_ia5_string(ASN1_IA5STRING* string, const char* text)
{
#if OPENSSL_VERSION_PREREQ(4, 1)
  munit_assert_int(ASN1_STRING_set1_string(string, text), ==, 1);
#else
  munit_assert_int(ASN1_STRING_set(string, text, (int)strlen(text)), ==, 1);
#endif
}

static inline size_t asn1_string_length(const ASN1_STRING* string)
{
#if OPENSSL_VERSION_PREREQ(4, 1)
  return ASN1_STRING_get_length(string);
#else
  return (size_t)ASN1_STRING_length(string);
#endif
}

static inline X509* make_certificate(EVP_PKEY* key, const char* common_name, const X509* issuer)
{
  X509* cert = X509_new();
  X509_NAME* name = X509_NAME_new();
  munit_assert_not_null(cert);
  munit_assert_not_null(name);
  munit_assert_int(X509_set_version(cert, 2), ==, 1);
  munit_assert_int(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1), ==, 1);
  munit_assert_int(ASN1_TIME_set_string_X509(X509_getm_notBefore(cert), "20240101000000Z"), ==, 1);
  munit_assert_int(ASN1_TIME_set_string_X509(X509_getm_notAfter(cert), "20280101000000Z"), ==, 1);
  munit_assert_int(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                              (const unsigned char*)common_name, -1, -1, 0),
                   ==, 1);
  munit_assert_int(X509_set_subject_name(cert, name), ==, 1);
  munit_assert_int(X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : name), ==,
                   1);
  X509_NAME_free(name);
  munit_assert_int(X509_set_pubkey(cert, key), ==, 1);
  return cert;
}

static inline void add_extension(X509* cert, int nid, const char* value)
{
  X509V3_CTX context;
  CONF* config = NCONF_new(NULL);
  X509_EXTENSION* extension;
  munit_assert_not_null(config);
  X509V3_set_ctx(&context, NULL, cert, NULL, NULL, 0);
  X509V3_set_nconf(&context, config);
  ERR_clear_error();
  extension = X509V3_EXT_nconf_nid(config, &context, nid, value);
  if (!extension)
    ERR_print_errors_fp(stderr);
  NCONF_free(config);
  munit_assert_not_null(extension);
  munit_assert_int(X509_add_ext(cert, extension, -1), ==, 1);
  X509_EXTENSION_free(extension);
}

/* SHA-1 of a public key's BIT STRING contents (RFC 5280 section 4.2.1.2
 * method 1), as OpenSSL's subjectKeyIdentifier "hash" computes it. */
static inline ASN1_OCTET_STRING* public_key_identifier(EVP_PKEY* key)
{
  X509_PUBKEY* spki = NULL;
  const unsigned char* bits;
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned length;
  int bits_length;
  ASN1_OCTET_STRING* identifier = ASN1_OCTET_STRING_new();
  munit_assert_not_null(identifier);
  munit_assert_int(X509_PUBKEY_set(&spki, key), ==, 1);
  munit_assert_int(X509_PUBKEY_get0_param(NULL, &bits, &bits_length, NULL, spki), ==, 1);
  munit_assert_int(EVP_Digest(bits, (size_t)bits_length, digest, &length, EVP_sha1(), NULL), ==, 1);
  munit_assert_int(ASN1_OCTET_STRING_set(identifier, digest, (int)length), ==, 1);
  X509_PUBKEY_free(spki);
  return identifier;
}

/* Add the key identifiers that RFC 5280 sections 4.2.1.1 and 4.2.1.2 require,
 * leaving any that the test set. Version 1 and 2 certificates have none, and
 * a self-signed certificate needs no authorityKeyIdentifier. */
static inline void add_key_identifiers(X509* cert, EVP_PKEY* signer)
{
  if (X509_get_version(cert) != 2)
    return;
  if (X509_get_ext_by_NID(cert, NID_subject_key_identifier, -1) < 0)
    add_extension(cert, NID_subject_key_identifier, "hash");
  if (EVP_PKEY_eq(X509_get0_pubkey(cert), signer) != 1 &&
      X509_get_ext_by_NID(cert, NID_authority_key_identifier, -1) < 0) {
    AUTHORITY_KEYID* authority = AUTHORITY_KEYID_new();
    munit_assert_not_null(authority);
    authority->keyid = public_key_identifier(signer);
    munit_assert_int(X509_add1_ext_i2d(cert, NID_authority_key_identifier, authority, 0, 0), ==, 1);
    AUTHORITY_KEYID_free(authority);
  }
}

/* Add missing key identifiers, sign and encode. */
static inline size_t encode_certificate(X509* cert, EVP_PKEY* key, const EVP_MD* digest,
                                        uint8_t* der, size_t capacity)
{
  unsigned char* output = der;
  int length;
  add_key_identifiers(cert, key);
  munit_assert_int(X509_sign(cert, key, digest), >, 0);
  length = i2d_X509(cert, NULL);
  munit_assert_int(length, >, 0);
  munit_assert_size((size_t)length, <=, capacity);
  munit_assert_int(i2d_X509(cert, &output), ==, length);
  return (size_t)length;
}
static inline void add_card_identifiers(X509* card, TC_bytes fascn, const char* uuid_urn)
{
  GENERAL_NAMES* names = sk_GENERAL_NAME_new_null();
  GENERAL_NAME* fascn_name = GENERAL_NAME_new();
  OTHERNAME* other = OTHERNAME_new();
  ASN1_OCTET_STRING* value = ASN1_OCTET_STRING_new();
  munit_assert_not_null(names);
  munit_assert_not_null(fascn_name);
  munit_assert_not_null(other);
  munit_assert_not_null(value);
  ASN1_OBJECT_free(other->type_id);
  other->type_id = OBJ_txt2obj("2.16.840.1.101.3.6.6", 1);
  munit_assert_not_null(other->type_id);
  munit_assert_int(ASN1_OCTET_STRING_set(value, fascn.data, (int)fascn.length), ==, 1);
  ASN1_TYPE_set(other->value, V_ASN1_OCTET_STRING, value);
  GENERAL_NAME_set0_value(fascn_name, GEN_OTHERNAME, other);
  munit_assert_int(sk_GENERAL_NAME_push(names, fascn_name), >, 0);
  if (uuid_urn) {
    GENERAL_NAME* uuid_name = GENERAL_NAME_new();
    ASN1_IA5STRING* uri = ASN1_IA5STRING_new();
    munit_assert_not_null(uuid_name);
    munit_assert_not_null(uri);
    set_ia5_string(uri, uuid_urn);
    GENERAL_NAME_set0_value(uuid_name, GEN_URI, uri);
    munit_assert_int(sk_GENERAL_NAME_push(names, uuid_name), >, 0);
  }
  munit_assert_int(X509_add1_ext_i2d(card, NID_subject_alt_name, names, 0, 0), ==, 1);
  GENERAL_NAMES_free(names);
}
#endif
