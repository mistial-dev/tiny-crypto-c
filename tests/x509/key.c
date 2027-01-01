/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/x509.h>
#include <tiny_crypto/key_challenge.h>
#include "../../src/pki_hash_internal.h"
#include "../../src/pki_key_internal.h"
#include "../../src/pki_signature_internal.h"
#include <stdio.h>
#include <string.h>

#include "munit.h"
#include "test_util.h"

static TC_status fixed_random(void* context, uint8_t* output, size_t length)
{
  const int fail = *(const int*)context;
  memset(output, 0x5a, length);
  return fail ? TC_ERROR : TC_OK;
}

static TC_X509_signature_result proof_result(void* context, TC_bytes digest,
                                             const TC_signature_algorithm* algorithm,
                                             TC_bytes signature, const TC_X509_public_key* key,
                                             size_t* work)
{
  (void)digest;
  (void)algorithm;
  (void)signature;
  (void)key;
  if (!*work)
    return TC_X509_SIGNATURE_LIMIT;
  --*work;
  return *(const TC_X509_signature_result*)context;
}

TC_TEST(key_challenge)
{
  uint8_t oid = 1, point = 4, proof = 1;
  TC_X509_public_key key = {0};
  key.type = TC_KEY_EC;
  key.curve = TC_EC_P256;
  key.bits = 256;
  key.algorithm.oid = (TC_bytes){&oid, 1};
  key.key = (TC_bytes){&point, 1};
  const TC_key_challenge_options options = {
      {TC_SIGNATURE_ECDSA, TC_HASH_SHA256, TC_HASH_UNKNOWN, 0}};
  TC_key_challenge_workspace workspace, saved;
  TC_bytes challenge = {(const uint8_t*)1, 7}, unchanged = challenge;
  TC_work_budget work = {31};
  int fail = 0;
  memset(&workspace, 0xa5, sizeof workspace);
  saved = workspace;
  munit_assert_int(TC_key_challenge_prepare(&key, &options, (TC_random_source){fixed_random, &fail},
                                            &workspace, &work, &challenge),
                   ==, TC_KEY_CHALLENGE_LIMIT);
  munit_assert_uint(work.remaining, ==, 31);
  munit_assert_memory_equal(sizeof workspace, &workspace, &saved);
  munit_assert_memory_equal(sizeof challenge, &challenge, &unchanged);

  work.remaining = 32;
  munit_assert_int(TC_key_challenge_prepare(&key, &options, (TC_random_source){fixed_random, &fail},
                                            &workspace, &work, &challenge),
                   ==, TC_KEY_CHALLENGE_OK);
  munit_assert_uint(work.remaining, ==, 0);
  munit_assert_ptr_equal(challenge.data, workspace.digest);
  munit_assert_size(challenge.length, ==, 32);
  TC_X509_signature_result proof_outcome = TC_X509_SIGNATURE_VALID;
  const TC_X509_signature_provider provider = {NULL, &proof_outcome, proof_result};
  work.remaining = 100;
  munit_assert_int(
      TC_key_challenge_verify(&key, (TC_bytes){&proof, 1}, &provider, &workspace, &work), ==,
      TC_KEY_CHALLENGE_OK);
  munit_assert_uint(work.remaining, <, 100);

  work.remaining = 32;
  munit_assert_int(TC_key_challenge_prepare(&key, &options, (TC_random_source){fixed_random, &fail},
                                            &workspace, &work, &challenge),
                   ==, TC_KEY_CHALLENGE_OK);
  proof_outcome = TC_X509_SIGNATURE_INVALID;
  work.remaining = 100;
  munit_assert_int(
      TC_key_challenge_verify(&key, (TC_bytes){&proof, 1}, &provider, &workspace, &work), ==,
      TC_KEY_CHALLENGE_INVALID);
  munit_assert_uint(work.remaining, <, 100);

  work.remaining = 32;
  munit_assert_int(TC_key_challenge_prepare(&key, &options, (TC_random_source){fixed_random, &fail},
                                            &workspace, &work, &challenge),
                   ==, TC_KEY_CHALLENGE_OK);
  work.remaining = 0;
  munit_assert_int(
      TC_key_challenge_verify(&key, (TC_bytes){&proof, 1}, &provider, &workspace, &work), ==,
      TC_KEY_CHALLENGE_LIMIT);

  fail = 1;
  challenge = unchanged;
  work.remaining = 32;
  munit_assert_int(TC_key_challenge_prepare(&key, &options, (TC_random_source){fixed_random, &fail},
                                            &workspace, &work, &challenge),
                   ==, TC_KEY_CHALLENGE_ERROR);
  munit_assert_uint(work.remaining, ==, 0);
  const uint8_t zero[sizeof workspace] = {0};
  munit_assert_memory_equal(sizeof workspace, &workspace, zero);
  munit_assert_memory_equal(sizeof challenge, &challenge, &unchanged);
  return MUNIT_OK;
}

static TC_status counting_random(void* context, uint8_t* output, size_t length)
{
  ++*(size_t*)context;
  memset(output, 0x5a, length);
  return TC_OK;
}

static TC_X509_public_key challenge_ec_key(TC_EC_curve curve, const uint8_t* oid,
                                           const uint8_t* point)
{
  TC_X509_public_key key = {0};
  key.type = TC_KEY_EC;
  key.curve = curve;
  key.bits = curve == TC_EC_UNKNOWN ? 0 : 256;
  key.algorithm.oid = (TC_bytes){oid, 1};
  key.key = (TC_bytes){point, 1};
  return key;
}

/* A curve the X.509 decoder did not identify fails before RNG use and leaves
 * workspace, output and work unchanged. */
TC_TEST(key_challenge_unknown_curve)
{
  const uint8_t oid = 1, point = 4;
  const TC_X509_public_key key = challenge_ec_key(TC_EC_UNKNOWN, &oid, &point);
  const TC_key_challenge_options options = {
      {TC_SIGNATURE_ECDSA, TC_HASH_SHA256, TC_HASH_UNKNOWN, 0}};
  TC_key_challenge_workspace workspace, saved;
  TC_bytes challenge = {(const uint8_t*)1, 7};
  const TC_bytes unchanged = challenge;
  TC_work_budget work = {1000};
  size_t calls = 0;
  memset(&workspace, 0xa5, sizeof workspace);
  saved = workspace;
  munit_assert_int(TC_key_challenge_prepare(&key, &options,
                                            (TC_random_source){counting_random, &calls}, &workspace,
                                            &work, &challenge),
                   ==, TC_KEY_CHALLENGE_UNSUPPORTED);
  munit_assert_size(calls, ==, 0);
  munit_assert_uint(work.remaining, ==, 1000);
  munit_assert_memory_equal(sizeof workspace, &workspace, &saved);
  munit_assert_memory_equal(sizeof challenge, &challenge, &unchanged);
  return MUNIT_OK;
}

/* Missing pointers and overlapping storage are caller errors. They return
 * ARGUMENT before RNG use and leave every output unchanged. */
TC_TEST(key_challenge_argument)
{
  const uint8_t oid = 1, point = 4, proof = 1;
  const TC_X509_public_key key = challenge_ec_key(TC_EC_P256, &oid, &point);
  const TC_key_challenge_options options = {
      {TC_SIGNATURE_ECDSA, TC_HASH_SHA256, TC_HASH_UNKNOWN, 0}};
  TC_key_challenge_workspace workspace, saved;
  TC_bytes challenge = {(const uint8_t*)1, 7};
  const TC_bytes unchanged = challenge;
  TC_work_budget work = {1000};
  size_t calls = 0;
  const TC_random_source random = {counting_random, &calls};
  memset(&workspace, 0xa5, sizeof workspace);
  saved = workspace;
  munit_assert_int(TC_key_challenge_prepare(NULL, &options, random, &workspace, &work, &challenge),
                   ==, TC_KEY_CHALLENGE_ARGUMENT);
  munit_assert_int(TC_key_challenge_prepare(&key, NULL, random, &workspace, &work, &challenge), ==,
                   TC_KEY_CHALLENGE_ARGUMENT);
  munit_assert_int(TC_key_challenge_prepare(&key, &options, (TC_random_source){NULL, &calls},
                                            &workspace, &work, &challenge),
                   ==, TC_KEY_CHALLENGE_ARGUMENT);
  munit_assert_int(TC_key_challenge_prepare(&key, &options, random, &workspace, NULL, &challenge),
                   ==, TC_KEY_CHALLENGE_ARGUMENT);
  munit_assert_int(TC_key_challenge_prepare(&key, &options, random, &workspace, &work, NULL), ==,
                   TC_KEY_CHALLENGE_ARGUMENT);
  /* The random context shares the workspace. */
  munit_assert_int(TC_key_challenge_prepare(&key, &options,
                                            (TC_random_source){counting_random, workspace.digest},
                                            &workspace, &work, &challenge),
                   ==, TC_KEY_CHALLENGE_ARGUMENT);
  /* The random context shares the work budget, which prepare writes. */
  munit_assert_int(TC_key_challenge_prepare(&key, &options,
                                            (TC_random_source){counting_random, &work}, &workspace,
                                            &work, &challenge),
                   ==, TC_KEY_CHALLENGE_ARGUMENT);
  munit_assert_size(calls, ==, 0);
  munit_assert_uint(work.remaining, ==, 1000);
  munit_assert_memory_equal(sizeof workspace, &workspace, &saved);
  munit_assert_memory_equal(sizeof challenge, &challenge, &unchanged);
  munit_assert_int(TC_key_challenge_prepare(&key, &options, random, NULL, &work, &challenge), ==,
                   TC_KEY_CHALLENGE_ARGUMENT);
  munit_assert_memory_equal(sizeof challenge, &challenge, &unchanged);

  /* Verify without an active challenge is misuse and leaves the workspace
   * unchanged. */
  TC_X509_signature_result proof_outcome = TC_X509_SIGNATURE_VALID;
  const TC_X509_signature_provider provider = {NULL, &proof_outcome, proof_result};
  const TC_bytes signature = {&proof, 1};
  const uint8_t zero[sizeof workspace] = {0};
  munit_assert_int(TC_key_challenge_verify(&key, signature, &provider, &workspace, &work), ==,
                   TC_KEY_CHALLENGE_ARGUMENT);
  munit_assert_memory_equal(sizeof workspace, &workspace, &saved);
  munit_assert_int(TC_key_challenge_verify(&key, signature, &provider, NULL, &work), ==,
                   TC_KEY_CHALLENGE_ARGUMENT);
  munit_assert_uint(work.remaining, ==, 1000);

  /* An argument error on an active challenge ends it without charging work. */
  for (int misuse = 0; misuse < 6; ++misuse) {
    munit_assert_int(
        TC_key_challenge_prepare(&key, &options, random, &workspace, &work, &challenge), ==,
        TC_KEY_CHALLENGE_OK);
    work.remaining = 1000;
    const TC_X509_public_key* used_key = misuse == 0 ? NULL : &key;
    const TC_X509_signature_provider* used_provider = misuse == 1 ? NULL : &provider;
    TC_work_budget* used_work = misuse == 2 ? NULL : &work;
    TC_bytes used_signature = signature;
    if (misuse == 3)
      used_signature = (TC_bytes){NULL, 1};
    else if (misuse == 4)
      used_signature = (TC_bytes){&proof, 0};
    else if (misuse == 5)
      used_signature = (TC_bytes){workspace.challenge, 1};
    munit_assert_int(
        TC_key_challenge_verify(used_key, used_signature, used_provider, &workspace, used_work), ==,
        TC_KEY_CHALLENGE_ARGUMENT);
    munit_assert_memory_equal(sizeof workspace, &workspace, zero);
    munit_assert_uint(work.remaining, ==, 1000);
  }
  return MUNIT_OK;
}

TC_TEST(test_key_encodings)
{
  uint8_t rsa[] = {0x30, 27, 0x30, 13, 6, 9,    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1,
                   5,    0,  3,    10, 0, 0x30, 7,    2,    2,    0x0c, 0xa1, 2,    1, 17};
  uint8_t ec[91] = {0x30, 89,   0x30, 19,   6,    7,    0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6,
                    8,    0x2a, 0x86, 0x48, 0xce, 0x3d, 3,    1,    7,    3,    66,   0, 4};
  uint8_t ed25519[44] = {0x30, 42, 0x30, 5, 6, 3, 0x2b, 0x65, 112, 3, 33, 0};
  TC_X509_public_key key, saved;
  size_t i;
  munit_assert(TC_X509_subject_public_key((TC_bytes){rsa, sizeof rsa}, &key) == TC_TLV_OK);
  munit_assert(key.type == TC_KEY_RSA && key.bits == 12 && key.modulus.length == 2);
  munit_assert(key.exponent.length == 1 && key.exponent.data[0] == 17);
  saved = key;
  for (i = 0; i < sizeof rsa; ++i) {
    munit_assert(TC_X509_subject_public_key((TC_bytes){rsa, i}, &key) == TC_TLV_INVALID);
    munit_assert(memcmp(&key, &saved, sizeof key) == 0);
  }
  rsa[25] = 0xa0;
  munit_assert(TC_X509_subject_public_key((TC_bytes){rsa, sizeof rsa}, &key) == TC_TLV_INVALID);
  rsa[25] = 0xa1;
  rsa[28] = 2;
  munit_assert(TC_X509_subject_public_key((TC_bytes){rsa, sizeof rsa}, &key) == TC_TLV_INVALID);
  rsa[28] = 1;
  munit_assert(TC_X509_subject_public_key((TC_bytes){rsa, sizeof rsa}, &key) == TC_TLV_INVALID);
  rsa[28] = 17;
  rsa[15] = 4;
  munit_assert(TC_X509_subject_public_key((TC_bytes){rsa, sizeof rsa}, &key) == TC_TLV_INVALID);
  munit_assert(memcmp(&key, &saved, sizeof key) == 0);
  memset(ec + 27, 1, 64);
  munit_assert(TC_X509_subject_public_key((TC_bytes){ec, sizeof ec}, &key) == TC_TLV_OK);
  munit_assert(key.type == TC_KEY_EC && key.bits == 256 && key.curve == TC_EC_P256);
  ec[26] = 6;
  munit_assert(TC_X509_subject_public_key((TC_bytes){ec, sizeof ec}, &key) == TC_TLV_INVALID);
  ec[26] = 2;
  munit_assert(TC_X509_subject_public_key((TC_bytes){ec, sizeof ec}, &key) == TC_TLV_INVALID);
  ec[1] = 57;
  ec[24] = 34;
  munit_assert(TC_X509_subject_public_key((TC_bytes){ec, 59}, &key) == TC_TLV_OK);
  munit_assert(key.bits == 256 && key.key.length == 33);
  /* secp192r1 is 1.2.840.10045.3.1.1 (RFC 5480 section 2.1.1.1). */
  {
    uint8_t p192[75] = {0x30, 73,   0x30, 19,   6,    7,    0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6,
                        8,    0x2a, 0x86, 0x48, 0xce, 0x3d, 3,    1,    1,    3,    50,   0, 4};
    memset(p192 + 27, 1, 48);
    munit_assert(TC_X509_subject_public_key((TC_bytes){p192, sizeof p192}, &key) == TC_TLV_OK);
    munit_assert(key.type == TC_KEY_EC && key.bits == 192 && key.curve == TC_EC_P192);
    munit_assert_size(key.key.length, ==, 49);
    p192[1] = 72;
    p192[24] = 49;
    munit_assert(TC_X509_subject_public_key((TC_bytes){p192, 74}, &key) == TC_TLV_INVALID);
  }
  munit_assert(TC_X509_subject_public_key((TC_bytes){ed25519, sizeof ed25519}, &key) == TC_TLV_OK);
  munit_assert(key.type == TC_KEY_ED25519 && key.bits == 255);
  ed25519[11] = 1;
  munit_assert(TC_X509_subject_public_key((TC_bytes){ed25519, sizeof ed25519}, &key) ==
               TC_TLV_INVALID);
  munit_assert(TC_X509_subject_public_key((TC_bytes){NULL, 1}, &key) == TC_TLV_ARGUMENT);
  return MUNIT_OK;
}

/* A DSA key is identified, with the size of p (RFC 3279 section 2.3.2). */
TC_TEST(dsa_key)
{
  /* id-dsa with p = 0x0ca1, q = 11, g = 4 and y = 17. */
  static const uint8_t dsa[] = {0x30, 29, 0x30, 21, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x38,
                                4,    1,  0x30, 10, 2, 2, 0x0c, 0xa1, 2,    1,    11,
                                2,    1,  4,    3,  4, 0, 2,    1,    17};
  TC_X509_public_key key;
  munit_assert_int(TC_X509_subject_public_key((TC_bytes){dsa, sizeof dsa}, &key), ==, TC_TLV_OK);
  munit_assert_int(key.type, ==, TC_KEY_DSA);
  munit_assert_uint(key.bits, ==, 12);
  return MUNIT_OK;
}

TC_TEST(rsa_algorithm)
{
  uint8_t oid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1};
  const uint8_t null[] = {5, 0}, defaults[] = {0x30, 0};
  TC_DER_algorithm algorithm = {{oid, sizeof oid}, {null, sizeof null}};
  TC_key_type type = TC_KEY_UNKNOWN;
  munit_assert_int(tc_pki_rsa_key_algorithm(&algorithm, &type), ==, TC_TLV_OK);
  munit_assert_int(type, ==, TC_KEY_RSA);
  algorithm.parameters = (TC_bytes){NULL, 0};
  munit_assert_int(tc_pki_rsa_key_algorithm(&algorithm, &type), ==, TC_TLV_INVALID);
  munit_assert_int(type, ==, TC_KEY_RSA);
  oid[8] = 10;
  munit_assert_int(tc_pki_rsa_key_algorithm(&algorithm, &type), ==, TC_TLV_OK);
  munit_assert_int(type, ==, TC_KEY_RSA_PSS);
  algorithm.parameters = (TC_bytes){null, sizeof null};
  munit_assert_int(tc_pki_rsa_key_algorithm(&algorithm, &type), ==, TC_TLV_INVALID);
  munit_assert_int(type, ==, TC_KEY_RSA_PSS);
  algorithm.parameters = (TC_bytes){defaults, sizeof defaults};
  munit_assert_int(tc_pki_rsa_key_algorithm(&algorithm, &type), ==, TC_TLV_OK);
  munit_assert_int(type, ==, TC_KEY_RSA_PSS);
  oid[8] = 99;
  munit_assert_int(tc_pki_rsa_key_algorithm(&algorithm, &type), ==, TC_TLV_OK);
  munit_assert_int(type, ==, TC_KEY_UNKNOWN);
  munit_assert_int(tc_pki_rsa_key_algorithm(NULL, &type), ==, TC_TLV_ARGUMENT);
  munit_assert_int(tc_pki_rsa_key_algorithm(&algorithm, NULL), ==, TC_TLV_ARGUMENT);
  return MUNIT_OK;
}

TC_TEST(pss_parameters)
{
  static const uint8_t defaults[] = {0x30, 0};
  uint8_t encoded[] = {0x30, 52,   0xa0, 15,   0x30, 13,   6,    9,    0x60, 0x86, 0x48,
                       1,    0x65, 3,    4,    2,    1,    5,    0,    0xa1, 28,   0x30,
                       26,   6,    9,    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1,    1,
                       8,    0x30, 13,   6,    9,    0x60, 0x86, 0x48, 1,    0x65, 3,
                       4,    2,    2,    5,    0,    0xa2, 3,    2,    1,    32};
  tc_pki_pss_parameters parsed, saved;
  TC_hash_algorithm hash = TC_HASH_UNKNOWN;
  munit_assert_int(tc_pki_pss_read((TC_bytes){defaults, sizeof defaults}, &parsed), ==, TC_TLV_OK);
  munit_assert_int(tc_pki_hash_algorithm(&parsed.hash, &hash), ==, TC_TLV_OK);
  munit_assert_int(hash, ==, TC_HASH_SHA1);
  munit_assert_int(tc_pki_hash_algorithm(&parsed.mgf_hash, &hash), ==, TC_TLV_OK);
  munit_assert_int(hash, ==, TC_HASH_SHA1);
  munit_assert_uint(parsed.salt_length.data[0], ==, 20);
  munit_assert_int(tc_pki_pss_read((TC_bytes){encoded, sizeof encoded}, &parsed), ==, TC_TLV_OK);
  munit_assert_int(tc_pki_hash_algorithm(&parsed.hash, &hash), ==, TC_TLV_OK);
  munit_assert_int(hash, ==, TC_HASH_SHA256);
  munit_assert_int(tc_pki_hash_algorithm(&parsed.mgf_hash, &hash), ==, TC_TLV_OK);
  munit_assert_int(hash, ==, TC_HASH_SHA384);
  munit_assert_ptr_equal(parsed.salt_length.data, encoded + sizeof encoded - 1);
  munit_assert_uint(parsed.salt_length.data[0], ==, 32);
  memset(&parsed, 0xa5, sizeof parsed);
  memcpy(&saved, &parsed, sizeof saved);
  for (size_t length = 0; length < sizeof encoded; ++length) {
    munit_assert_int(tc_pki_pss_read((TC_bytes){encoded, length}, &parsed), !=, TC_TLV_OK);
    munit_assert_memory_equal(sizeof parsed, &parsed, &saved);
  }
  encoded[sizeof encoded - 1] = 0xff;
  munit_assert_int(tc_pki_pss_read((TC_bytes){encoded, sizeof encoded}, &parsed), ==,
                   TC_TLV_INVALID);
  munit_assert_memory_equal(sizeof parsed, &parsed, &saved);
  munit_assert_int(tc_pki_pss_read((TC_bytes){defaults, sizeof defaults}, NULL), ==,
                   TC_TLV_ARGUMENT);
  return MUNIT_OK;
}

TC_TEST(signature_restrictions)
{
  uint8_t oid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10};
  static const uint8_t defaults[] = {0x30, 0};
  uint8_t salt[] = {0x30, 5, 0xa2, 3, 2, 1, 21};
  static const uint8_t sha256[] = {0x30, 17, 0xa0, 15, 0x30, 13, 6, 9, 0x60, 0x86,
                                   0x48, 1,  0x65, 3,  4,    2,  1, 5, 0};
  static const uint8_t ecdsa[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3};
  TC_DER_algorithm algorithm = {{oid, sizeof oid}, {salt, sizeof salt}};
  TC_X509_public_key key = {0};
  TC_signature_algorithm parsed, saved;
  key.type = TC_KEY_RSA_PSS;
  key.algorithm.parameters = (TC_bytes){defaults, sizeof defaults};
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_OK);
  munit_assert_int(parsed.scheme, ==, TC_SIGNATURE_RSA_PSS);
  munit_assert_uint(parsed.salt_length, ==, 21);
  salt[6] = 20;
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_OK);
  memset(&parsed, 0xa5, sizeof parsed);
  memcpy(&saved, &parsed, sizeof saved);
  salt[6] = 19;
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_INVALID);
  munit_assert_memory_equal(sizeof parsed, &parsed, &saved);
  salt[6] = 21;
  key.algorithm.parameters = (TC_bytes){sha256, sizeof sha256};
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_INVALID);
  munit_assert_memory_equal(sizeof parsed, &parsed, &saved);
  key.algorithm.parameters = (TC_bytes){NULL, 0};
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_OK);
  oid[8] = 11;
  algorithm.parameters = (TC_bytes){NULL, 0};
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_INVALID);
  key.type = TC_KEY_RSA;
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_OK);
  munit_assert_int(parsed.scheme, ==, TC_SIGNATURE_RSA_V15);
  munit_assert_int(parsed.hash, ==, TC_HASH_SHA256);
  key.type = TC_KEY_EC;
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_INVALID);
  algorithm.oid = (TC_bytes){ecdsa, sizeof ecdsa};
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_OK);
  munit_assert_int(parsed.scheme, ==, TC_SIGNATURE_ECDSA);
  munit_assert_int(parsed.hash, ==, TC_HASH_SHA384);
  algorithm.parameters = (TC_bytes){defaults, sizeof defaults};
  munit_assert_int(tc_pki_signature_resolve(&algorithm, &key, &parsed), ==, TC_TLV_INVALID);
  return MUNIT_OK;
}

TC_TEST(signature_oid_classification)
{
  static const struct {
    uint8_t oid[9];
    size_t length;
    tc_pki_signature_kind kind;
    TC_hash_algorithm hash;
  } cases[] = {
      {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 2},
       9,
       TC_PKI_SIGNATURE_BROKEN_DIGEST,
       TC_HASH_UNKNOWN},
      {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 5}, 9, TC_PKI_SIGNATURE_RSA_V15, TC_HASH_SHA1},
      {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 4},
       9,
       TC_PKI_SIGNATURE_BROKEN_DIGEST,
       TC_HASH_UNKNOWN},
      {{0x2b, 0x0e, 3, 2, 29}, 5, TC_PKI_SIGNATURE_UNKNOWN, TC_HASH_SHA1},
      {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10},
       9,
       TC_PKI_SIGNATURE_RSA_PSS,
       TC_HASH_UNKNOWN},
      {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 14}, 9, TC_PKI_SIGNATURE_RSA_V15, TC_HASH_SHA224},
      {{0x2a, 0x86, 0x48, 0xce, 0x38, 4, 3}, 7, TC_PKI_SIGNATURE_DSA, TC_HASH_SHA1},
      {{0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4}, 8, TC_PKI_SIGNATURE_ECDSA, TC_HASH_SHA512},
      {{0x2b, 0x65, 112}, 3, TC_PKI_SIGNATURE_ED25519, TC_HASH_UNKNOWN},
      {{0x2b, 0x65, 113}, 3, TC_PKI_SIGNATURE_ED448, TC_HASH_UNKNOWN}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    tc_pki_signature_oid_info info =
        tc_pki_signature_oid_classify((TC_bytes){cases[i].oid, cases[i].length});
    munit_assert_int(info.kind, ==, cases[i].kind);
    munit_assert_int(info.hash, ==, cases[i].hash);
    if (cases[i].kind != TC_PKI_SIGNATURE_RSA_PSS) {
      TC_DER_algorithm algorithm = {{cases[i].oid, cases[i].length}, {NULL, 0}};
      TC_signature_algorithm parsed;
      const int resolvable = cases[i].hash != TC_HASH_UNKNOWN &&
                             cases[i].kind != TC_PKI_SIGNATURE_DSA &&
                             cases[i].kind != TC_PKI_SIGNATURE_UNKNOWN;
      const TC_TLV_result expected = resolvable ? TC_TLV_OK : TC_TLV_UNSUPPORTED;
      munit_assert_int(tc_pki_signature_algorithm_read(&algorithm, TC_TLV_DER, NULL, NULL, &parsed),
                       ==, expected);
      if (expected == TC_TLV_OK)
        munit_assert_int(parsed.hash, ==, cases[i].hash);
    }
  }
  static const uint8_t unknown[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 17};
  tc_pki_signature_oid_info info =
      tc_pki_signature_oid_classify((TC_bytes){unknown, sizeof unknown});
  munit_assert_int(info.kind, ==, TC_PKI_SIGNATURE_UNKNOWN);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/key-challenge", key_challenge, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/key-challenge-unknown-curve", key_challenge_unknown_curve, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {"/key-challenge-argument", key_challenge_argument, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/dsa-key", dsa_key, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/rsa-algorithm", rsa_algorithm, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/signature-restrictions", signature_restrictions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/signature-oid-classification", signature_oid_classification, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {"/pss-parameters", pss_parameters, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/key-encodings", test_key_encodings, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/x509-key", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
