/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ec.h>
#include "munit.h"
#include "test_util.h"
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/core_names.h>
#include <string.h>

static TC_EC_result ecdsa_verify(TC_EC_curve curve, const uint8_t* public_key, size_t public_length,
                                 const uint8_t* digest, size_t digest_length,
                                 const uint8_t* signature, size_t signature_length,
                                 TC_ECDSA_workspace* workspace)
{
  TC_work_budget work = {UINT32_MAX};
  return TC_ECDSA_verify_digest(curve, (TC_bytes){public_key, public_length},
                                (TC_bytes){digest, digest_length},
                                (TC_bytes){signature, signature_length}, workspace, &work);
}

TC_TEST(verify)
{
  static const struct {
    const char* group;
    TC_EC_curve curve;
    size_t width;
  } curves[] = {
      {"prime192v1", TC_EC_P192, 24},
      {"prime256v1", TC_EC_P256, 32},
      {"secp384r1", TC_EC_P384, 48},
      {"secp521r1", TC_EC_P521, 66},
      {"brainpoolP256r1", TC_EC_BRAINPOOL_P256, 32},
      {"brainpoolP384r1", TC_EC_BRAINPOOL_P384, 48},
      {"brainpoolP512r1", TC_EC_BRAINPOOL_P512, 64},
  };
  static const size_t digest_lengths[] = {20, 32, 48, 64, 66, 80};
  TC_ECDSA_workspace workspace;
  uint8_t digest[80], encoded[144], signature[132], public_key[133];
  for (size_t c = 0; c < sizeof curves / sizeof curves[0]; ++c) {
    const size_t bytes = curves[c].width;
    EVP_PKEY* key = EVP_EC_gen(curves[c].group);
    size_t public_len = sizeof public_key;
    munit_assert_not_null(key);
    munit_assert_int(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, public_key,
                                                     sizeof public_key, &public_len),
                     ==, 1);
    for (size_t j = 0; j < sizeof digest_lengths / sizeof digest_lengths[0]; ++j) {
      size_t digest_len = digest_lengths[j];
      size_t encoded_len = sizeof encoded;
      const unsigned char* cursor = encoded;
      const BIGNUM *r, *s;
      ECDSA_SIG* parsed;
      EVP_PKEY_CTX* context = EVP_PKEY_CTX_new(key, NULL);
      memset(digest, (int)(j * 37), sizeof digest);
      munit_assert_not_null(context);
      munit_assert_int(EVP_PKEY_sign_init(context), ==, 1);
      munit_assert_int(EVP_PKEY_sign(context, encoded, &encoded_len, digest, digest_len), ==, 1);
      parsed = d2i_ECDSA_SIG(NULL, &cursor, (long)encoded_len);
      munit_assert_not_null(parsed);
      munit_assert_ptr_equal(cursor, encoded + encoded_len);
      ECDSA_SIG_get0(parsed, &r, &s);
      munit_assert_int(BN_bn2binpad(r, signature, (int)bytes), ==, (int)bytes);
      munit_assert_int(BN_bn2binpad(s, signature + bytes, (int)bytes), ==, (int)bytes);
      munit_assert_int(ecdsa_verify(curves[c].curve, public_key, public_len, digest, digest_len,
                                    signature, 2 * bytes, &workspace),
                       ==, TC_EC_OK);
      for (size_t k = 0; k < sizeof workspace; ++k)
        munit_assert_uint8(((uint8_t*)&workspace)[k], ==, 0);
      digest[0] ^= 1;
      munit_assert_int(ecdsa_verify(curves[c].curve, public_key, public_len, digest, digest_len,
                                    signature, 2 * bytes, &workspace),
                       ==, TC_EC_INVALID);
      digest[0] ^= 1;
      signature[bytes - 1] ^= 1;
      munit_assert_int(ecdsa_verify(curves[c].curve, public_key, public_len, digest, digest_len,
                                    signature, 2 * bytes, &workspace),
                       ==, TC_EC_INVALID);
      signature[bytes - 1] ^= 1;
      public_key[0] = 0;
      munit_assert_int(ecdsa_verify(curves[c].curve, public_key, public_len, digest, digest_len,
                                    signature, 2 * bytes, &workspace),
                       ==, TC_EC_INVALID);
      public_key[0] = 4;
      munit_assert_int(ecdsa_verify(curves[c].curve, public_key, public_len, digest, 0, signature,
                                    2 * bytes, &workspace),
                       ==, TC_EC_ARGUMENT);
      munit_assert_int(ecdsa_verify(curves[c].curve, public_key, public_len, digest, digest_len,
                                    signature, 2 * bytes - 1, &workspace),
                       ==, TC_EC_INVALID);
      munit_assert_int(ecdsa_verify(curves[c].curve, public_key, public_len,
                                    (const uint8_t*)&workspace, digest_len, signature, 2 * bytes,
                                    &workspace),
                       ==, TC_EC_ARGUMENT);
      memset(signature + bytes, 0, bytes);
      munit_assert_int(ecdsa_verify(curves[c].curve, public_key, public_len, digest, digest_len,
                                    signature, 2 * bytes, &workspace),
                       ==, TC_EC_INVALID);
      memset(signature, 0, bytes);
      munit_assert_int(ecdsa_verify(curves[c].curve, public_key, public_len, digest, digest_len,
                                    signature, 2 * bytes, &workspace),
                       ==, TC_EC_INVALID);
      ECDSA_SIG_free(parsed);
      EVP_PKEY_CTX_free(context);
    }
    EVP_PKEY_free(key);
  }
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/verify", verify, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/ecdsa", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
