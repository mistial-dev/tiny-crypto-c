/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/crypto_hal.h>
#include "cc310.h"
#include "nrf_crypto_aes.h"
#include "nrf_crypto_hash.h"
#include "nrf_crypto_hmac.h"
#include "nrf_crypto_aead.h"
#include "nrf_crypto_error.h"
#include "nrf_crypto_ecc.h"
#include "nrf_crypto_ecdh.h"
#include "nrf_crypto_ecdsa.h"
#include "nrf_crypto_rng.h"
#include "munit.h"
#include "test_util.h"
#include <string.h>

const nrf_crypto_aes_info_t g_nrf_crypto_aes_cbc_128_info = {1};
const nrf_crypto_aes_info_t g_nrf_crypto_aes_ecb_128_info = {2};
const nrf_crypto_hash_info_t g_nrf_crypto_hash_sha256_info = {1};
const nrf_crypto_hash_info_t g_nrf_crypto_hash_sha512_info = {2};
const nrf_crypto_hmac_info_t g_nrf_crypto_hmac_sha256_info = {1};
const nrf_crypto_hmac_info_t g_nrf_crypto_hmac_sha512_info = {2};
const nrf_crypto_aead_info_t g_nrf_crypto_aes_ccm_128_info = {1};
const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp192r1_curve_info = {24, 48};
const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp224r1_curve_info = {28, 56};
const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp256r1_curve_info = {32, 64};
const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp384r1_curve_info = {48, 96};
const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp521r1_curve_info = {66, 132};
const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp256k1_curve_info = {32, 64};
static unsigned aes_updates, aes_uninits, hash_updates, hmac_updates, rng_calls;
static unsigned fail_aes_update, fail_rng_call;
static ret_code_t fail_ec_import;

ret_code_t nrf_crypto_aes_init(nrf_crypto_aes_context_t* context, const nrf_crypto_aes_info_t* info,
                               nrf_crypto_operation_t operation)
{
  munit_assert_true(operation == NRF_CRYPTO_ENCRYPT || operation == NRF_CRYPTO_DECRYPT);
  context->mode = info->mode;
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_aes_key_set(nrf_crypto_aes_context_t* context, uint8_t* key)
{
  memcpy(context->key, key, 16);
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_aes_iv_set(nrf_crypto_aes_context_t* context, uint8_t* iv)
{
  memcpy(context->iv, iv, 16);
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_aes_update(nrf_crypto_aes_context_t* context, uint8_t* input, size_t length,
                                 uint8_t* output)
{
  ++aes_updates;
  if (aes_updates == fail_aes_update)
    return -1;
  munit_assert_size(length % 16, ==, 0);
  for (size_t offset = 0; offset < length; offset += 16) {
    for (size_t i = 0; i < 16; ++i)
      output[offset + i] =
          input[offset + i] ^ context->key[i] ^ (context->mode == 1 ? context->iv[i] : 0);
    if (context->mode == 1)
      memcpy(context->iv, output + offset, 16);
  }
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_aes_uninit(nrf_crypto_aes_context_t* context)
{
  ++aes_uninits;
  memset(context, 0, sizeof *context);
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_hash_init(nrf_crypto_hash_context_t* context,
                                const nrf_crypto_hash_info_t* info)
{
  context->mode = info->mode;
  context->length = 0;
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_hash_update(nrf_crypto_hash_context_t* context, const uint8_t* input,
                                  size_t length)
{
  ++hash_updates;
  munit_assert_not_null(input);
  context->length += length;
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_hash_finalize(nrf_crypto_hash_context_t* context, uint8_t* digest,
                                    size_t* digest_size)
{
  const size_t required = context->mode == 1 ? 32 : 64;
  munit_assert_size(*digest_size, ==, required);
  memset(digest, (uint8_t)context->length, required);
  *digest_size = required;
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_rng_vector_generate(uint8_t* output, size_t length)
{
  ++rng_calls;
  if (rng_calls == fail_rng_call)
    return -1;
  memset(output, (uint8_t)rng_calls, length);
  return NRF_SUCCESS;
}

ret_code_t nrf_crypto_hmac_init(nrf_crypto_hmac_context_t* context,
                                const nrf_crypto_hmac_info_t* info, const uint8_t* key,
                                size_t key_length)
{
  munit_assert_not_null(key);
  munit_assert_size(key_length, >, 0);
  context->mode = info->mode;
  context->length = 0;
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_hmac_update(nrf_crypto_hmac_context_t* context, const uint8_t* input,
                                  size_t length)
{
  ++hmac_updates;
  munit_assert_not_null(input);
  context->length += length;
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_hmac_finalize(nrf_crypto_hmac_context_t* context, uint8_t* tag,
                                    size_t* tag_length)
{
  const size_t required = context->mode == 1 ? 32 : 64;
  munit_assert_size(*tag_length, ==, required);
  memset(tag, (uint8_t)context->length, required);
  *tag_length = required;
  return NRF_SUCCESS;
}

ret_code_t nrf_crypto_aead_init(nrf_crypto_aead_context_t* context,
                                const nrf_crypto_aead_info_t* info, uint8_t* key)
{
  munit_assert_uint(info->mode, ==, 1);
  memcpy(context->key, key, 16);
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_aead_crypt(nrf_crypto_aead_context_t* context,
                                 nrf_crypto_operation_t operation, uint8_t* nonce,
                                 uint8_t nonce_length, uint8_t* aad, size_t aad_length,
                                 uint8_t* input, size_t input_length, uint8_t* output, uint8_t* mac,
                                 uint8_t mac_length)
{
  munit_assert_not_null(nonce);
  munit_assert_uint(nonce_length, >=, 7);
  munit_assert_not_null(aad);
  (void)aad_length;
  munit_assert_uint(mac_length, >=, 4);
  for (size_t i = 0; i < input_length; ++i)
    output[i] = input[i] ^ context->key[0];
  if (operation == NRF_CRYPTO_ENCRYPT)
    memset(mac, 0x42, mac_length);
  else if (mac[0] == 0xee)
    return NRF_ERROR_CRYPTO_AEAD_INVALID_MAC;
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_aead_uninit(void* context)
{
  memset(context, 0, sizeof(nrf_crypto_aead_context_t));
  return NRF_SUCCESS;
}

ret_code_t nrf_crypto_ecc_private_key_from_raw(const nrf_crypto_ecc_curve_info_t* info,
                                               nrf_crypto_ecc_private_key_t* key,
                                               const uint8_t* raw, size_t length)
{
  if (fail_ec_import)
    return fail_ec_import;
  munit_assert_size(length, ==, info->raw_private_key_size);
  memcpy(key->bytes, raw, length);
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_ecc_public_key_from_raw(const nrf_crypto_ecc_curve_info_t* info,
                                              nrf_crypto_ecc_public_key_t* key, const uint8_t* raw,
                                              size_t length)
{
  munit_assert_size(length, ==, info->raw_public_key_size);
  memcpy(key->bytes, raw, length);
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_ecc_private_key_free(nrf_crypto_ecc_private_key_t* key)
{
  memset(key, 0, sizeof *key);
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_ecc_public_key_free(nrf_crypto_ecc_public_key_t* key)
{
  memset(key, 0, sizeof *key);
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_ecdh_compute(nrf_crypto_ecdh_context_t* context,
                                   const nrf_crypto_ecc_private_key_t* private_key,
                                   const nrf_crypto_ecc_public_key_t* public_key, uint8_t* secret,
                                   size_t* length)
{
  context->used = 1;
  munit_assert_size(*length, ==, 32);
  memset(secret, 0, *length);
  secret[0] = private_key->bytes[0] ^ public_key->bytes[0];
  return NRF_SUCCESS;
}
ret_code_t nrf_crypto_ecdsa_verify(nrf_crypto_ecdsa_verify_context_t* context,
                                   const nrf_crypto_ecc_public_key_t* public_key,
                                   const uint8_t* digest, size_t digest_length,
                                   const uint8_t* signature, size_t signature_length)
{
  context->used = 1;
  munit_assert_not_null(public_key);
  munit_assert_not_null(digest);
  munit_assert_size(digest_length, ==, 32);
  munit_assert_size(signature_length, ==, 64);
  return signature[0] == 0xff ? NRF_ERROR_CRYPTO_ECDSA_INVALID_SIGNATURE : NRF_SUCCESS;
}

TC_TEST(cc310_aes_and_fallback)
{
  uint8_t key[16] = {0}, iv[16] = {0}, blocks[256] = {0}, mac[16] = {0};
  aes_updates = aes_uninits = 0;
  fail_aes_update = 0;
  key[0] = 0x2a;
  munit_assert_int(TC_crypto_hal_aes_encrypt_block(key, 24, blocks), ==, TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_aes_encrypt_block(key, 16, blocks), ==, TC_OK);
  munit_assert_uint8(blocks[0], ==, 0x2a);
  munit_assert_uint(aes_uninits, ==, 1);
  munit_assert_int(TC_crypto_hal_aes_decrypt_block(key, 24, blocks), ==, TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_aes_decrypt_block(key, 16, blocks), ==, TC_OK);
  munit_assert_uint(aes_uninits, ==, 2);
  memset(blocks, 0, sizeof blocks);
  munit_assert_int(TC_crypto_hal_aes_cbc_encrypt(key, 16, iv, blocks, sizeof blocks), ==, TC_OK);
  munit_assert_uint(aes_updates, ==, 4);
  munit_assert_uint8(iv[0], ==, 0);
  memset(blocks, 0, sizeof blocks);
  munit_assert_int(TC_crypto_hal_aes_cbc_mac_update(key, 16, mac, blocks, sizeof blocks), ==,
                   TC_OK);
  munit_assert_uint8(mac[0], ==, 0);
  fail_aes_update = aes_updates + 2;
  munit_assert_int(TC_crypto_hal_aes_cbc_encrypt(key, 16, iv, blocks, sizeof blocks), ==, TC_ERROR);
  munit_assert_uint(aes_uninits, ==, 5);
  return MUNIT_OK;
}

TC_TEST(cc310_sha_and_rng)
{
  uint8_t input[260] = {0}, digest[32] = {0}, digest512[64] = {0}, random[260];
  const TC_bytes data = {input, sizeof input};
  TC_random_source source = tc_nrf52840_cc310_random_source();
  hash_updates = rng_calls = 0;
  fail_rng_call = 0;
  munit_assert_int(TC_crypto_hal_sha256_digest(data, digest), ==, TC_OK);
  munit_assert_uint(hash_updates, ==, 3);
  munit_assert_uint8(digest[0], ==, 4);
  munit_assert_int(TC_crypto_hal_sha512_digest(data, digest512), ==, TC_OK);
  munit_assert_uint(hash_updates, ==, 6);
  munit_assert_uint8(digest512[0], ==, 4);
  munit_assert_int(source.fill(source.context, random, sizeof random), ==, TC_OK);
  munit_assert_uint(rng_calls, ==, 3);
  fail_rng_call = rng_calls + 2;
  munit_assert_int(source.fill(source.context, random, sizeof random), ==, TC_ERROR);
  for (size_t i = 0; i < sizeof random; ++i)
    munit_assert_uint8(random[i], ==, 0);
  return MUNIT_OK;
}

TC_TEST(cc310_hmac)
{
  uint8_t key[129] = {1}, input[260] = {0}, tag[64] = {0};
  const TC_bytes message = {input, sizeof input};
  hmac_updates = 0;
  munit_assert_int(TC_crypto_hal_hmac_sha256((TC_bytes){key, 65}, message, tag), ==,
                   TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_hmac_sha256((TC_bytes){key, 32}, message, tag), ==, TC_OK);
  munit_assert_uint(hmac_updates, ==, 3);
  munit_assert_uint8(tag[0], ==, 4);
  munit_assert_int(TC_crypto_hal_hmac_sha512((TC_bytes){key, 128}, message, tag), ==, TC_OK);
  munit_assert_uint(hmac_updates, ==, 6);
  munit_assert_uint8(tag[63], ==, 4);
  return MUNIT_OK;
}

TC_TEST(cc310_ccm)
{
  uint8_t key[16] = {1}, nonce[12] = {0}, aad[129] = {0};
  uint8_t input[32] = {0}, output[32] = {0}, tag[16] = {0};
  uint8_t long_input[129] = {0}, long_output[129] = {0};
  TC_bytes key_span = {key, sizeof key}, nonce_span = {nonce, sizeof nonce};
  TC_bytes input_span = {input, sizeof input};
  munit_assert_int(TC_crypto_hal_aes_ccm_seal((TC_bytes){key, 24}, nonce_span, (TC_bytes){aad, 0},
                                              input_span, (TC_buffer){output, 32},
                                              (TC_buffer){tag, 16}),
                   ==, TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_aes_ccm_seal(key_span, nonce_span, (TC_bytes){aad, sizeof aad},
                                              input_span, (TC_buffer){output, 32},
                                              (TC_buffer){tag, 16}),
                   ==, TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_aes_ccm_open(key_span, nonce_span, (TC_bytes){aad, 0},
                                              (TC_bytes){long_input, sizeof long_input},
                                              (TC_bytes){tag, 16},
                                              (TC_buffer){long_output, sizeof long_output}),
                   ==, TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_aes_ccm_seal(key_span, nonce_span, (TC_bytes){aad, 0}, input_span,
                                              (TC_buffer){output, 32}, (TC_buffer){tag, 16}),
                   ==, TC_OK);
  munit_assert_uint8(output[0], ==, 1);
  munit_assert_uint8(tag[0], ==, 0x42);
  munit_assert_int(TC_crypto_hal_aes_ccm_open(key_span, nonce_span, (TC_bytes){aad, 0},
                                              (TC_bytes){output, 32}, (TC_bytes){tag, 16},
                                              (TC_buffer){input, 32}),
                   ==, TC_OK);
  munit_assert_uint8(input[0], ==, 0);
  tag[0] = 0xee;
  memset(input, 0x5a, sizeof input);
  munit_assert_int(TC_crypto_hal_aes_ccm_open(key_span, nonce_span, (TC_bytes){aad, 0},
                                              (TC_bytes){output, 32}, (TC_bytes){tag, 16},
                                              (TC_buffer){input, 32}),
                   ==, TC_MISMATCH);
  for (size_t i = 0; i < sizeof input; ++i)
    munit_assert_uint8(input[i], ==, 0x5a);
  return MUNIT_OK;
}

TC_TEST(cc310_ec)
{
  uint8_t private_key[32] = {1}, public_key[65] = {4}, secret[66] = {0};
  uint8_t digest[32] = {0}, signature[64] = {0};
  uint8_t public_p192[49] = {4}, public_p521[133] = {4};
  uint8_t digest_p192[24] = {0}, digest_p521[66] = {0};
  uint8_t signature_p192[48] = {0}, signature_p521[132] = {0};
  public_key[1] = 2;
  munit_assert_int(TC_crypto_hal_ecdh(TC_EC_BRAINPOOL_P256, (TC_bytes){private_key, 32},
                                      (TC_bytes){public_key, 65}, secret),
                   ==, TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_ecdh(TC_EC_P256, (TC_bytes){private_key, 32},
                                      (TC_bytes){public_key, 65}, secret),
                   ==, TC_OK);
  munit_assert_uint8(secret[0], ==, 3);
  fail_ec_import = NRF_ERROR_CRYPTO_INTERNAL;
  munit_assert_int(TC_crypto_hal_ecdh(TC_EC_P256, (TC_bytes){private_key, 32},
                                      (TC_bytes){public_key, 65}, secret),
                   ==, TC_RESULT_UNSUPPORTED);
  fail_ec_import = 0;
  munit_assert_int(TC_crypto_hal_ecdsa_verify(TC_EC_P256, (TC_bytes){public_key, 65},
                                              (TC_bytes){digest, 31}, (TC_bytes){signature, 64}),
                   ==, TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_ecdsa_verify(TC_EC_P192,
                                              (TC_bytes){public_p192, sizeof public_p192},
                                              (TC_bytes){digest_p192, sizeof digest_p192},
                                              (TC_bytes){signature_p192, sizeof signature_p192}),
                   ==, TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_ecdsa_verify(TC_EC_P521,
                                              (TC_bytes){public_p521, sizeof public_p521},
                                              (TC_bytes){digest_p521, sizeof digest_p521},
                                              (TC_bytes){signature_p521, sizeof signature_p521}),
                   ==, TC_RESULT_UNSUPPORTED);
  munit_assert_int(TC_crypto_hal_ecdsa_verify(TC_EC_P256, (TC_bytes){public_key, 65},
                                              (TC_bytes){digest, 32}, (TC_bytes){signature, 64}),
                   ==, TC_OK);
  signature[0] = 0xff;
  munit_assert_int(TC_crypto_hal_ecdsa_verify(TC_EC_P256, (TC_bytes){public_key, 65},
                                              (TC_bytes){digest, 32}, (TC_bytes){signature, 64}),
                   ==, TC_RESULT_INVALID);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/aes", cc310_aes_and_fallback, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/sha-rng", cc310_sha_and_rng, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/hmac", cc310_hmac, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ccm", cc310_ccm, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ec", cc310_ec, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/nrf52840-cc310", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
