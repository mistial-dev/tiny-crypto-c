/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include <tiny_crypto/crypto_hal.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

static TC_status response;
static unsigned seal_calls, open_calls;
static uint8_t expected_ciphertext[32], expected_tag[16], expected_plaintext[32];

TC_status TC_crypto_hal_aes_ccm_seal(TC_bytes key, TC_bytes nonce, TC_bytes aad, TC_bytes plaintext,
                                     TC_buffer ciphertext, TC_buffer tag)
{
  (void)key;
  (void)nonce;
  (void)aad;
  ++seal_calls;
  munit_assert_size(plaintext.length, ==, sizeof expected_plaintext);
  if (response == TC_OK) {
    memcpy(ciphertext.data, expected_ciphertext, sizeof expected_ciphertext);
    memcpy(tag.data, expected_tag, tag.capacity);
  } else if (response == TC_ERROR) {
    memset(ciphertext.data, 0xa5, plaintext.length);
  }
  return response;
}

TC_status TC_crypto_hal_aes_ccm_open(TC_bytes key, TC_bytes nonce, TC_bytes aad,
                                     TC_bytes ciphertext, TC_bytes tag, TC_buffer plaintext)
{
  (void)key;
  (void)nonce;
  (void)aad;
  (void)tag;
  ++open_calls;
  munit_assert_size(ciphertext.length, ==, sizeof expected_ciphertext);
  if (response == TC_OK)
    memcpy(plaintext.data, expected_plaintext, sizeof expected_plaintext);
  else if (response != TC_RESULT_UNSUPPORTED)
    memset(plaintext.data, 0xa5, ciphertext.length);
  return response;
}

TC_TEST(ccm_selection)
{
  uint8_t key[16] = {0}, nonce[12] = {0}, aad[8] = {0};
  uint8_t ciphertext[32], tag[16], plaintext[32];
  const TC_bytes key_span = {key, sizeof key}, nonce_span = {nonce, sizeof nonce};
  const TC_bytes aad_span = {aad, sizeof aad};
  for (size_t i = 0; i < sizeof expected_plaintext; ++i)
    expected_plaintext[i] = (uint8_t)i;
  const TC_bytes message = {expected_plaintext, sizeof expected_plaintext};
  response = TC_RESULT_UNSUPPORTED;
  seal_calls = open_calls = 0;
  munit_assert_int(TC_AES_CCM_encrypt(key_span, nonce_span, aad_span, message,
                                      (TC_buffer){ciphertext, sizeof ciphertext},
                                      (TC_buffer){tag, sizeof tag}),
                   ==, TC_OK);
  munit_assert_uint(seal_calls, ==, 1);
  memcpy(expected_ciphertext, ciphertext, sizeof ciphertext);
  memcpy(expected_tag, tag, sizeof tag);
  munit_assert_int(
      TC_AES_CCM_decrypt(key_span, nonce_span, aad_span, (TC_bytes){ciphertext, sizeof ciphertext},
                         (TC_bytes){tag, sizeof tag}, (TC_buffer){plaintext, sizeof plaintext}),
      ==, TC_OK);
  munit_assert_uint(open_calls, ==, 1);
  munit_assert_memory_equal(sizeof plaintext, plaintext, expected_plaintext);
  response = TC_OK;
  memset(ciphertext, 0, sizeof ciphertext);
  memset(tag, 0, sizeof tag);
  munit_assert_int(TC_AES_CCM_encrypt(key_span, nonce_span, aad_span, message,
                                      (TC_buffer){ciphertext, sizeof ciphertext},
                                      (TC_buffer){tag, sizeof tag}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof ciphertext, ciphertext, expected_ciphertext);
  munit_assert_memory_equal(sizeof tag, tag, expected_tag);
  munit_assert_int(
      TC_AES_CCM_decrypt(key_span, nonce_span, aad_span, (TC_bytes){ciphertext, sizeof ciphertext},
                         (TC_bytes){tag, sizeof tag}, (TC_buffer){plaintext, sizeof plaintext}),
      ==, TC_OK);
  response = TC_MISMATCH;
  munit_assert_int(
      TC_AES_CCM_decrypt(key_span, nonce_span, aad_span, (TC_bytes){ciphertext, sizeof ciphertext},
                         (TC_bytes){tag, sizeof tag}, (TC_buffer){plaintext, sizeof plaintext}),
      ==, TC_MISMATCH);
  for (size_t i = 0; i < sizeof plaintext; ++i)
    munit_assert_uint8(plaintext[i], ==, 0);
  response = TC_ERROR;
  memset(tag, 0x5a, sizeof tag);
  munit_assert_int(TC_AES_CCM_encrypt(key_span, nonce_span, aad_span, message,
                                      (TC_buffer){ciphertext, sizeof ciphertext},
                                      (TC_buffer){tag, sizeof tag}),
                   ==, TC_ERROR);
  for (size_t i = 0; i < sizeof ciphertext; ++i)
    munit_assert_uint8(ciphertext[i], ==, 0);
  for (size_t i = 0; i < sizeof tag; ++i)
    munit_assert_uint8(tag[i], ==, 0x5a);
  return MUNIT_OK;
}

static MunitTest tests[] = {{"/selection", ccm_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/aes-ccm-hardware", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
