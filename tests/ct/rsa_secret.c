/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/rsa.h>
#include "../../src/internal.h"
#include "munit.h"
#include "test_util.h"
#include <sanitizer/msan_interface.h>
#include <stdint.h>
#include <string.h>

enum {
  RSA_BITS = 2048,
  RSA_BYTES = RSA_BITS / 8,
  RSA_PRIME_BYTES = RSA_BYTES / 2,
  RSA_KEYGEN_WORDS = TC_RSA_KEYGEN_WORKSPACE_WORDS(RSA_BITS),
  RSA_SIGN_WORDS = TC_RSA_SIGN_WORKSPACE_WORDS(RSA_BITS),
  RSA_ENCRYPT_WORDS = TC_RSA_ENCRYPT_WORKSPACE_WORDS(RSA_BITS),
  RSA_DECRYPT_WORDS = TC_RSA_DECRYPT_WORKSPACE_WORDS(RSA_BITS)
};

typedef struct {
  uint8_t modulus[RSA_BYTES];
  uint8_t exponent[3];
  uint8_t d[RSA_BYTES];
  uint8_t p[RSA_PRIME_BYTES];
  uint8_t q[RSA_PRIME_BYTES];
  uint8_t dp[RSA_PRIME_BYTES];
  uint8_t dq[RSA_PRIME_BYTES];
  uint8_t q_inverse[RSA_PRIME_BYTES];
  TC_RSA_crt crt;
  TC_RSA_private_key key;
} test_key;

static TC_status deterministic_random(void* context, uint8_t* output, size_t length)
{
  uint32_t* state = context;
  for (size_t i = 0; i < length; ++i) {
    uint32_t value = *state;
    value ^= value << 13;
    value ^= value >> 17;
    value ^= value << 5;
    *state = value;
    output[i] = (uint8_t)value;
  }
  return TC_OK;
}

static TC_status fixed_random(void* context, uint8_t* output, size_t length)
{
  ++*(unsigned*)context;
  memset(output, 0, length);
  if (length)
    output[length - 1] = 2;
  return TC_OK;
}

static void generate_key(test_key* fixture)
{
  static TC_RSA_word keygen_words[RSA_KEYGEN_WORDS];
  const TC_RSA_keygen_output output = {{fixture->modulus, sizeof fixture->modulus},
                                       {fixture->exponent, sizeof fixture->exponent},
                                       {fixture->d, sizeof fixture->d},
                                       {fixture->p, sizeof fixture->p},
                                       {fixture->q, sizeof fixture->q}};
  TC_RSA_workspace workspace = {keygen_words, RSA_KEYGEN_WORDS};
  TC_RSA_keygen_state state = {0};
  uint32_t random_state = UINT32_C(0x2545f491);
  munit_assert_int(TC_RSA_keygen_init(&state, RSA_BITS, &output,
                                      (TC_RSA_keygen_limits){8192, 32768}, &workspace),
                   ==, TC_RSA_OK);
  TC_RSA_result status;
  do {
    TC_work_budget work = {UINT32_MAX};
    status = TC_RSA_keygen_step(&state, (TC_random_source){deterministic_random, &random_state},
                                NULL, NULL, &work);
  } while (status == TC_RSA_IN_PROGRESS);
  munit_assert_int(status, ==, TC_RSA_OK);
  TC_RSA_keygen_clear(&state);

  fixture->key = (TC_RSA_private_key){
      {{fixture->modulus, sizeof fixture->modulus}, {fixture->exponent, sizeof fixture->exponent}},
      {fixture->d, sizeof fixture->d},
      {fixture->p, sizeof fixture->p},
      {fixture->q, sizeof fixture->q},
      NULL};
  static TC_RSA_word crt_words[TC_RSA_CRT_WORKSPACE_WORDS(RSA_BITS)];
  const TC_RSA_crt_output crt_output = {{fixture->dp, sizeof fixture->dp},
                                        {fixture->dq, sizeof fixture->dq},
                                        {fixture->q_inverse, sizeof fixture->q_inverse}};
  TC_work_budget work = {UINT32_MAX};
  munit_assert_int(TC_RSA_derive_crt(
                       &fixture->key, &crt_output,
                       &(TC_RSA_workspace){crt_words, TC_RSA_CRT_WORKSPACE_WORDS(RSA_BITS)}, &work),
                   ==, TC_RSA_OK);
  fixture->crt = (TC_RSA_crt){{fixture->dp, sizeof fixture->dp},
                              {fixture->dq, sizeof fixture->dq},
                              {fixture->q_inverse, sizeof fixture->q_inverse}};
}

static void set_secret_shadow(test_key* fixture, int poisoned)
{
  void (*shadow)(const volatile void*, size_t) = poisoned ? __msan_poison : __msan_unpoison;
  shadow(fixture->d, sizeof fixture->d);
  shadow(fixture->p, sizeof fixture->p);
  shadow(fixture->q, sizeof fixture->q);
  shadow(fixture->dp, sizeof fixture->dp);
  shadow(fixture->dq, sizeof fixture->dq);
  shadow(fixture->q_inverse, sizeof fixture->q_inverse);
}

static void exercise_signatures(test_key* fixture, int use_crt)
{
  uint8_t digest[32] = {0};
  uint8_t signature[RSA_BYTES];
  static TC_RSA_word words[RSA_SIGN_WORDS];
  const TC_RSA_workspace workspace = {words, RSA_SIGN_WORDS};
  const TC_RSA_v15_options v15 = {TC_HASH_SHA256};
  const TC_RSA_pss_options pss = {TC_HASH_SHA256, TC_HASH_SHA256, sizeof digest};
  unsigned random_calls = 0;
  TC_RSA_execution execution = {{fixed_random, &random_calls}, 4, {UINT32_MAX}};

  fixture->key.crt = use_crt ? &fixture->crt : NULL;
  munit_assert_int(TC_RSA_sign_v15_digest(&fixture->key, &v15, (TC_bytes){digest, sizeof digest},
                                          (TC_buffer){signature, sizeof signature}, &workspace,
                                          &execution),
                   ==, TC_RSA_OK);

  execution.work.remaining = UINT32_MAX;
  munit_assert_int(TC_RSA_sign_pss_digest(&fixture->key, &pss, (TC_bytes){digest, sizeof digest},
                                          (TC_buffer){signature, sizeof signature}, &workspace,
                                          &execution),
                   ==, TC_RSA_OK);
}

TC_TEST(secret_control_flow)
{
  test_key fixture = {0};
  generate_key(&fixture);
  set_secret_shadow(&fixture, 1);
  exercise_signatures(&fixture, 0);
  exercise_signatures(&fixture, 1);
  set_secret_shadow(&fixture, 0);
  return MUNIT_OK;
}

TC_TEST(secret_oaep)
{
  static const uint8_t message[] = {0x10, 0x20, 0x30};
  static const uint8_t label[] = {0x40}, wrong_label[] = {0x41};
  const TC_RSA_oaep_options options = {TC_HASH_SHA256, TC_HASH_SHA256, {label, sizeof label}};
  const TC_RSA_oaep_options wrong = {
      TC_HASH_SHA256, TC_HASH_SHA256, {wrong_label, sizeof wrong_label}};
  static TC_RSA_word encrypt_words[RSA_ENCRYPT_WORDS], decrypt_words[RSA_DECRYPT_WORDS];
  const TC_RSA_workspace encrypt = {encrypt_words, RSA_ENCRYPT_WORDS};
  const TC_RSA_workspace decrypt = {decrypt_words, RSA_DECRYPT_WORDS};
  uint8_t ciphertext[RSA_BYTES], plaintext[RSA_BYTES];
  unsigned random_calls = 0;
  TC_RSA_execution execution = {{fixed_random, &random_calls}, 4, {UINT32_MAX}};
  test_key fixture = {0};
  generate_key(&fixture);
  munit_assert_int(
      TC_RSA_encrypt_oaep(&fixture.key.public_key, &options, (TC_bytes){message, sizeof message},
                          (TC_buffer){ciphertext, sizeof ciphertext}, &encrypt, &execution),
      ==, TC_RSA_OK);
  const TC_bytes encoded = {ciphertext, sizeof ciphertext};
  const TC_buffer output = {plaintext, sizeof plaintext};
  set_secret_shadow(&fixture, 1);
  for (unsigned use_crt = 0; use_crt < 2; ++use_crt) {
    fixture.key.crt = use_crt ? &fixture.crt : NULL;
    memset(plaintext, 0xa5, sizeof plaintext);
    size_t written = sizeof plaintext;
    execution.work.remaining = UINT32_MAX;
    munit_assert_int(
        TC_RSA_decrypt_oaep(&fixture.key, &wrong, encoded, output, &written, &decrypt, &execution),
        ==, TC_RSA_INVALID);
    munit_assert_size(written, ==, sizeof plaintext);
    munit_assert_true(tc_test_all_value(plaintext, sizeof plaintext, 0xa5));
    execution.work.remaining = UINT32_MAX;
    munit_assert_int(TC_RSA_decrypt_oaep(&fixture.key, &options, encoded, output, &written,
                                         &decrypt, &execution),
                     ==, TC_RSA_OK);
    munit_assert_size(written, ==, sizeof message);
    /* The known test message is public to the harness after successful decryption. */
    __msan_unpoison(plaintext, sizeof message);
    munit_assert_memory_equal(sizeof message, plaintext, message);
  }
  set_secret_shadow(&fixture, 0);
  return MUNIT_OK;
}

TC_TEST(mask_barrier_preserves_shadow)
{
  uint32_t value = UINT32_C(0xaad35581);
  __msan_poison((uint8_t*)&value + 1, 1);
  uint32_t result = tc_internal_mask_barrier(value);
  munit_assert_int(__msan_test_shadow(&result, sizeof result), ==, 1);
  __msan_unpoison(&result, sizeof result);
  munit_assert_uint32(result, ==, UINT32_C(0xaad35581));
  return MUNIT_OK;
}

int main(int argc, char* argv[])
{
  static MunitTest tests[] = {
      {"/private-operations", secret_control_flow, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/oaep", secret_oaep, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/mask-barrier-shadow", mask_barrier_preserves_shadow, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  static const MunitSuite suite = {"/ct/rsa", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
