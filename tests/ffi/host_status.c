/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* The host ABI status policy: capacity, object state and entropy failures. */
#include "munit.h"
#include "test_util.h"
#include <tiny_crypto/ffi.h>

static union {
  uint64_t align;
  uint8_t bytes[2048];
} storage;

static int32_t TC_FFI_CALL unavailable(void* context, uint8_t* data, size_t length)
{
  (void)context;
  (void)data;
  (void)length;
  return TC_FFI_ENTROPY;
}

TC_TEST(cleared_cipher)
{
  static const uint8_t key[16];
  uint8_t data[16] = {0};
  const size_t size =
      TC_FFI_cipher_workspace_size(TC_FFI_AES_DYNAMIC_CBC, TC_FFI_ENCRYPT, sizeof key);
  if (!size)
    return MUNIT_SKIP;
  munit_assert_size(size, <=, sizeof storage.bytes);
  const TC_FFI_workspace workspace = {storage.bytes, size};
  munit_assert_int(
      TC_FFI_cipher_init(TC_FFI_AES_DYNAMIC_CBC, TC_FFI_ENCRYPT, key, sizeof key, &workspace), ==,
      TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&workspace, data, sizeof data), ==, TC_FFI_STATE);
  munit_assert_int(TC_FFI_cipher_clear(&workspace), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&workspace, data, sizeof data), ==, TC_FFI_STATE);
  return MUNIT_OK;
}

TC_TEST(drbg_state_and_entropy)
{
  const size_t size = TC_FFI_drbg_size();
  if (!size)
    return MUNIT_SKIP;
  munit_assert_size(size, <=, sizeof storage.bytes);
  const TC_FFI_workspace state = {storage.bytes, size};
  const TC_FFI_entropy source = {unavailable, NULL};
  const TC_FFI_bytes empty = {NULL, 0};
  uint8_t output[16];
  const TC_FFI_workspace out = {output, sizeof output};
  TC_FFI_drbg_clear(&state);
  munit_assert_int(TC_FFI_drbg_reseed(&state, &source, empty), ==, TC_FFI_STATE);
  munit_assert_int(TC_FFI_drbg_generate(&state, &source, out, 0, empty), ==, TC_FFI_STATE);
  munit_assert_int(TC_FFI_drbg_random(&state, &source, out), ==, TC_FFI_STATE);
  const int32_t status = TC_FFI_drbg_instantiate(&state, &source, TC_FFI_DRBG_HMAC, TC_FFI_SHA256,
                                                 0, 0, 0, 32, 1000, empty, empty);
  if (status != TC_FFI_UNSUPPORTED)
    munit_assert_int(status, ==, TC_FFI_ENTROPY);
  return MUNIT_OK;
}

TC_TEST(kbkdf_capacity)
{
  static const uint8_t key[16], label[1] = {'a'};
  static uint8_t output[255 * 32 + 1];
  uint8_t fixed[6];
  if (!TC_FFI_kbkdf_available(TC_FFI_HMAC_SHA256, TC_FFI_KBKDF_COUNTER))
    return MUNIT_SKIP;
  munit_assert_int(TC_FFI_kbkdf_derive(TC_FFI_HMAC_SHA256, TC_FFI_KBKDF_COUNTER, 8, 0, key,
                                       sizeof key, NULL, 0, label, sizeof label, output,
                                       sizeof output),
                   ==, TC_FFI_LIMIT);
  const int32_t short_input =
      TC_FFI_kbkdf_fixed_input(label, sizeof label, label, sizeof label, 32, fixed, sizeof fixed);
  if (short_input != TC_FFI_UNSUPPORTED)
    munit_assert_int(short_input, ==, TC_FFI_LIMIT);
  return MUNIT_OK;
}

TC_TEST(tdea_without_exchange)
{
  const size_t size = TC_FFI_scp_tdea_session_size(TC_FFI_SCP02);
  if (!size)
    return MUNIT_SKIP;
  munit_assert_size(size, <=, sizeof storage.bytes);
  const TC_FFI_workspace workspace = {storage.bytes, size};
  munit_assert_int(TC_FFI_scp_tdea_session_clear(&workspace), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_scp_tdea_session_abort(&workspace), ==, TC_FFI_STATE);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/cleared_cipher", cleared_cipher, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/drbg", drbg_state_and_entropy, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/kbkdf_capacity", kbkdf_capacity, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/tdea_without_exchange", tdea_without_exchange, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ffi/status", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char** argv)
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
