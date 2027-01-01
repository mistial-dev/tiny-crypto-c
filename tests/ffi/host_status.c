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
  munit_assert_int(TC_FFI_cipher_init(TC_FFI_AES_DYNAMIC_CBC, TC_FFI_ENCRYPT,
                                      (TC_FFI_bytes){key, sizeof key}, &workspace),
                   ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&workspace, (TC_FFI_buffer){data, sizeof data}), ==,
                   TC_FFI_STATE);
  munit_assert_int(TC_FFI_cipher_clear(&workspace), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&workspace, (TC_FFI_buffer){data, sizeof data}), ==,
                   TC_FFI_STATE);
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
  munit_assert_int(TC_FFI_kbkdf_derive(TC_FFI_HMAC_SHA256, TC_FFI_KBKDF_COUNTER, 8, 0,
                                       (TC_FFI_bytes){key, sizeof key}, (TC_FFI_bytes){NULL, 0},
                                       (TC_FFI_bytes){label, sizeof label},
                                       (TC_FFI_buffer){output, sizeof output}),
                   ==, TC_FFI_LIMIT);
  const int32_t short_input = TC_FFI_kbkdf_fixed_input((TC_FFI_bytes){label, sizeof label},
                                                       (TC_FFI_bytes){label, sizeof label}, 32,
                                                       (TC_FFI_buffer){fixed, sizeof fixed});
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

/* The selector decides whether a long-form BER length is accepted. */
static MunitResult digest_set_envelope(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  static const uint8_t ber[] = {0x31, 0x81, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60,
                                0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
  const TC_FFI_bytes set = {ber, sizeof ber}, oid = {ber + 7, 9}, none = {NULL, 0};
  const TC_FFI_limits limits = {64, 64, 16, 8};
  size_t work = 1000;
  uint32_t algorithm = UINT32_MAX;
  const int32_t strict = TC_FFI_cms_digest_algorithms_check_envelope(set, TC_FFI_TLV_DER, oid, none,
                                                                     limits, &work, &algorithm);
  munit_assert_int(strict, !=, TC_FFI_OK);
  munit_assert_uint32(algorithm, ==, UINT32_MAX);
  /* A build without CMS reports it and reads no selector. */
  if (strict == TC_FFI_UNSUPPORTED)
    return MUNIT_OK;
  work = 1000;
  munit_assert_int(TC_FFI_cms_digest_algorithms_check_envelope(set, TC_FFI_TLV_BER, oid, none,
                                                               limits, &work, &algorithm),
                   ==, TC_FFI_OK);
  munit_assert_uint32(algorithm, ==, TC_FFI_SHA256);
  work = 1000;
  munit_assert_int(TC_FFI_cms_digest_algorithms_check_envelope(set, TC_FFI_TLV_ISO7816, oid, none,
                                                               limits, &work, &algorithm),
                   ==, TC_FFI_ARGUMENT);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/digest_set_envelope", digest_set_envelope, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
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
