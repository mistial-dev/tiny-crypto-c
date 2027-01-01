/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ec.h>
#include <tiny_crypto/crypto_hal.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

static TC_status response;
static unsigned ecdh_calls, verify_calls;
static const uint8_t generator[65] = {
    4,    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5,
    0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4,
    0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a,
    0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33,
    0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5};

TC_status TC_crypto_hal_ecdh(TC_EC_curve curve, TC_bytes private_key, TC_bytes public_key,
                             uint8_t* secret)
{
  ++ecdh_calls;
  munit_assert_int(curve, ==, TC_EC_P256);
  munit_assert_size(private_key.length, ==, 32);
  munit_assert_size(public_key.length, ==, 65);
  if (response == TC_OK)
    memcpy(secret, generator + 1, 32);
  return response;
}

TC_status TC_crypto_hal_ecdsa_verify(TC_EC_curve curve, TC_bytes public_key, TC_bytes digest,
                                     TC_bytes signature)
{
  ++verify_calls;
  munit_assert_int(curve, ==, TC_EC_P256);
  munit_assert_size(public_key.length, ==, 65);
  munit_assert_size(digest.length, ==, 32);
  munit_assert_size(signature.length, ==, 64);
  return response;
}

TC_TEST(ec_hardware_selection)
{
  uint8_t private_key[32] = {0}, secret[32], digest[32] = {0}, signature[64] = {0};
  TC_EC_workspace ec_workspace;
  TC_ECDSA_workspace sign_workspace;
  TC_work_budget work;
  private_key[31] = 1;
  response = TC_RESULT_UNSUPPORTED;
  ecdh_calls = verify_calls = 0;
  work.remaining = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_ECDH);
  munit_assert_int(TC_ECDH(TC_EC_P256, (TC_bytes){private_key, 32}, (TC_bytes){generator, 65},
                           (TC_buffer){secret, 32}, &ec_workspace, &work),
                   ==, TC_EC_OK);
  munit_assert_uint(ecdh_calls, ==, 1);
  munit_assert_memory_equal(32, secret, generator + 1);
  response = TC_OK;
  memset(secret, 0, sizeof secret);
  work.remaining = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_ECDH);
  munit_assert_int(TC_ECDH(TC_EC_P256, (TC_bytes){private_key, 32}, (TC_bytes){generator, 65},
                           (TC_buffer){secret, 32}, &ec_workspace, &work),
                   ==, TC_EC_OK);
  munit_assert_memory_equal(32, secret, generator + 1);
  response = TC_ERROR;
  memset(secret, 0x5a, sizeof secret);
  work.remaining = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_ECDH);
  munit_assert_int(TC_ECDH(TC_EC_P256, (TC_bytes){private_key, 32}, (TC_bytes){generator, 65},
                           (TC_buffer){secret, 32}, &ec_workspace, &work),
                   ==, TC_EC_ERROR);
  for (size_t i = 0; i < sizeof secret; ++i)
    munit_assert_uint8(secret[i], ==, 0x5a);
  response = TC_RESULT_UNSUPPORTED;
  work.remaining = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_VERIFY);
  munit_assert_int(TC_ECDSA_verify_digest(TC_EC_P256, (TC_bytes){generator, 65},
                                          (TC_bytes){digest, 32}, (TC_bytes){signature, 64},
                                          &sign_workspace, &work),
                   ==, TC_EC_INVALID);
  munit_assert_uint(verify_calls, ==, 1);
  response = TC_OK;
  work.remaining = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_VERIFY);
  munit_assert_int(TC_ECDSA_verify_digest(TC_EC_P256, (TC_bytes){generator, 65},
                                          (TC_bytes){digest, 32}, (TC_bytes){signature, 64},
                                          &sign_workspace, &work),
                   ==, TC_EC_OK);
  return MUNIT_OK;
}

/* The adapter runs only after the library has validated the inputs, and its
 * other statuses are reported as failures. */
TC_TEST(ec_hardware_validation)
{
  uint8_t private_key[32] = {0}, secret[32], digest[32] = {0}, signature[64] = {0};
  uint8_t off_curve[65];
  TC_EC_workspace ec_workspace;
  TC_ECDSA_workspace sign_workspace;
  TC_work_budget work;
  memcpy(off_curve, generator, sizeof off_curve);
  off_curve[64] ^= 1;
  response = TC_OK;
  ecdh_calls = verify_calls = 0;
  work.remaining = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_ECDH);
  munit_assert_int(TC_ECDH(TC_EC_P256, (TC_bytes){private_key, 32}, (TC_bytes){generator, 65},
                           (TC_buffer){secret, 32}, &ec_workspace, &work),
                   ==, TC_EC_INVALID);
  private_key[31] = 1;
  work.remaining = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_ECDH);
  munit_assert_int(TC_ECDH(TC_EC_P256, (TC_bytes){private_key, 32}, (TC_bytes){off_curve, 65},
                           (TC_buffer){secret, 32}, &ec_workspace, &work),
                   ==, TC_EC_INVALID);
  work.remaining = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_VERIFY);
  munit_assert_int(TC_ECDSA_verify_digest(TC_EC_P256, (TC_bytes){off_curve, 65},
                                          (TC_bytes){digest, 32}, (TC_bytes){signature, 64},
                                          &sign_workspace, &work),
                   ==, TC_EC_INVALID);
  munit_assert_uint(ecdh_calls, ==, 0);
  munit_assert_uint(verify_calls, ==, 0);
  response = TC_RESULT_LIMIT;
  work.remaining = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_ECDH);
  munit_assert_int(TC_ECDH(TC_EC_P256, (TC_bytes){private_key, 32}, (TC_bytes){generator, 65},
                           (TC_buffer){secret, 32}, &ec_workspace, &work),
                   ==, TC_EC_ERROR);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/selection", ec_hardware_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/validation", ec_hardware_validation, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ec-hardware", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
