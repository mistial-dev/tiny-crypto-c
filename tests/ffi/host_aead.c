/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* AEAD through the host ABI. */
#include "munit.h"
#include "test_util.h"
#include <tiny_crypto/ffi.h>
#include <string.h>

TC_TEST(rejected_arguments)
{
  static const uint8_t key[16], nonce[13], aad[4], text[8];
  uint8_t output[8] = {0}, tag[16] = {0};
  if (!TC_FFI_aead_can_seal(TC_FFI_AES_GCM, sizeof key))
    return MUNIT_SKIP;
  /* A tag length of the other policy, a missing nonce and overlapping tag
   * storage are argument errors. */
  munit_assert_int(
      TC_FFI_aead_seal(TC_FFI_AES_GCM, TC_FFI_AEAD_DEFAULT, (TC_FFI_bytes){key, sizeof key},
                       (TC_FFI_bytes){nonce, 12}, (TC_FFI_bytes){aad, sizeof aad},
                       (TC_FFI_bytes){text, sizeof text}, (TC_FFI_buffer){output, sizeof output},
                       (TC_FFI_buffer){tag, 5}),
      ==, TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_aead_seal(TC_FFI_AES_GCM, TC_FFI_AEAD_DEFAULT, (TC_FFI_bytes){key, sizeof key},
                       (TC_FFI_bytes){nonce, 0}, (TC_FFI_bytes){aad, sizeof aad},
                       (TC_FFI_bytes){text, sizeof text}, (TC_FFI_buffer){output, sizeof output},
                       (TC_FFI_buffer){tag, sizeof tag}),
      ==, TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_aead_seal(TC_FFI_AES_GCM, TC_FFI_AEAD_DEFAULT, (TC_FFI_bytes){key, sizeof key},
                       (TC_FFI_bytes){nonce, 12}, (TC_FFI_bytes){aad, sizeof aad},
                       (TC_FFI_bytes){text, sizeof text}, (TC_FFI_buffer){output, sizeof output},
                       (TC_FFI_buffer){output, sizeof output}),
      ==, TC_FFI_ARGUMENT);
  if (TC_FFI_aead_can_open(TC_FFI_AES_GCM, sizeof key))
    munit_assert_int(TC_FFI_aead_open(TC_FFI_AES_GCM, TC_FFI_AEAD_DEFAULT,
                                      (TC_FFI_bytes){key, sizeof key}, (TC_FFI_bytes){nonce, 12},
                                      (TC_FFI_bytes){aad, sizeof aad},
                                      (TC_FFI_bytes){text, sizeof text}, (TC_FFI_bytes){tag, 5},
                                      (TC_FFI_buffer){output, sizeof output}),
                     ==, TC_FFI_ARGUMENT);
  return MUNIT_OK;
}

/* A rejected initialization leaves a live stream usable. */
TC_TEST(gcm_reinit)
{
  static const uint8_t key[16], nonce[12];
  static union {
    uint64_t align;
    uint8_t bytes[1024];
  } storage;
  uint8_t data[16] = {0}, tag[16];
  const size_t size = TC_FFI_gcm_workspace_size(sizeof key);
  if (!size)
    return MUNIT_SKIP;
  munit_assert_size(size, <=, sizeof storage.bytes);
  const TC_FFI_workspace workspace = {storage.bytes, size};
  const TC_FFI_bytes key_span = {key, sizeof key}, nonce_span = {nonce, sizeof nonce};
  munit_assert_int(TC_FFI_gcm_init(TC_FFI_AEAD_DEFAULT, key_span, nonce_span, 16, &workspace), ==,
                   TC_FFI_OK);
  munit_assert_int(TC_FFI_gcm_init(TC_FFI_AEAD_DEFAULT, key_span, nonce_span, 4, &workspace), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_gcm_init(TC_FFI_AEAD_DEFAULT, key_span, (TC_FFI_bytes){nonce, 0}, 16, &workspace), ==,
      TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_gcm_aad_update(&workspace, (TC_FFI_bytes){NULL, 0}), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_gcm_update(&workspace, (TC_FFI_buffer){data, sizeof data}), ==,
                   TC_FFI_OK);
  munit_assert_int(TC_FFI_gcm_finish(&workspace, (TC_FFI_buffer){tag, sizeof tag}), ==, TC_FFI_OK);
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/rejected_arguments", rejected_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/gcm_reinit", gcm_reinit, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ffi/aead", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char** argv)
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
