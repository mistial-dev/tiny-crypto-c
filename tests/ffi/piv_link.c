/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* The PIV link through the host ABI, with tests/support/sm_card.c as the card
 * and the synthetic tools/sm_fixtures.py handshakes. */
#include "piv_link_ffi.h"
#include "cavp.h"
#include "munit.h"
#include "sm_card.h"
#include "test_util.h"
#include <tiny_crypto/piv_sm_apdu.h>
#include <string.h>
#if TC_TEST_SM_FIXTURES && TC_ENABLE_PIV_SM_APDU
#include "sm_fixtures.h"

enum { RESPONSE_BYTES = 1024, JOB_BYTES = 32768 };

/* SD 33 card 2 application property template with the suite byte replaced. */
#define APT(suite)                                                                                 \
  "612A4F0BA00000030800001000010079074F05A000000308500A49442D4F6E6520504956AC068001" suite         \
  "0601007F6608020203F802027FFF9000"

static tc_sm_card card;
static union {
  uint64_t align;
  uint8_t bytes[JOB_BYTES];
} storage;
static uint8_t response[RESPONSE_BYTES];
static uint8_t select_bytes[64], key_bytes[512];

static int32_t TC_FFI_CALL transmit(void* context, const uint8_t* command, size_t length,
                                    uint8_t* answer, size_t capacity, size_t* written)
{
  const TC_APDU_transport* transport = context;
  return transport->transmit(transport->context, (TC_bytes){command, length},
                             (TC_buffer){answer, capacity}, written) == TC_OK
             ? TC_FFI_OK
             : TC_FFI_IO;
}

static int32_t TC_FFI_CALL scalar_one(void* context, uint8_t* output, size_t length)
{
  (void)context;
  memset(output, 0, length);
  output[length - 1] = 1;
  return TC_FFI_OK;
}

static const struct tc_sm_fixture* fixture_for(uint32_t suite)
{
  for (size_t i = 0; i < sizeof sm_fixtures / sizeof *sm_fixtures; ++i)
    if ((uint32_t)sm_fixtures[i].suite == suite && !sm_fixtures[i].intermediate.length)
      return &sm_fixtures[i];
  return NULL;
}

/* TC_FFI_piv_link_secure in the wrong phase leaves the link unchanged. */
static void expect_secure_out_of_phase(const TC_FFI_workspace* job)
{
  static union {
    uint64_t align;
    uint8_t bytes[JOB_BYTES];
  } before;
  memcpy(before.bytes, job->data, job->capacity);
  munit_assert_int(TC_FFI_piv_link_secure(job), ==, TC_FFI_STATE);
  munit_assert_memory_equal(job->capacity, job->data, before.bytes);
}

/* Select the PIV application and establish secure messaging on job. */
static void secured_link(const TC_FFI_workspace* job, TC_APDU_transport* transport,
                         const struct tc_sm_fixture* fixture)
{
  static const uint8_t host_id[8] = {0};
  uint8_t peer[TC_FFI_PIV_PEER_BYTES];
  size_t row[TC_FFI_PIV_APPLICATION_ENTRIES], length = 0;
  char apt[160];
  const TC_FFI_entropy entropy = {scalar_one, NULL};
  tc_sm_card_init(&card);
  memcpy(apt, APT("00"), sizeof APT("00"));
  memcpy(strstr(apt, "AC068001") + 8, fixture->suite == TC_PIV_SM_CS2 ? "27" : "2E", 2);
  size_t select_length = 0;
  munit_assert_true(tc_test_hex_decode(apt, TC_TEST_HEX_SEPARATED, select_bytes,
                                       sizeof select_bytes, &select_length));
  card.select_answer = (TC_bytes){select_bytes, select_length};
  *transport = tc_sm_card_transport(&card);
  munit_assert_int(
      TC_FFI_piv_link_init(job, transmit, transport, TC_FFI_APDU_SHORT, 1, 0, 1000, 0, 0, 0), ==,
      TC_FFI_OK);
  munit_assert_int(TC_FFI_piv_select(job, TC_PIV_APPLICATION_PIV, 0,
                                     (TC_FFI_workspace){response, sizeof response}, row,
                                     TC_FFI_PIV_APPLICATION_ENTRIES),
                   ==, TC_FFI_OK);
  memcpy(key_bytes, fixture->response.data, fixture->response.length);
  key_bytes[fixture->response.length] = 0x90;
  key_bytes[fixture->response.length + 1] = 0x00;
  card.key_command = fixture->request;
  card.key_answer = (TC_bytes){key_bytes, fixture->response.length + 2};
  munit_assert_int(TC_FFI_piv_sm_key_request(job, (uint32_t)fixture->suite,
                                             (TC_FFI_bytes){host_id, sizeof host_id}, &entropy,
                                             (TC_FFI_workspace){peer, sizeof peer}, &length),
                   ==, TC_FFI_OK);
  /* Securing the link needs a finished session. */
  expect_secure_out_of_phase(job);
  munit_assert_int(TC_PIV_SM_finish(ffi_piv_link_sm(job), ffi_piv_link_peer(job),
                                    fixture->public_key, ffi_piv_link_sm_workspace(job)),
                   ==, TC_OK);
  tc_sm_card_keys(&card, fixture->material);
  munit_assert_int(TC_FFI_piv_link_secure(job), ==, TC_FFI_OK);
  /* A link is secured once. */
  expect_secure_out_of_phase(job);
}

/* Secure messaging decrypts behind the 87 header. The host contract places the
 * object at the start of response. */
TC_TEST(secured_get_data)
{
  static const uint8_t tag[] = {0x5f, 0xc1, 0x02};
  static const uint8_t object[] = {0x53, 0x04, 0x30, 0x02, 0x01, 0x02};
  static const uint32_t suites[] = {TC_FFI_PIV_SM_CS2, TC_FFI_PIV_SM_CS7};
  munit_assert_size(TC_FFI_piv_link_size(), <=, sizeof storage.bytes);
  const TC_FFI_workspace job = {storage.bytes, TC_FFI_piv_link_size()};
  for (size_t i = 0; i < sizeof suites / sizeof *suites; ++i) {
    TC_APDU_transport transport;
    size_t written = 0;
    secured_link(&job, &transport, fixture_for(suites[i]));
    memcpy(card.answer, object, sizeof object);
    card.answer_length = sizeof object;
    memset(response, 0xee, sizeof response);
    munit_assert_int(TC_FFI_piv_get_data(&job, (TC_FFI_bytes){tag, sizeof tag},
                                         (TC_FFI_workspace){response, sizeof response}, &written),
                     ==, TC_FFI_OK);
    munit_assert_size(written, ==, sizeof object);
    munit_assert_memory_equal(sizeof object, response, object);
    munit_assert_true(tc_test_all_zero(response + written, sizeof response - written));
    munit_assert_int(TC_FFI_piv_link_clear(&job), ==, TC_FFI_OK);
    munit_assert_true(tc_test_all_zero(job.data, job.capacity));
  }
  return MUNIT_OK;
}
#endif

static MunitTest tests[] = {
#if TC_TEST_SM_FIXTURES && TC_ENABLE_PIV_SM_APDU
    {"/secured_get_data", secured_get_data, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ffi/piv-link", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char** argv)
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
