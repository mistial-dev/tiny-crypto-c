/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* The host ABI object state rule. Every caller-owned object reports STATE for a
 * well-formed workspace that holds no live object for the call, whether it was
 * never initialized, cleared, finished or aborted, and ARGUMENT for a
 * malformed workspace. A STATE refusal writes nothing. */
#include "munit.h"
#include "test_util.h"
#include <tiny_crypto/ffi.h>
#include <stdio.h>
#include <string.h>

enum { STORAGE_BYTES = 1 << 19, CANARY = 0xa7 };

static union {
  uint64_t align;
  void* pointer;
  uint8_t bytes[STORAGE_BYTES];
} storage, second;

static uint8_t saved[STORAGE_BYTES];
static uint8_t out[1024];
static size_t words[64];
static int failures;

static void expect(int line, int32_t actual, int32_t wanted)
{
  if (actual != wanted) {
    fprintf(stderr, "host_state.c:%d: status %d, expected %d\n", line, (int)actual, (int)wanted);
    ++failures;
  }
}

/* A refused call leaves the object storage and the outputs unchanged. */
static void expect_refused(int line, int32_t actual, const TC_FFI_workspace* object)
{
  expect(line, actual, TC_FFI_STATE);
  if (memcmp(saved, object->data, object->capacity)) {
    fprintf(stderr, "host_state.c:%d: a refused call changed the object\n", line);
    ++failures;
  }
  for (size_t i = 0; i < sizeof out; ++i)
    if (out[i] != CANARY) {
      fprintf(stderr, "host_state.c:%d: a refused call wrote output\n", line);
      ++failures;
      break;
    }
}

static void snapshot(const TC_FFI_workspace* object)
{
  memcpy(saved, object->data, object->capacity);
  memset(out, CANARY, sizeof out);
}

#define EXPECT(call, wanted) expect(__LINE__, (call), (wanted))
#define OK(call) EXPECT((call), TC_FFI_OK)
#define REFUSED(object, call)                                                                      \
  do {                                                                                             \
    snapshot(object);                                                                              \
    expect_refused(__LINE__, (call), (object));                                                    \
  } while (0)

static TC_FFI_workspace zeroed(size_t size)
{
  munit_assert_size(size, <=, sizeof storage.bytes);
  memset(storage.bytes, 0, sizeof storage.bytes);
  return (TC_FFI_workspace){storage.bytes, size};
}

static TC_FFI_bytes bytes(const void* data, size_t length)
{
  return (TC_FFI_bytes){data, length};
}

static TC_FFI_buffer buffer(size_t capacity)
{
  return (TC_FFI_buffer){out, capacity};
}

static TC_FFI_workspace area(size_t offset, size_t capacity)
{
  return (TC_FFI_workspace){out + offset, capacity};
}

static int32_t TC_FFI_CALL fill(void* context, uint8_t* data, size_t length)
{
  (void)context;
  memset(data, 0x5a, length);
  return TC_FFI_OK;
}

static int32_t TC_FFI_CALL no_card(void* context, const uint8_t* command, size_t length,
                                   uint8_t* response, size_t capacity, size_t* written)
{
  (void)context;
  (void)command;
  (void)length;
  (void)response;
  (void)capacity;
  (void)written;
  return TC_FFI_IO;
}

static const uint8_t zeros[256];
static const TC_FFI_entropy entropy = {fill, NULL};
static const TC_FFI_bytes nothing = {NULL, 0};

static MunitResult finish(int before)
{
  return failures == before ? MUNIT_OK : MUNIT_FAIL;
}

TC_TEST(digest_streams)
{
  const int before = failures;
  const size_t size = TC_FFI_hash_workspace_size(TC_FFI_SHA256);
  const size_t mac = TC_FFI_mac_stream_workspace_size(TC_FFI_HMAC_SHA256);
  if (!size || !mac)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  REFUSED(&ws, TC_FFI_hash_update(&ws, bytes(zeros, 4)));
  REFUSED(&ws, TC_FFI_hash_final(&ws, buffer(32)));
  OK(TC_FFI_hash_init(TC_FFI_SHA256, &ws));
  OK(TC_FFI_hash_final(&ws, buffer(32)));
  REFUSED(&ws, TC_FFI_hash_update(&ws, bytes(zeros, 4)));
  OK(TC_FFI_hash_init(TC_FFI_SHA256, &ws));
  OK(TC_FFI_hash_clear(&ws));
  REFUSED(&ws, TC_FFI_hash_final(&ws, buffer(32)));
  /* A digest is no live MAC, and a MAC is no live digest. */
  OK(TC_FFI_hash_init(TC_FFI_SHA256, &ws));
  REFUSED(&ws, TC_FFI_mac_stream_update(&ws, bytes(zeros, 4)));
  OK(TC_FFI_hash_update(&ws, bytes(zeros, 4)));
  ws = zeroed(mac);
  OK(TC_FFI_mac_stream_init(TC_FFI_HMAC_SHA256, bytes(zeros, 32), &ws));
  REFUSED(&ws, TC_FFI_hash_update(&ws, bytes(zeros, 4)));
  if (TC_FFI_kmac256_workspace_size()) {
    REFUSED(&ws, TC_FFI_kmac256_final(&ws, TC_FFI_MAC_DEFAULT, buffer(32)));
    ws = zeroed(TC_FFI_kmac256_workspace_size());
    REFUSED(&ws, TC_FFI_kmac256_final(&ws, TC_FFI_MAC_DEFAULT, buffer(32)));
    OK(TC_FFI_kmac256_init(bytes(zeros, 32), nothing, &ws));
    REFUSED(&ws, TC_FFI_mac_stream_final(&ws, buffer(32)));
  }
  ws.data = NULL;
  EXPECT(TC_FFI_hash_update(&ws, bytes(zeros, 4)), TC_FFI_ARGUMENT);
  return finish(before);
}

TC_TEST(cipher_streams)
{
  const int before = failures;
  const size_t size = TC_FFI_cipher_workspace_size(TC_FFI_AES_CBC, TC_FFI_ENCRYPT, 16);
  const size_t gcm = TC_FFI_gcm_workspace_size(16);
  if (!size || !gcm)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  REFUSED(&ws, TC_FFI_cipher_update(&ws, buffer(16)));
  REFUSED(&ws, TC_FFI_cipher_set_iv(&ws, bytes(zeros, 16)));
  OK(TC_FFI_cipher_init(TC_FFI_AES_CBC, TC_FFI_ENCRYPT, bytes(zeros, 16), &ws));
  /* CBC needs an IV before the first block. */
  snapshot(&ws);
  memset(out, 0, 16);
  EXPECT(TC_FFI_cipher_update(&ws, buffer(16)), TC_FFI_STATE);
  OK(TC_FFI_cipher_clear(&ws));
  REFUSED(&ws, TC_FFI_cipher_update(&ws, buffer(16)));

  ws = zeroed(gcm);
  REFUSED(&ws, TC_FFI_gcm_update(&ws, buffer(16)));
  REFUSED(&ws, TC_FFI_gcm_finish(&ws, buffer(16)));
  OK(TC_FFI_gcm_init(TC_FFI_AEAD_DEFAULT, bytes(zeros, 16), bytes(zeros, 12), 16, &ws));
  REFUSED(&ws, TC_FFI_cipher_update(&ws, buffer(16)));
  memset(out, 0, 16);
  OK(TC_FFI_gcm_update(&ws, buffer(16)));
  REFUSED(&ws, TC_FFI_gcm_aad_update(&ws, bytes(zeros, 4)));
  OK(TC_FFI_gcm_finish(&ws, buffer(16)));
  REFUSED(&ws, TC_FFI_gcm_finish(&ws, buffer(16)));
  ws = zeroed(size);
  OK(TC_FFI_cipher_init(TC_FFI_AES_CBC, TC_FFI_ENCRYPT, bytes(zeros, 16), &ws));
  REFUSED(&ws, TC_FFI_gcm_update(&ws, buffer(16)));
  return finish(before);
}

static int32_t TC_FFI_CALL discard_event(void* context, uint32_t kind, size_t offset, size_t depth,
                                         const uint8_t* data, size_t length, const size_t* header)
{
  (void)context;
  (void)kind;
  (void)offset;
  (void)depth;
  (void)data;
  (void)length;
  (void)header;
  return TC_FFI_OK;
}

TC_TEST(tlv_stream)
{
  const int before = failures;
  static const uint8_t element[] = {0x04, 0x01, 0xaa};
  const TC_FFI_limits limits = {64, 64, 16, 8};
  const size_t size = TC_FFI_tlv_stream_size();
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  REFUSED(&ws, TC_FFI_tlv_stream_feed(&ws, bytes(element, 3), discard_event, NULL));
  REFUSED(&ws, TC_FFI_tlv_stream_finish(&ws));
  OK(TC_FFI_tlv_stream_init(&ws, TC_FFI_TLV_DER, limits));
  OK(TC_FFI_tlv_stream_feed(&ws, bytes(element, 3), discard_event, NULL));
  OK(TC_FFI_tlv_stream_finish(&ws));
  REFUSED(&ws, TC_FFI_tlv_stream_feed(&ws, bytes(element, 3), discard_event, NULL));
  OK(TC_FFI_tlv_stream_finish(&ws));
  return finish(before);
}

TC_TEST(drbg)
{
  const int before = failures;
  const size_t size = TC_FFI_drbg_size();
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  const TC_FFI_workspace output = area(0, 16);
  REFUSED(&ws, TC_FFI_drbg_reseed(&ws, &entropy, nothing));
  REFUSED(&ws, TC_FFI_drbg_generate(&ws, &entropy, output, 0, nothing));
  REFUSED(&ws, TC_FFI_drbg_random(&ws, &entropy, output));
  const int32_t status = TC_FFI_drbg_instantiate(&ws, &entropy, TC_FFI_DRBG_HMAC, TC_FFI_SHA256, 0,
                                                 0, 0, 32, 1000, nothing, nothing);
  if (status == TC_FFI_UNSUPPORTED)
    return finish(before);
  OK(status);
  /* Instantiation replaces a live generator, as TC_DRBG_instantiate does. */
  OK(TC_FFI_drbg_instantiate(&ws, &entropy, TC_FFI_DRBG_HMAC, TC_FFI_SHA256, 0, 0, 0, 32, 1000,
                             nothing, nothing));
  OK(TC_FFI_drbg_clear(&ws));
  REFUSED(&ws, TC_FFI_drbg_generate(&ws, &entropy, output, 0, nothing));
  return finish(before);
}

TC_TEST(apdu_channel)
{
  const int before = failures;
  const size_t size = TC_FFI_apdu_channel_size(TC_FFI_APDU_SHORT, 16, 64);
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  TC_FFI_bytes* frame = (TC_FFI_bytes*)(void*)out;
  size_t* offered = (size_t*)(void*)(out + 64);
  uint16_t* sw = (uint16_t*)(void*)(out + 96);
  for (int pass = 0; pass < 2; ++pass) {
    REFUSED(&ws, TC_FFI_apdu_channel_restrict(&ws, 0, 0, 0));
    REFUSED(&ws, TC_FFI_apdu_channel_exchanges_left(&ws, words));
    REFUSED(&ws, TC_FFI_apdu_exchange_begin(&ws, 0, 0xa4, 4, 0, nothing, 0, TC_FFI_APDU_STANDARD,
                                            frame, offered));
    REFUSED(&ws, TC_FFI_apdu_exchange_resume(&ws, bytes(zeros, 2), frame, offered, sw));
    REFUSED(&ws, TC_FFI_apdu_exchange_abort(&ws));
    OK(TC_FFI_apdu_channel_clear(&ws));
    /* The second pass runs on a cleared channel. */
    OK(TC_FFI_apdu_channel_init(&ws, TC_FFI_APDU_SHORT, 4, 16, 64));
    REFUSED(&ws, TC_FFI_apdu_exchange_resume(&ws, bytes(zeros, 2), frame, offered, sw));
    OK(TC_FFI_apdu_channel_clear(&ws));
  }
  ws.capacity = 1;
  EXPECT(TC_FFI_apdu_channel_exchanges_left(&ws, words), TC_FFI_ARGUMENT);
  EXPECT(TC_FFI_apdu_channel_clear(&ws), TC_FFI_ARGUMENT);
  return finish(before);
}

TC_TEST(piv_link)
{
  const int before = failures;
  const size_t size = TC_FFI_piv_link_size();
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  const TC_FFI_workspace response = area(0, 128);
  size_t* row = (size_t*)(void*)(out + 256);
  uint32_t* mode = (uint32_t*)(void*)(out + 512);
  uint32_t work = 1000;
  size_t units = 1000;
  static const uint8_t tag[] = {0x5f, 0xc1, 0x02};
  const TC_FFI_limits limits = {64, 64, 16, 8};
  static const uint32_t policy[9];
  REFUSED(&ws, TC_FFI_piv_link_info(&ws, row, 9));
  const int32_t select = TC_FFI_piv_select(&ws, 1, 0, response, row, 16);
  if (select != TC_FFI_UNSUPPORTED)
    REFUSED(&ws, TC_FFI_piv_select(&ws, 1, 0, response, row, 16));
  const int32_t data = TC_FFI_piv_get_data(&ws, bytes(tag, 3), response, row);
  if (data != TC_FFI_UNSUPPORTED)
    REFUSED(&ws, TC_FFI_piv_get_data(&ws, bytes(tag, 3), response, row));
  REFUSED(&ws, TC_FFI_piv_reference(&ws, 0x80, 0, nothing, 0, row, 4));
  REFUSED(&ws, TC_FFI_piv_link_secure(&ws));
  REFUSED(&ws, TC_FFI_piv_link_unsecure(&ws));
  REFUSED(&ws, TC_FFI_piv_link_sm_peer_matches(&ws, bytes(zeros, 4)));
  REFUSED(&ws, TC_FFI_piv_discovery_get(&ws, 0, response));
  REFUSED(&ws, TC_FFI_piv_vci_establish(&ws, bytes(zeros, 8), mode));
  REFUSED(&ws, TC_FFI_piv_sm_key_request(&ws, TC_FFI_PIV_SM_CS2, bytes(zeros, 8), &entropy,
                                         area(0, 1024), row));
  const int32_t authenticated = TC_FFI_piv_sm_authenticate_response(
      &ws, bytes(zeros, 4), bytes(zeros, 4), nothing, limits, &units);
  if (authenticated != TC_FFI_UNSUPPORTED)
    EXPECT(authenticated, TC_FFI_STATE);
  const int32_t proof =
      TC_FFI_piv_key_prove(&ws, bytes(zeros, 4), policy, 0x9a, limits, &entropy, &work);
  if (proof != TC_FFI_UNSUPPORTED)
    EXPECT(proof, TC_FFI_STATE);
  const int32_t read =
      TC_FFI_piv_inventory_read(&ws, 0, 64, &units, area(0, 128), words, sizeof words / 8);
  if (read != TC_FFI_UNSUPPORTED)
    EXPECT(read, TC_FFI_STATE);

  OK(TC_FFI_piv_link_init(&ws, no_card, NULL, TC_FFI_APDU_SHORT, 0, 0, 8, 0, 0, 0));
  /* Before SELECT the link refuses card commands with its documented status. */
  if (data != TC_FFI_UNSUPPORTED)
    EXPECT(TC_FFI_piv_get_data(&ws, bytes(tag, 3), response, row), TC_FFI_REFUSED);
  /* A live link without secure messaging has no peer. */
  REFUSED(&ws, TC_FFI_piv_link_sm_peer_matches(&ws, bytes(zeros, 4)));
  REFUSED(&ws, TC_FFI_piv_link_secure(&ws));
  OK(TC_FFI_piv_link_clear(&ws));
  REFUSED(&ws, TC_FFI_piv_link_info(&ws, row, 9));
  ws.capacity = 1;
  EXPECT(TC_FFI_piv_link_info(&ws, row, 9), TC_FFI_ARGUMENT);
  return finish(before);
}

TC_TEST(piv_sm)
{
  const int before = failures;
  const size_t size = TC_FFI_piv_sm_workspace_size();
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  size_t* written = (size_t*)(void*)(out + 512);
  for (int pass = 0; pass < 2; ++pass) {
    REFUSED(&ws, TC_FFI_piv_sm_finish(&ws, bytes(zeros, 4), bytes(zeros, 16), bytes(zeros, 16), 0,
                                      bytes(zeros, 65)));
    REFUSED(&ws, TC_FFI_piv_sm_peer_matches(&ws, bytes(zeros, 4)));
    REFUSED(&ws, TC_FFI_piv_sm_protect(&ws, bytes(zeros, 4), nothing, nothing, area(0, 32),
                                       area(64, 8)));
    REFUSED(&ws, TC_FFI_piv_sm_unprotect(&ws, bytes(zeros, 16), nothing, nothing, bytes(zeros, 8),
                                         area(0, 32), written));
    if (TC_FFI_piv_sm_begin(&ws, TC_FFI_PIV_SM_CS2, bytes(zeros, 8), &entropy, area(0, 128)) ==
        TC_FFI_OK)
      REFUSED(&ws, TC_FFI_piv_sm_peer_matches(&ws, bytes(zeros, 4)));
    OK(TC_FFI_piv_sm_clear(&ws));
  }
  return finish(before);
}

TC_TEST(scp03_keys)
{
  const int before = failures;
  const size_t size = TC_FFI_scp03_keys_size();
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  const TC_FFI_workspace tag = area(0, 16), next = area(32, 16), data = area(64, 32);
  size_t* written = (size_t*)(void*)(out + 512);
  for (int pass = 0; pass < 2; ++pass) {
    REFUSED(&ws, TC_FFI_scp03_cryptogram(&ws, TC_FFI_SCP_HOST, tag));
    REFUSED(&ws, TC_FFI_scp03_verify_cryptogram(&ws, TC_FFI_SCP_CARD, bytes(zeros, 8)));
    REFUSED(&ws,
            TC_FFI_scp03_command_mac(&ws, bytes(zeros, 16), bytes(zeros, 4), nothing, tag, next));
    REFUSED(&ws, TC_FFI_scp03_response_mac(&ws, bytes(zeros, 16), nothing, 0x9000, tag));
    REFUSED(&ws, TC_FFI_scp03_encrypt(&ws, TC_FFI_SCP_HOST, 1, bytes(zeros, 4), data, written));
    REFUSED(&ws, TC_FFI_scp03_decrypt(&ws, TC_FFI_SCP_HOST, 1, data, written));
    OK(TC_FFI_scp03_keys_clear(&ws));
  }
  ws.capacity = size - 1;
  EXPECT(TC_FFI_scp03_cryptogram(&ws, TC_FFI_SCP_HOST, tag), TC_FFI_ARGUMENT);
  return finish(before);
}

/* Every call of one AES session family on a workspace with no live session of
 * that family. */
static void refused_aes_session(const TC_FFI_workspace* ws, int scp11)
{
  uint8_t* cla = out;
  uint32_t* ne = (uint32_t*)(void*)(out + 8);
  size_t* written = (size_t*)(void*)(out + 16);
  const TC_FFI_buffer data = {out + 64, 64};
  if (!scp11) {
    const TC_FFI_workspace command = area(128, 64);
    REFUSED(ws, TC_FFI_scp03_session_begin_rmac(ws, 0x10));
    REFUSED(ws, TC_FFI_scp03_session_end_rmac(ws));
    const int32_t host = TC_FFI_scp03_host_external_command(ws, 0x84, 0x33, &command, written);
    if (host != TC_FFI_UNSUPPORTED) {
      EXPECT(host, TC_FFI_STATE);
      REFUSED(ws, TC_FFI_scp03_host_external_finish(ws, 0x9000));
    }
    const int32_t card =
        TC_FFI_scp03_card_external_accept(ws, 0x84, 0x82, 0x33, 0, bytes(zeros, 16));
    if (card != TC_FFI_UNSUPPORTED)
      EXPECT(card, TC_FFI_STATE);
  }
  REFUSED(ws,
          (scp11 ? TC_FFI_scp11_session_response_ne : TC_FFI_scp03_session_response_ne)(ws, 0, ne));
  REFUSED(ws, (scp11 ? TC_FFI_scp11_message_capacity : TC_FFI_scp03_message_capacity)(
                  ws, TC_FFI_SCP_COMMAND_PROTECT, 0, 4, written));
  REFUSED(ws, (scp11 ? TC_FFI_scp11_command_protect : TC_FFI_scp03_command_protect)(
                  ws, cla, 0xe2, 0, 0, bytes(zeros, 4), data, written));
  REFUSED(ws, (scp11 ? TC_FFI_scp11_command_unprotect : TC_FFI_scp03_command_unprotect)(
                  ws, cla, 0xe2, 0, 0, bytes(zeros, 16), data, written));
  REFUSED(ws, (scp11 ? TC_FFI_scp11_response_protect
                     : TC_FFI_scp03_response_protect)(ws, 0x9000, bytes(zeros, 4), data, written));
  REFUSED(ws, (scp11 ? TC_FFI_scp11_response_unprotect : TC_FFI_scp03_response_unprotect)(
                  ws, 0x9000, bytes(zeros, 16), data, written));
}

TC_TEST(aes_sessions)
{
  const int before = failures;
  const size_t size = TC_FFI_scp03_session_size(16);
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  refused_aes_session(&ws, 0);
  const int has_scp11 = TC_FFI_scp11_session_size(16) != 0;
  if (has_scp11)
    refused_aes_session(&ws, 1);
  const TC_FFI_scp03_configuration configuration = {0x70, {zeros, 16}, {zeros, 16}};
  const TC_FFI_scp03_challenges challenges = {{zeros, 8}, {zeros, 8}};
  const TC_FFI_workspace cryptogram = area(0, 16);
  const int32_t begun =
      TC_FFI_scp03_card_begin(&ws, &configuration, &challenges, &cryptogram, words);
  if (begun == TC_FFI_UNSUPPORTED)
    return finish(before);
  OK(begun);
  if (has_scp11) {
    refused_aes_session(&ws, 1);
    REFUSED(&ws, TC_FFI_scp11_session_clear(&ws));
    REFUSED(&ws, TC_FFI_scp11_session_abort(&ws));
  }
  OK(TC_FFI_scp03_session_abort(&ws));
  REFUSED(&ws,
          TC_FFI_scp03_command_protect(&ws, out, 0xe2, 0, 0, bytes(zeros, 4),
                                       (TC_FFI_buffer){out + 64, 64}, (size_t*)(void*)(out + 16)));
  OK(TC_FFI_scp03_session_clear(&ws));
  refused_aes_session(&ws, 0);
  ws.data = NULL;
  EXPECT(TC_FFI_scp03_session_end_rmac(&ws), TC_FFI_ARGUMENT);
  return finish(before);
}

static void refused_tdea_session(const TC_FFI_workspace* ws)
{
  const TC_FFI_scp_tdea_command command = {0x80, 0xe2, 0, 0, {zeros, 4}};
  TC_FFI_scp_tdea_command* result = (TC_FFI_scp_tdea_command*)(void*)out;
  const TC_FFI_workspace output = area(64, 64);
  size_t* written = (size_t*)(void*)(out + 256);
  uint16_t* sw = (uint16_t*)(void*)(out + 300);
  int32_t status = TC_FFI_scp_tdea_host_verify(ws, bytes(zeros, 8));
  if (status != TC_FFI_UNSUPPORTED) {
    EXPECT(status, TC_FFI_STATE);
    REFUSED(ws, TC_FFI_scp_tdea_host_external_command(ws, 0x84, 1, output, result));
    REFUSED(ws, TC_FFI_scp_tdea_host_external_finish(ws, 0x9000));
    REFUSED(ws, TC_FFI_scp_tdea_command_protect(ws, &command, output, written));
  }
  status = TC_FFI_scp_tdea_card_cryptogram(ws, output);
  if (status != TC_FFI_UNSUPPORTED) {
    EXPECT(status, TC_FFI_STATE);
    REFUSED(ws, TC_FFI_scp_tdea_card_external_accept(ws, &command));
    REFUSED(ws, TC_FFI_scp_tdea_command_unprotect(ws, bytes(zeros, 16), output, result));
  }
  status = TC_FFI_scp02_response_protect(ws, &command, nothing, 0x9000, output, written);
  if (status != TC_FFI_UNSUPPORTED)
    EXPECT(status, TC_FFI_STATE);
  status = TC_FFI_scp02_response_unprotect(ws, &command, bytes(zeros, 16), output, written, sw);
  if (status != TC_FFI_UNSUPPORTED)
    EXPECT(status, TC_FFI_STATE);
  REFUSED(ws, TC_FFI_scp_tdea_session_abort(ws));
}

TC_TEST(tdea_sessions)
{
  const int before = failures;
  const size_t size = TC_FFI_scp_tdea_session_size(TC_FFI_SCP02);
  if (!size || !TC_FFI_scp_tdea_session_size(TC_FFI_SCP01))
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  refused_tdea_session(&ws);
  /* The default build rejects weak and degenerate TDEA bundles. */
  static const uint8_t key[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                  0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01};
  const TC_FFI_scp_tdea_configuration configuration = {TC_FFI_SCP01, TC_FFI_SCP_CARD, 0x05,
                                                       {key, 16},    {key, 16},       {key, 16}};
  TC_FFI_scp_tdea_configuration keys = configuration;
  keys.data_encryption_key = nothing;
  /* Equal halves of SCP01 derivation data give a degenerate session key. */
  static const uint8_t card[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  static const uint8_t host[8] = {9, 10, 11, 12, 13, 14, 15, 16};
  const TC_FFI_scp_tdea_challenges challenges = {{card, 8}, {host, 8}, nothing, nothing};
  TC_FFI_scp_tdea_configuration init = configuration;
  init.data_encryption_key = nothing;
  OK(TC_FFI_scp_tdea_session_init(&ws, &init, &challenges));
  /* Standalone keys need a free workspace, and another protocol's session
   * stays. */
  REFUSED(&ws, TC_FFI_scp_tdea_derive_keys(&ws, &keys, &challenges));
  TC_FFI_scp_tdea_configuration other = keys;
  other.protocol = TC_FFI_SCP02;
  REFUSED(&ws, TC_FFI_scp_tdea_session_init(&ws, &other, &challenges));
  /* A copied session is no live session at its new address. */
  memcpy(second.bytes, ws.data, size);
  const TC_FFI_workspace copy = {second.bytes, size};
  refused_tdea_session(&copy);
  OK(TC_FFI_scp_tdea_session_clear(&ws));
  refused_tdea_session(&ws);
  return finish(before);
}

TC_TEST(osdp_session)
{
  const int before = failures;
  const size_t size = TC_FFI_osdp_sc_session_size();
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  size_t* written = (size_t*)(void*)(out + 512);
  for (int pass = 0; pass < 2; ++pass) {
    REFUSED(&ws, TC_FFI_osdp_sc_acu_verify(&ws, bytes(zeros, 8), bytes(zeros, 16), area(0, 16)));
    REFUSED(&ws, TC_FFI_osdp_sc_pd_complete(&ws, bytes(zeros, 16), area(0, 16)));
    REFUSED(&ws, TC_FFI_osdp_sc_acu_complete(&ws, bytes(zeros, 16)));
    REFUSED(&ws,
            TC_FFI_osdp_sc_seal(&ws, bytes(zeros, 4), bytes(zeros, 4), area(0, 32), area(64, 4)));
    REFUSED(&ws, TC_FFI_osdp_sc_open(&ws, bytes(zeros, 4), bytes(zeros, 16), bytes(zeros, 4),
                                     area(0, 32), written));
    OK(TC_FFI_osdp_sc_clear(&ws));
  }
  return finish(before);
}

TC_TEST(signature_jobs)
{
  const int before = failures;
  const size_t challenge = TC_FFI_key_challenge_size(91);
  uint32_t* work = (uint32_t*)(void*)out;
  if (challenge) {
    TC_FFI_workspace ws = zeroed(challenge);
    uint32_t units = 1000;
    REFUSED(&ws, TC_FFI_key_challenge_verify(&ws, bytes(zeros, 64), &units));
    OK(TC_FFI_key_challenge_clear(&ws));
    REFUSED(&ws, TC_FFI_key_challenge_verify(&ws, bytes(zeros, 64), &units));
  }
  const size_t keygen = TC_FFI_rsa_keygen_size(2048);
  if (keygen) {
    TC_FFI_workspace ws = zeroed(keygen);
    uint32_t units = 1000;
    REFUSED(&ws, TC_FFI_rsa_keygen_step(&ws, &entropy, area(0, 1024), &units));
    OK(TC_FFI_rsa_keygen_init(&ws, 2048, 10, 10));
    REFUSED(&ws, TC_FFI_rsa_keygen_init(&ws, 2048, 10, 10));
    OK(TC_FFI_rsa_keygen_clear(&ws));
    REFUSED(&ws, TC_FFI_rsa_keygen_step(&ws, &entropy, area(0, 1024), &units));
  }
  const size_t prepared = TC_FFI_rsa_prepared_size(256);
  if (prepared) {
    TC_FFI_workspace ws = zeroed(prepared);
    REFUSED(&ws, TC_FFI_rsa_prepared_public_work(&ws, work));
    REFUSED(&ws, TC_FFI_rsa_verify_prepared(&ws, TC_FFI_RSA_V15, TC_FFI_SHA256, 0, 0,
                                            bytes(zeros, 32), bytes(zeros, 256)));
    OK(TC_FFI_rsa_prepared_clear(&ws));
    REFUSED(&ws, TC_FFI_rsa_prepared_public_work(&ws, work));
  }
  return finish(before);
}

TC_TEST(x509_store)
{
  const int before = failures;
  const size_t size = TC_FFI_x509_store_size(2, 256);
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  TC_FFI_trust records;
  size_t slot = 0, revision = 0;
  REFUSED(&ws, TC_FFI_x509_store_prepare(&ws, NULL, &slot));
  REFUSED(&ws, TC_FFI_x509_store_discard(&ws, 0));
  REFUSED(&ws, TC_FFI_x509_store_publish(&ws, 0, 0));
  REFUSED(&ws, TC_FFI_x509_store_acquire(&ws, &slot, &revision, &records));
  REFUSED(&ws, TC_FFI_x509_store_release(&ws, 0));
  OK(TC_FFI_x509_store_init(&ws, 2, 256));
  /* A store is initialized once. */
  REFUSED(&ws, TC_FFI_x509_store_init(&ws, 2, 256));
  EXPECT(TC_FFI_x509_store_acquire(&ws, &slot, &revision, &records), TC_FFI_END);
  /* A free slot holds nothing to discard, publish or release. */
  REFUSED(&ws, TC_FFI_x509_store_discard(&ws, 0));
  REFUSED(&ws, TC_FFI_x509_store_publish(&ws, 0, 0));
  REFUSED(&ws, TC_FFI_x509_store_release(&ws, 0));
  EXPECT(TC_FFI_x509_store_discard(&ws, 2), TC_FFI_ARGUMENT);
  OK(TC_FFI_x509_store_prepare(&ws, NULL, &slot));
  REFUSED(&ws, TC_FFI_x509_store_release(&ws, slot));
  OK(TC_FFI_x509_store_publish(&ws, slot, 0));
  REFUSED(&ws, TC_FFI_x509_store_discard(&ws, slot));
  REFUSED(&ws, TC_FFI_x509_store_publish(&ws, slot, 1));
  REFUSED(&ws, TC_FFI_x509_store_release(&ws, slot));
  return finish(before);
}

TC_TEST(twic_ccl_store)
{
  const int before = failures;
  static const uint8_t key[25] = {0x11};
  const size_t size = TC_FFI_twic_ccl_store_size(2, 4);
  if (!size)
    return MUNIT_SKIP;
  TC_FFI_workspace ws = zeroed(size);
  size_t slot = 0, revision = 0;
  uint64_t published = 0, received = 0;
  uint32_t listed = 0;
  REFUSED(&ws, TC_FFI_twic_ccl_store_prepare(&ws, 0, bytes(key, 25), 1, 2));
  REFUSED(&ws, TC_FFI_twic_ccl_store_publish(&ws, 0, 0));
  REFUSED(&ws, TC_FFI_twic_ccl_store_acquire(&ws, &slot, &revision, &published, &received));
  REFUSED(&ws, TC_FFI_twic_ccl_snapshot_contains(&ws, 0, bytes(key, 25), 8, &listed));
  REFUSED(&ws, TC_FFI_twic_ccl_store_release(&ws, 0));
  REFUSED(&ws, TC_FFI_twic_ccl_store_discard(&ws, 0));
  OK(TC_FFI_twic_ccl_store_init(&ws, 2, 4));
  REFUSED(&ws, TC_FFI_twic_ccl_store_init(&ws, 2, 4));
  EXPECT(TC_FFI_twic_ccl_store_acquire(&ws, &slot, &revision, &published, &received),
         TC_FFI_UNAVAILABLE);
  REFUSED(&ws, TC_FFI_twic_ccl_store_publish(&ws, 0, 0));
  REFUSED(&ws, TC_FFI_twic_ccl_snapshot_contains(&ws, 0, bytes(key, 25), 8, &listed));
  REFUSED(&ws, TC_FFI_twic_ccl_store_release(&ws, 0));
  REFUSED(&ws, TC_FFI_twic_ccl_store_discard(&ws, 0));
  OK(TC_FFI_twic_ccl_clear(&ws));
  REFUSED(&ws, TC_FFI_twic_ccl_store_release(&ws, 0));
  return finish(before);
}

static int32_t TC_FFI_CALL discard_record(void* context, const uint8_t* record)
{
  (void)context;
  (void)record;
  return TC_FFI_OK;
}

TC_TEST(twic_ccl_index_and_stream)
{
  const int before = failures;
  static const uint8_t key[25] = {0x11};
  static const uint8_t row[] = "11111111111111111111111111111111111111111111111111,29Feb2024\r\n";
  const size_t index = TC_FFI_twic_ccl_index_size(1);
  uint32_t listed = 0;
  if (index) {
    TC_FFI_workspace ws = zeroed(index);
    REFUSED(&ws, TC_FFI_twic_ccl_index_contains(&ws, bytes(key, 25), 8, &listed));
    OK(TC_FFI_twic_ccl_index_from_memory(&ws, bytes(key, 25), 1));
    REFUSED(&ws, TC_FFI_twic_ccl_index_from_memory(&ws, bytes(key, 25), 1));
    OK(TC_FFI_twic_ccl_clear(&ws));
    REFUSED(&ws, TC_FFI_twic_ccl_index_contains(&ws, bytes(key, 25), 8, &listed));
  }
  const size_t stream = TC_FFI_twic_ccl_stream_size();
  if (stream) {
    TC_FFI_workspace ws = zeroed(stream);
    REFUSED(&ws,
            TC_FFI_twic_ccl_stream_update(&ws, bytes(row, sizeof row - 1), discard_record, NULL));
    REFUSED(&ws, TC_FFI_twic_ccl_stream_finish(&ws));
    OK(TC_FFI_twic_ccl_stream_init(&ws, 256, 4));
    /* A live import is kept. */
    REFUSED(&ws, TC_FFI_twic_ccl_stream_init(&ws, 256, 4));
    OK(TC_FFI_twic_ccl_stream_update(&ws, bytes(row, sizeof row - 1), discard_record, NULL));
    OK(TC_FFI_twic_ccl_stream_finish(&ws));
    REFUSED(&ws,
            TC_FFI_twic_ccl_stream_update(&ws, bytes(row, sizeof row - 1), discard_record, NULL));
    OK(TC_FFI_twic_ccl_stream_finish(&ws));
    /* A rejected chunk aborts the import. */
    OK(TC_FFI_twic_ccl_stream_init(&ws, 256, 4));
    EXPECT(TC_FFI_twic_ccl_stream_update(&ws, bytes(row, 4), NULL, NULL), TC_FFI_ARGUMENT);
    REFUSED(&ws, TC_FFI_twic_ccl_stream_update(&ws, bytes(row, 4), discard_record, NULL));
    REFUSED(&ws, TC_FFI_twic_ccl_stream_finish(&ws));
    OK(TC_FFI_twic_ccl_clear(&ws));
    REFUSED(&ws, TC_FFI_twic_ccl_stream_finish(&ws));
  }
  return finish(before);
}

TC_TEST(x509_jobs)
{
  const int before = failures;
  const size_t crl = TC_FFI_x509_crl_prepare_size();
  size_t* row = (size_t*)(void*)out;
  size_t work = 1000;
  uint32_t complete = 0;
  if (crl) {
    TC_FFI_workspace ws = zeroed(crl);
    REFUSED(&ws, TC_FFI_x509_crl_prepared_info(&ws, row, 27));
    REFUSED(&ws, TC_FFI_x509_crl_prepared_match(&ws, 0, row, 15));
    const int32_t finished = TC_FFI_x509_crl_prepare_finish(&ws);
    if (finished != TC_FFI_UNSUPPORTED) {
      EXPECT(finished, TC_FFI_STATE);
      REFUSED(&ws, TC_FFI_x509_crl_prepare_step(&ws, NULL, NULL, 1, 1, &work, &complete));
    }
    const int32_t verified = TC_FFI_x509_crl_verify_prepared(&ws, bytes(zeros, 4), &work);
    if (verified != TC_FFI_UNSUPPORTED)
      EXPECT(verified, TC_FFI_STATE);
    OK(TC_FFI_x509_crl_prepare_clear(&ws));
    REFUSED(&ws, TC_FFI_x509_crl_prepared_info(&ws, row, 27));
    ws.capacity = 1;
    EXPECT(TC_FFI_x509_crl_prepared_info(&ws, row, 27), TC_FFI_ARGUMENT);
  }
  return finish(before);
}

#define TEST(name) {"/" #name, name, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}
static MunitTest tests[] = {TEST(digest_streams),
                            TEST(cipher_streams),
                            TEST(tlv_stream),
                            TEST(drbg),
                            TEST(apdu_channel),
                            TEST(piv_link),
                            TEST(piv_sm),
                            TEST(scp03_keys),
                            TEST(aes_sessions),
                            TEST(tdea_sessions),
                            TEST(osdp_session),
                            TEST(signature_jobs),
                            TEST(x509_store),
                            TEST(twic_ccl_store),
                            TEST(twic_ccl_index_and_stream),
                            TEST(x509_jobs),
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ffi/state", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char** argv)
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
