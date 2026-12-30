/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include "internal.h"
#include "iso9797_internal.h"
#include "mac_core_internal.h"
#include "scp_tdea_internal.h"

#if TC_SCP_TDEA_CORE
int tc_scp_span_is(TC_bytes span, size_t length)
{
  return span.length == length && tc_internal_span_valid(span.data, span.length);
}

int tc_scp_disjoint(const void* output, size_t length, TC_bytes input)
{
  return tc_internal_ranges_disjoint(output, length, input.data, input.length);
}

int tc_scp_tdea_storage_disjoint(const void* session, size_t session_size,
                                 const TC_SCP_TDEA_workspace* workspace, const TC_bytes* buffers,
                                 size_t buffer_count)
{
  if (workspace == NULL ||
      !tc_scp_disjoint(session, session_size,
                       (TC_bytes){(const uint8_t*)workspace, sizeof *workspace}))
    return 0;
  for (size_t i = 0; i < buffer_count; ++i) {
    if (!tc_internal_span_valid(buffers[i].data, buffers[i].length) ||
        !tc_scp_disjoint(session, session_size, buffers[i]) ||
        !tc_scp_disjoint(workspace, sizeof *workspace, buffers[i]))
      return 0;
  }
  return 1;
}

int tc_scp_tdea_io_disjoint(const void* session, size_t session_size,
                            const TC_SCP_TDEA_workspace* workspace, const TC_bytes* writes,
                            size_t write_count, const TC_bytes* inputs, size_t input_count)
{
  return tc_scp_tdea_storage_disjoint(session, session_size, workspace, writes, write_count) &&
         tc_scp_tdea_storage_disjoint(session, session_size, workspace, inputs, input_count) &&
         tc_internal_writes_disjoint(writes, write_count, inputs, input_count);
}

TC_status tc_scp_key_load(TC_SCP_TDEA_workspace* workspace, TC_bytes key)
{
  if (workspace == NULL || !tc_scp_span_is(key, 16))
    return TC_ERROR;
#if TC_DES_REJECT_WEAK_KEYS
  if (tc_des_bundle_is_rejected(key.data, key.length))
    return TC_ERROR;
#endif
  tc_des_schedule_key(workspace->key.schedule, key.data, key.length);
  return TC_OK;
}

void tc_scp_tdea_encrypt(TC_SCP_TDEA_workspace* workspace, uint8_t block[8])
{
  tc_des_encrypt_scheduled(workspace->key.schedule, block, 1);
}

#if TC_SCP01_ENABLE_HOST || TC_SCP_ENABLE_02
TC_status tc_scp_tdea_cbc_encrypt(TC_SCP_TDEA_workspace* workspace, uint8_t* data, size_t length)
{
  const tc_des_block_key key = {workspace->key.schedule, 1};
  const tc_block_cipher cipher = tc_des_block_cipher(&key);
  uint8_t iv[8] = {0};
  const TC_status status = tc_block_cbc_encrypt(&cipher, iv, data, length);
  TC_secure_zero(iv, sizeof iv);
  return status;
}

#endif

#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
TC_status tc_scp_tdea_cbc_decrypt(TC_SCP_TDEA_workspace* workspace, uint8_t* data, size_t length)
{
  const tc_des_block_key key = {workspace->key.schedule, 1};
  const tc_block_cipher cipher = tc_des_block_cipher_inverse(&key);
  uint8_t iv[8] = {0};
  const TC_status status = tc_block_cbc_decrypt(&cipher, iv, data, length);
  TC_secure_zero(iv, sizeof iv);
  return status;
}
#endif

static TC_status mac_blocks(const tc_block_cipher* cipher, uint8_t chain[8], TC_bytes data)
{
  for (size_t i = 0; i < data.length; i += 8)
    if (tc_mac_cbc_block(cipher, chain, data.data + i) != TC_OK)
      return TC_ERROR;
  return TC_OK;
}

static TC_status tdea_mac(TC_SCP_TDEA_workspace* workspace, TC_bytes data, const uint8_t iv[8],
                          int retail, uint8_t tag[8])
{
  if (!data.length || data.length % 8)
    return TC_ERROR;
  const TC_DES_key_bundle* bundle = &workspace->key;
  const TC_DES_round_key* schedule = bundle->schedule;
  const tc_des_block_key key = {schedule, !retail};
  const tc_block_cipher cipher = tc_des_block_cipher(&key);
  uint8_t chain[8];
  memcpy(chain, iv, sizeof chain);
  const TC_status status = mac_blocks(&cipher, chain, data);
  if (status == TC_OK) {
    if (retail)
      tc_des_retail_mac_finish(schedule, schedule, chain);
    memcpy(tag, chain, sizeof chain);
  }
  TC_secure_zero(chain, sizeof chain);
  return status;
}

TC_status tc_scp_full_mac(TC_SCP_TDEA_workspace* workspace, TC_bytes data, const uint8_t iv[8],
                          uint8_t tag[8])
{
  return tdea_mac(workspace, data, iv, 0, tag);
}

TC_status tc_scp_retail_mac(TC_SCP_TDEA_workspace* workspace, TC_bytes data, const uint8_t iv[8],
                            uint8_t tag[8])
{
  return tdea_mac(workspace, data, iv, 1, tag);
}

TC_status tc_scp_pad80(TC_bytes input, TC_buffer output, size_t prefix, size_t* written)
{
  size_t used;
  if (written == NULL || !tc_internal_span_valid(input.data, input.length) ||
      !tc_internal_span_valid(output.data, output.capacity) || prefix > SIZE_MAX - 8u ||
      input.length > SIZE_MAX - 8u - prefix)
    return TC_ERROR;
  used = (prefix + input.length + 8u) & ~(size_t)7u;
  if (used > output.capacity)
    return TC_ERROR;
  if (input.length != 0)
    memmove(output.data + prefix, input.data, input.length);
  tc_internal_iso9797_pad80_write(output.data + prefix + input.length,
                                  used - prefix - input.length);
  *written = used;
  return TC_OK;
}

/* The receive paths validate block alignment and length before these scans.
 * Return a candidate in the last block even when the encoding is invalid. */
#if TC_SCP01_ENABLE_CARD
int tc_scp01_clear_length(const uint8_t* data, size_t length, size_t* clear_length)
{
  const size_t candidate = data[0];
  const unsigned range = (candidate >= length - 8u) & (candidate < length) & (candidate != 0);
  const size_t valid_mask = (size_t)0 - range;
  const size_t plain = (candidate & valid_mask) | ((length - 8u) & ~valid_mask);
  unsigned difference = 0;
  for (size_t i = length - 8u; i < length; ++i) {
    const unsigned after_data = 0u - (unsigned)(i > plain);
    const unsigned marker = 0u - (unsigned)(i == plain + 1u);
    difference |= after_data & (data[i] ^ (marker & 0x80u));
  }
  *clear_length = plain;
  return (int)(range & (difference == 0));
}

#endif

/* Decryption stages payload at scratch + 5. The unpadded length is within
 * its last block, so the MAC transcript needs either wire_length bytes or
 * one more block. Compute both candidates before selecting the result. */
static TC_status command_mac_encrypted(TC_SCP_TDEA_workspace* workspace, size_t plain_length,
                                       size_t wire_length, int retail, uint8_t iv[8],
                                       uint8_t tag[8])
{
  uint8_t* message = workspace->scratch;
  uint8_t shorter[8];
  const size_t total = wire_length + 8u;
  const unsigned use_longer = 0u - (unsigned)(5u + plain_length >= wire_length);
  memset(message + 5u + wire_length, 0, 3);
  for (size_t i = 5; i < total; ++i) {
    const unsigned keep = 0u - (unsigned)(i < 5u + plain_length);
    const unsigned mark = 0u - (unsigned)(i == 5u + plain_length);
    message[i] = (uint8_t)((message[i] & keep) | (0x80u & mark));
  }
  const TC_DES_key_bundle* bundle = &workspace->key;
  const TC_DES_round_key* schedule = bundle->schedule;
  const tc_des_block_key key = {schedule, !retail};
  const tc_block_cipher cipher = tc_des_block_cipher(&key);
  if (mac_blocks(&cipher, iv, (TC_bytes){message, wire_length}) != TC_OK)
    return TC_ERROR;
  memcpy(shorter, iv, sizeof shorter);
  const TC_status status = tc_mac_cbc_block(&cipher, iv, message + wire_length);
  if (status == TC_OK) {
    if (retail) {
      tc_des_retail_mac_finish(schedule, schedule, shorter);
      tc_des_retail_mac_finish(schedule, schedule, iv);
    }
    for (size_t i = 0; i < sizeof shorter; ++i)
      tag[i] = (uint8_t)((iv[i] & use_longer) | (shorter[i] & ~use_longer));
  }
  TC_secure_zero(shorter, sizeof shorter);
  return status;
}

TC_SCP_result tc_scp_command_mac(TC_SCP_TDEA_workspace* workspace, TC_bytes key,
                                 const uint8_t chain[8], TC_SCP_command command, int retail,
                                 int encrypt_icv, int unmodified, size_t wire_length,
                                 uint8_t tag[8])
{
  uint8_t* message = workspace->scratch;
  uint8_t iv[8];
  size_t padded = 0;
  if (command.data.length > UINT8_MAX - 8u)
    return TC_SCP_LIMIT;
  if (!wire_length && tc_scp_pad80(command.data, (TC_buffer){message, sizeof workspace->scratch}, 5,
                                   &padded) != TC_OK)
    return TC_SCP_LIMIT;
  if (tc_scp_key_load(workspace, key) != TC_OK)
    return TC_SCP_ERROR;
  message[0] = tc_scp_mac_cla(command.cla, !unmodified);
  message[1] = command.ins;
  message[2] = command.p1;
  message[3] = command.p2;
  message[4] = (uint8_t)(command.data.length + (unmodified ? 0u : 8u));
  memcpy(iv, chain, sizeof iv);
  if (encrypt_icv) {
    if (retail) {
      const TC_DES_key_bundle* bundle = &workspace->key;
      tc_des_cipher_block(bundle->schedule, iv, 0);
    } else {
      tc_scp_tdea_encrypt(workspace, iv);
    }
  }
  TC_status status = TC_OK;
  if (wire_length)
    status = command_mac_encrypted(workspace, command.data.length, wire_length, retail, iv, tag);
  else if (retail)
    status = tc_scp_retail_mac(workspace, (TC_bytes){message, padded}, iv, tag);
  else
    status = tc_scp_full_mac(workspace, (TC_bytes){message, padded}, iv, tag);
  TC_secure_zero(iv, sizeof iv);
  return status == TC_OK ? TC_SCP_OK : TC_SCP_ERROR;
}

int tc_scp_external_cla(uint8_t cla, int supplementary)
{
  return (cla & 0xfcu) == 0x84u || (supplementary && (cla & 0xf0u) == 0xe0u);
}

static TC_SCP_result external_mac(TC_SCP_TDEA_workspace* workspace, TC_bytes key,
                                  TC_SCP_command command, unsigned mac_options, uint8_t tag[8])
{
  const uint8_t initial_icv[8] = {0};
  /* The selected security level takes effect after this command. The command
   * itself uses a C-MAC with the initial ICV and carries the clear cryptogram. */
  const TC_SCP_result result = tc_scp_command_mac(
      workspace, key, initial_icv, command, (mac_options & TC_SCP_EXTERNAL_RETAIL) != 0, 0,
      (mac_options & TC_SCP_EXTERNAL_UNMODIFIED) != 0, 0, tag);
  TC_secure_zero(workspace, sizeof *workspace);
  return result;
}

#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
TC_SCP_result tc_scp_tdea_verify_peer(const void* session, size_t session_size,
                                      const TC_SCP_TDEA_workspace* workspace,
                                      const uint8_t expected[TC_SCP_TDEA_CRYPTOGRAM_BYTES],
                                      TC_bytes received, uint8_t* state)
{
  if (!tc_scp_tdea_storage_disjoint(session, session_size, workspace, &received, 1))
    return TC_SCP_ARGUMENT;
  const TC_SCP_result result = tc_scp_compare(expected, received);
  if (result == TC_SCP_OK)
    *state = TC_SCP_SESSION_PEER_AUTHENTICATED;
  return result;
}

TC_SCP_result tc_scp_external_build(TC_SCP_TDEA_workspace* workspace, TC_bytes key,
                                    TC_SCP_command auth, unsigned mac_options, TC_buffer output,
                                    uint8_t tag[8], TC_SCP_command* command)
{
  const TC_SCP_result result = external_mac(workspace, key, auth, mac_options, tag);
  if (result != TC_SCP_OK)
    return result;
  memcpy(output.data, auth.data.data, 8);
  memcpy(output.data + 8, tag, 8);
  auth.data = (TC_bytes){output.data, 16};
  *command = auth;
  return TC_SCP_OK;
}
#endif

#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
TC_SCP_result tc_scp_external_check(TC_SCP_TDEA_workspace* workspace, TC_bytes key,
                                    TC_SCP_command command, unsigned mac_options,
                                    const uint8_t host_cryptogram[8], uint8_t tag[8])
{
  if (command.ins != 0x82 || command.p2 != 0 || command.data.length != 16)
    return TC_SCP_INVALID;
  const TC_bytes received_tag = {command.data.data + 8, 8};
  command.data.length = 8;
  const TC_SCP_result result = external_mac(workspace, key, command, mac_options, tag);
  if (result != TC_SCP_OK)
    return result;
  const unsigned mac_valid = (unsigned)(tc_scp_compare(tag, received_tag) == TC_SCP_OK);
  const unsigned cryptogram_valid =
      (unsigned)(tc_scp_compare(host_cryptogram, command.data) == TC_SCP_OK);
  return (mac_valid & cryptogram_valid) != 0 ? TC_SCP_OK : TC_SCP_INVALID;
}
#endif

#if !(TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD)
static
#endif
    uint8_t tc_scp_clear_cla(uint8_t cla)
{
  return (uint8_t)(cla & ((cla & 0x40u) ? ~0x20u : ~0x0cu));
}

uint8_t tc_scp_wire_cla(uint8_t cla)
{
  return (uint8_t)(tc_scp_clear_cla(cla) | ((cla & 0x40u) ? 0x20u : 0x04u));
}

uint8_t tc_scp_mac_cla(uint8_t cla, int protected_header)
{
  /* A C-MAC/R-MAC with logical channel zero always uses first CLA coding. */
  const uint8_t base = (uint8_t)(tc_scp_clear_cla(cla) & ((cla & 0x40u) ? 0x90u : 0xf0u));
  return (uint8_t)(base | (protected_header ? 0x04u : 0));
}

int tc_scp_level_valid(uint8_t level, int rmac)
{
  uint8_t allowed = (uint8_t)(0x03u | (rmac ? 0x10u : 0));
  return !(level & (uint8_t)~allowed) && (!(level & 2u) || (level & 1u));
}

TC_SCP_result tc_scp_compare(const uint8_t expected[8], TC_bytes received)
{
  if (!tc_scp_span_is(received, 8))
    return TC_SCP_ARGUMENT;
  return TC_ct_equal((TC_bytes){expected, 8}, received) == TC_OK ? TC_SCP_OK : TC_SCP_INVALID;
}
/* The external MAC options of this session. */
static unsigned external_options(const tc_scp_tdea_session* s)
{
  return (s->retail_mac ? (unsigned)TC_SCP_EXTERNAL_RETAIL : 0u) |
         (s->unmodified_mac ? (unsigned)TC_SCP_EXTERNAL_UNMODIFIED : 0u);
}

static void activate_session(const tc_scp_tdea_session* s)
{
  s->activate(s->session);
}

#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
TC_SCP_result tc_scp_tdea_external_finish(const tc_scp_tdea_session* s, uint16_t status_word)
{
  const tc_scp_external_action action =
      tc_scp_external_result(s->role, *s->state == TC_SCP_SESSION_RESPONSE_PENDING, status_word);
  if (action == TC_SCP_EXTERNAL_UNEXPECTED)
    return TC_SCP_INVALID;
  if (action == TC_SCP_EXTERNAL_ABORT) {
    s->abort(s->session);
    return TC_SCP_INVALID;
  }
  activate_session(s);
  return TC_SCP_OK;
}

TC_SCP_result tc_scp_tdea_authenticate_peer(const tc_scp_tdea_session* s, TC_bytes received)
{
  if (!tc_scp_span_is(received, 8))
    return TC_SCP_ARGUMENT;
  if (s->role != TC_SCP_ROLE_HOST || *s->state != TC_SCP_SESSION_INITIALIZED)
    return TC_SCP_INVALID;
  const TC_SCP_result result = tc_scp_tdea_verify_peer(s->session, s->session_size, s->workspace,
                                                       s->card_cryptogram, received, s->state);
  if (result == TC_SCP_INVALID)
    s->abort(s->session);
  return result;
}

TC_SCP_result tc_scp_tdea_host_external(const tc_scp_tdea_session* s, uint8_t cla,
                                        uint8_t security_level, TC_buffer output,
                                        TC_SCP_command* command)
{
  if (command == NULL || !tc_scp_external_cla(cla, s->supplementary))
    return TC_SCP_ARGUMENT;
  if (s->role != TC_SCP_ROLE_HOST || *s->state != TC_SCP_SESSION_PEER_AUTHENTICATED ||
      !tc_scp_level_valid(security_level, s->rmac_levels))
    return TC_SCP_INVALID;
  const TC_bytes writes[] = {{output.data, output.capacity},
                             {(const uint8_t*)command, sizeof *command}};
  if (!tc_scp_tdea_io_disjoint(s->session, s->session_size, s->workspace, writes, 2, NULL, 0))
    return TC_SCP_ARGUMENT;
  if (output.capacity < 16)
    return TC_SCP_LIMIT;

  const TC_SCP_command auth = {cla, 0x82, security_level, 0, {s->host_cryptogram, 8}};
  const TC_SCP_result result =
      tc_scp_external_build(s->workspace, (TC_bytes){s->command_mac_key, 16}, auth,
                            external_options(s), output, s->command_icv, command);
  if (result != TC_SCP_OK) {
    s->abort(s->session);
    return result;
  }
  *s->security_level = security_level;
  *s->state = TC_SCP_SESSION_RESPONSE_PENDING;
  return TC_SCP_OK;
}
#endif

#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
TC_SCP_result tc_scp_tdea_session_cryptogram(const tc_scp_tdea_session* s, TC_buffer output)
{
  if (s->role != TC_SCP_ROLE_CARD || *s->state != TC_SCP_SESSION_INITIALIZED)
    return TC_SCP_INVALID;
  const TC_bytes write = {output.data, output.capacity};
  if (!tc_scp_tdea_storage_disjoint(s->session, s->session_size, s->workspace, &write, 1))
    return TC_SCP_ARGUMENT;
  if (output.capacity < 8)
    return TC_SCP_LIMIT;
  memcpy(output.data, s->card_cryptogram, 8);
  return TC_SCP_OK;
}

TC_SCP_result tc_scp_tdea_external_accept(const tc_scp_tdea_session* s, TC_SCP_command command)
{
  if (s->role != TC_SCP_ROLE_CARD || *s->state != TC_SCP_SESSION_INITIALIZED)
    return TC_SCP_INVALID;
  if (!tc_scp_tdea_storage_disjoint(s->session, s->session_size, s->workspace, &command.data, 1))
    return TC_SCP_ARGUMENT;
  TC_SCP_result result = TC_SCP_INVALID;
  if (tc_scp_external_cla(command.cla, s->supplementary) &&
      tc_scp_level_valid(command.p1, s->rmac_levels)) {
    result = tc_scp_external_check(s->workspace, (TC_bytes){s->command_mac_key, 16}, command,
                                   external_options(s), s->host_cryptogram, s->command_icv);
  }
  if (result != TC_SCP_OK) {
    s->abort(s->session);
    return result;
  }
  *s->security_level = command.p1;
  activate_session(s);
  return TC_SCP_OK;
}
#endif

static TC_SCP_result session_command_mac(const tc_scp_tdea_session* s, TC_SCP_command command,
                                         size_t wire_length, uint8_t tag[8])
{
  return tc_scp_command_mac(s->workspace, (TC_bytes){s->command_mac_key, 16}, s->command_icv,
                            command, s->retail_mac, !*s->first_command && s->encrypt_icv,
                            s->unmodified_mac, wire_length, tag);
}

#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
/* Write the plaintext of the encrypted data field, length bytes, at out. */
static void command_pad(const tc_scp_tdea_session* s, TC_bytes data, uint8_t* out, size_t length)
{
#if TC_SCP01_ENABLE_HOST
  if (s->length_prefixed) {
    out[0] = (uint8_t)data.length;
    memmove(out + 1, data.data, data.length);
    if (length > data.length + 1)
      tc_internal_iso9797_pad80_write(out + 1 + data.length, length - data.length - 1);
    return;
  }
#else
  (void)s;
#endif
  size_t padded;
  (void)tc_scp_pad80(data, (TC_buffer){out, length}, 0, &padded);
}

TC_SCP_result tc_scp_tdea_command_protect(const tc_scp_tdea_session* s, TC_SCP_command command,
                                          TC_buffer output, size_t* written)
{
  uint8_t tag[8];
  size_t wire_data = command.data.length;
  TC_SCP_result result;
  if (written == NULL)
    return TC_SCP_ARGUMENT;
  if (s->role != TC_SCP_ROLE_HOST || *s->state != TC_SCP_SESSION_ACTIVE)
    return TC_SCP_INVALID;
  const TC_bytes outputs[] = {{output.data, output.capacity},
                              {(const uint8_t*)written, sizeof *written}};
  if (!tc_scp_tdea_io_disjoint(s->session, s->session_size, s->workspace, outputs, 2, &command.data,
                               1))
    return TC_SCP_ARGUMENT;
  if (!(*s->security_level & TC_SCP_SECURITY_C_MAC))
    return TC_SCP_UNSUPPORTED;
  if (command.data.length > UINT8_MAX - 8u)
    return TC_SCP_LIMIT;
  const int confidential =
      command.data.length != 0 && (*s->security_level & TC_SCP_SECURITY_C_ENCRYPTION) != 0;
  if (confidential)
    wire_data = (command.data.length + 8u) & ~(size_t)7u;
  if (wire_data > UINT8_MAX - 8u)
    return TC_SCP_LIMIT;
  result = tc_scp_output_check(output, 5 + wire_data + 8);
  if (result != TC_SCP_OK)
    return result;
  result = session_command_mac(s, command, 0, tag);
  if (result == TC_SCP_OK && confidential &&
      tc_scp_key_load(s->workspace, (TC_bytes){s->encryption_key, 16}) != TC_OK)
    result = TC_SCP_ERROR;
  if (result == TC_SCP_OK) {
    output.data[0] = tc_scp_wire_cla(command.cla);
    output.data[1] = command.ins;
    output.data[2] = command.p1;
    output.data[3] = command.p2;
    output.data[4] = (uint8_t)(wire_data + 8);
    if (confidential) {
      command_pad(s, command.data, output.data + 5, wire_data);
      if (tc_scp_tdea_cbc_encrypt(s->workspace, output.data + 5, wire_data) != TC_OK) {
        TC_secure_zero(output.data, 5u + wire_data + 8u);
        result = TC_SCP_ERROR;
      }
    } else if (command.data.length) {
      memcpy(output.data + 5, command.data.data, command.data.length);
    }
  }
  if (result == TC_SCP_OK) {
    memcpy(output.data + 5 + wire_data, tag, 8);
    memcpy(s->command_icv, tag, 8);
    *s->first_command = 0;
    *written = 5 + wire_data + 8;
  }
  TC_secure_zero(tag, sizeof tag);
  TC_secure_zero(s->workspace, sizeof *s->workspace);
  return result;
}
#endif

#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
/* Recover the clear data of a decrypted field of length bytes at staged.
 * Returns 0 for invalid padding, with a candidate *data_length in the last
 * block so the caller can still check the MAC. */
static int command_unpad(const tc_scp_tdea_session* s, uint8_t* staged, size_t length,
                         size_t* data_length)
{
#if TC_SCP01_ENABLE_CARD
  if (s->length_prefixed) {
    const int valid = tc_scp01_clear_length(staged, length, data_length);
    memmove(staged, staged + 1, length - 1u);
    staged[length - 1u] = 0;
    return valid;
  }
#else
  (void)s;
#endif
  size_t padding;
  int valid = (int)tc_internal_iso9797_pad80_scan(staged + length - 8u, 8u, &padding);
  *data_length = length - padding;
  valid &= *data_length != 0;
  return valid;
}

TC_SCP_result tc_scp_tdea_command_unprotect(const tc_scp_tdea_session* s, TC_bytes input,
                                            TC_buffer clear, TC_SCP_command* command)
{
  uint8_t tag[8];
  if (command == NULL)
    return TC_SCP_ARGUMENT;
  if (s->role != TC_SCP_ROLE_CARD || *s->state != TC_SCP_SESSION_ACTIVE)
    return TC_SCP_INVALID;
  const TC_bytes outputs[] = {{clear.data, clear.capacity},
                              {(const uint8_t*)command, sizeof *command}};
  if (!tc_internal_span_valid(input.data, input.length) ||
      !tc_scp_tdea_io_disjoint(s->session, s->session_size, s->workspace, outputs, 2, &input, 1))
    return TC_SCP_ARGUMENT;
  if (!(*s->security_level & TC_SCP_SECURITY_C_MAC))
    return TC_SCP_UNSUPPORTED;
  /* Lc counts the data field and the C-MAC. One Le byte may follow, which the
   * C-MAC leaves out (GPCS 2.3.1 D.3.3 and E.4.4). */
  const size_t lc = input.length >= 13 ? input.data[4] : 0;
  if (lc < 8 || (input.length != 5 + lc && input.length != 6 + lc) ||
      input.data[0] != tc_scp_wire_cla(input.data[0])) {
    s->abort(s->session);
    return TC_SCP_INVALID;
  }
  const size_t wire_length = lc - 8;
  const int encrypted =
      wire_length != 0 && (*s->security_level & TC_SCP_SECURITY_C_ENCRYPTION) != 0;
  if (encrypted && wire_length % 8) {
    s->abort(s->session);
    return TC_SCP_INVALID;
  }
  TC_SCP_result result = tc_scp_output_check(clear, wire_length);
  if (result != TC_SCP_OK)
    return result;

  uint8_t* staged = s->workspace->scratch + 5;
  if (wire_length != 0)
    memcpy(staged, input.data + 5, wire_length);
  size_t data_length = wire_length;
  int padding_valid = 1;
  if (encrypted) {
    if (tc_scp_key_load(s->workspace, (TC_bytes){s->encryption_key, 16}) != TC_OK ||
        tc_scp_tdea_cbc_decrypt(s->workspace, staged, wire_length) != TC_OK) {
      s->abort(s->session);
      return TC_SCP_ERROR;
    }
    padding_valid = command_unpad(s, staged, wire_length, &data_length);
  }
  TC_SCP_command candidate = {tc_scp_clear_cla(input.data[0]),
                              input.data[1],
                              input.data[2],
                              input.data[3],
                              {staged, data_length}};
  result = session_command_mac(s, candidate, encrypted ? wire_length : 0, tag);
  if (result == TC_SCP_OK) {
    const int mac_valid =
        tc_scp_compare(tag, (TC_bytes){input.data + 5 + wire_length, 8}) == TC_SCP_OK;
    if (!(padding_valid & mac_valid))
      result = TC_SCP_INVALID;
  }
  if (result != TC_SCP_OK) {
    s->abort(s->session);
  } else {
    memcpy(s->command_icv, tag, sizeof tag);
    *s->first_command = 0;
    if (data_length != 0)
      memcpy(clear.data, staged, data_length);
    candidate.data.data = clear.data;
    *command = candidate;
    TC_secure_zero(s->workspace, sizeof *s->workspace);
  }
  TC_secure_zero(tag, sizeof tag);
  return result;
}
#endif
#endif
