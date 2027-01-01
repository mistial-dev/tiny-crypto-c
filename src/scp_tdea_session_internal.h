/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* The SCP01 and SCP02 session core. scp_tdea_internal.h describes which file
 * includes it and with what linkage. */
#ifndef TC_SCP_TDEA_SESSION_INTERNAL_H_
#define TC_SCP_TDEA_SESSION_INTERNAL_H_

#include <string.h>
#include "iso9797_internal.h"
#include "scp_tdea_internal.h"

/* The external MAC options of this session. */
static inline unsigned external_options(const tc_scp_tdea_session* s)
{
  return (s->retail_mac ? (unsigned)TC_SCP_EXTERNAL_RETAIL : 0u) |
         (s->unmodified_mac ? (unsigned)TC_SCP_EXTERNAL_UNMODIFIED : 0u);
}

static inline void activate_session(const tc_scp_tdea_session* s)
{
  s->activate(s->session);
}

#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
TC_SCP_TDEA_SESSION_API TC_SCP_result tc_scp_tdea_external_finish(const tc_scp_tdea_session* s,
                                                                  uint16_t status_word)
{
  const tc_scp_external_action action = tc_scp_external_result(
      tc_scp_tdea_in_phase(s->role, *s->state, TC_SCP_TDEA_EXTERNAL_FINISH), status_word);
  if (action == TC_SCP_EXTERNAL_UNEXPECTED)
    return TC_SCP_INVALID;
  if (action == TC_SCP_EXTERNAL_ABORT) {
    s->abort(s->session);
    return TC_SCP_INVALID;
  }
  activate_session(s);
  return TC_SCP_OK;
}

TC_SCP_TDEA_SESSION_API TC_SCP_result tc_scp_tdea_authenticate_peer(const tc_scp_tdea_session* s,
                                                                    TC_bytes received)
{
  if (!tc_scp_span_is(received, 8))
    return TC_SCP_ARGUMENT;
  if (!tc_scp_tdea_in_phase(s->role, *s->state, TC_SCP_TDEA_AUTHENTICATE_PEER))
    return TC_SCP_INVALID;
  const TC_SCP_result result = tc_scp_tdea_verify_peer(s->session, s->session_size, s->workspace,
                                                       s->card_cryptogram, received, s->state);
  if (result == TC_SCP_INVALID)
    s->abort(s->session);
  return result;
}

TC_SCP_TDEA_SESSION_API TC_SCP_result tc_scp_tdea_host_external(const tc_scp_tdea_session* s,
                                                                uint8_t cla, uint8_t security_level,
                                                                TC_buffer output,
                                                                TC_SCP_command* command)
{
  if (command == NULL || !tc_scp_external_cla(cla, s->supplementary))
    return TC_SCP_ARGUMENT;
  if (!tc_scp_tdea_in_phase(s->role, *s->state, TC_SCP_TDEA_EXTERNAL_COMMAND) ||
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
TC_SCP_TDEA_SESSION_API TC_SCP_result tc_scp_tdea_session_cryptogram(const tc_scp_tdea_session* s,
                                                                     TC_buffer output)
{
  if (!tc_scp_tdea_in_phase(s->role, *s->state, TC_SCP_TDEA_CARD_CRYPTOGRAM))
    return TC_SCP_INVALID;
  const TC_bytes write = {output.data, output.capacity};
  if (!tc_scp_tdea_storage_disjoint(s->session, s->session_size, s->workspace, &write, 1))
    return TC_SCP_ARGUMENT;
  if (output.capacity < 8)
    return TC_SCP_LIMIT;
  memcpy(output.data, s->card_cryptogram, 8);
  return TC_SCP_OK;
}

TC_SCP_TDEA_SESSION_API TC_SCP_result tc_scp_tdea_external_accept(const tc_scp_tdea_session* s,
                                                                  TC_SCP_command command)
{
  if (!tc_scp_tdea_in_phase(s->role, *s->state, TC_SCP_TDEA_EXTERNAL_ACCEPT))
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

static inline TC_SCP_result session_command_mac(const tc_scp_tdea_session* s,
                                                TC_SCP_command command, size_t wire_length,
                                                uint8_t tag[8])
{
  return tc_scp_command_mac(s->workspace, (TC_bytes){s->command_mac_key, 16}, s->command_icv,
                            command, s->retail_mac, !*s->first_command && s->encrypt_icv,
                            s->unmodified_mac, wire_length, tag);
}

#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
/* Write the plaintext of the encrypted data field, length bytes, at out. */
static inline void command_pad(const tc_scp_tdea_session* s, TC_bytes data, uint8_t* out,
                               size_t length)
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

TC_SCP_TDEA_SESSION_API TC_SCP_result tc_scp_tdea_command_protect(const tc_scp_tdea_session* s,
                                                                  TC_SCP_command command,
                                                                  TC_buffer output, size_t* written)
{
  uint8_t tag[8];
  size_t wire_data = command.data.length;
  TC_SCP_result result;
  if (written == NULL)
    return TC_SCP_ARGUMENT;
  if (!tc_scp_tdea_in_phase(s->role, *s->state, TC_SCP_TDEA_COMMAND_PROTECT))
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
static inline int command_unpad(const tc_scp_tdea_session* s, uint8_t* staged, size_t length,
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

TC_SCP_TDEA_SESSION_API TC_SCP_result tc_scp_tdea_command_unprotect(const tc_scp_tdea_session* s,
                                                                    TC_bytes input, TC_buffer clear,
                                                                    TC_SCP_command* command)
{
  uint8_t tag[8];
  if (command == NULL)
    return TC_SCP_ARGUMENT;
  if (!tc_scp_tdea_in_phase(s->role, *s->state, TC_SCP_TDEA_COMMAND_UNPROTECT))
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
