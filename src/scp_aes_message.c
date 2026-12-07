/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */

/* AES secure messaging shared by SCP03 and SCP11. */
#include <string.h>
#include <tiny_crypto/aes_dynamic.h>
#include <tiny_crypto/apdu.h>
#include "scp_aes_message_internal.h"
#include "scp_buffer_internal.h"

#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
#if TC_SCP_ENABLE_11
#include "scp11_internal.h"
#endif
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
#include "tlv_internal.h"
#endif

#define TC_AES_MESSAGING_HOST (TC_SCP03_ENABLE_HOST || TC_SCP11_ENABLE_HOST)
#define TC_AES_MESSAGING_CARD (TC_SCP03_ENABLE_CARD || TC_SCP11_ENABLE_CARD)
#define TC_AES_MESSAGING_WIDTHS                                                                    \
  ((TC_SCP_ENABLE_03 ? TC_SCP03_AES_MASK : 0) | (TC_SCP_ENABLE_11 ? TC_SCP11_AES_MASK : 0))

static int messaging_key_valid(TC_bytes key)
{
  return tc_internal_span_valid(key.data, key.length) &&
         TC_AES_WIDTH_ALLOWED(TC_AES_MESSAGING_WIDTHS, key.length);
}

static int messaging_mode_valid(TC_SCP03_mode mode)
{
  return mode == TC_SCP03_S8 || mode == TC_SCP03_S16;
}

static TC_SCP_result scp_aes_cmac_parts(TC_bytes key, const TC_bytes* parts, size_t part_count,
                                        uint8_t tag[16])
{
  TC_AES_dynamic_CMAC cmac;
  size_t index;
  if (TC_AES_dynamic_CMAC_init(&cmac, key) != TC_OK)
    return TC_SCP_ERROR;
  for (index = 0; index < part_count; ++index) {
    if (TC_AES_dynamic_CMAC_update(&cmac, parts[index]) != TC_OK) {
      TC_AES_dynamic_CMAC_clear(&cmac);
      return TC_SCP_ERROR;
    }
  }
  if (TC_AES_dynamic_CMAC_final(&cmac, (TC_buffer){tag, 16}) != TC_OK) {
    TC_AES_dynamic_CMAC_clear(&cmac);
    return TC_SCP_ERROR;
  }
  return TC_SCP_OK;
}

TC_SCP_result tc_scp_aes_command_mac(TC_bytes session_mac, TC_SCP03_mode mode,
                                     TC_bytes chaining_value, TC_SCP_command command, TC_buffer mac,
                                     TC_buffer next_chaining_value)
{
  uint8_t header[5];
  uint8_t tag[16];
  TC_bytes parts[3];
  TC_SCP_result result;
  if (!messaging_key_valid(session_mac) || !messaging_mode_valid(mode) ||
      chaining_value.length != 16 ||
      !tc_internal_span_valid(chaining_value.data, chaining_value.length) ||
      !tc_internal_span_valid(command.data.data, command.data.length) ||
      command.data.length > 255u - (size_t)mode)
    return TC_SCP_ARGUMENT;
  result = tc_scp_output_check(mac, (size_t)mode);
  if (result != TC_SCP_OK)
    return result;
  result = tc_scp_output_check(next_chaining_value, sizeof tag);
  if (result != TC_SCP_OK)
    return result;
  if (!tc_scp_aes_buffers_disjoint(mac, next_chaining_value))
    return TC_SCP_ARGUMENT;

  /* Encode channel zero for C-MAC and retain command chaining. */
  header[0] = (uint8_t)((command.cla & 0x90u) | 0x04u);
  header[1] = command.ins;
  header[2] = command.p1;
  header[3] = command.p2;
  header[4] = (uint8_t)(command.data.length + (size_t)mode);
  parts[0] = chaining_value;
  parts[1] = (TC_bytes){header, sizeof header};
  parts[2] = command.data;
  result = scp_aes_cmac_parts(session_mac, parts, 3, tag);
  if (result == TC_SCP_OK) {
    memcpy(mac.data, tag, (size_t)mode);
    memcpy(next_chaining_value.data, tag, sizeof tag);
  }
  TC_secure_zero(tag, sizeof tag);
  TC_secure_zero(header, sizeof header);
  return result;
}

#if TC_SCP_ENABLE_03
TC_SCP_result TC_SCP03_command_mac(TC_bytes session_mac, TC_SCP03_mode mode,
                                   TC_bytes chaining_value, TC_SCP_command command, TC_buffer mac,
                                   TC_buffer next_chaining_value)
{
  if (!scp03_key_valid(session_mac) || !scp03_mode_valid(mode))
    return TC_SCP_ARGUMENT;
  return tc_scp_aes_command_mac(session_mac, mode, chaining_value, command, mac,
                                next_chaining_value);
}
#endif

static TC_SCP_result scp_aes_response_mac(TC_bytes session_rmac, TC_SCP03_mode mode,
                                          TC_bytes chaining_value, TC_bytes response_data,
                                          uint16_t status_word, TC_buffer mac)
{
  uint8_t status[2];
  uint8_t tag[16];
  TC_bytes parts[3];
  TC_SCP_result result;
  if (!messaging_key_valid(session_rmac) || !messaging_mode_valid(mode) ||
      chaining_value.length != 16 ||
      !tc_internal_span_valid(chaining_value.data, chaining_value.length) ||
      !tc_internal_span_valid(response_data.data, response_data.length))
    return TC_SCP_ARGUMENT;
  if (status_word != 0x9000u && (status_word & 0xff00u) != 0x6200u &&
      (status_word & 0xff00u) != 0x6300u)
    return TC_SCP_UNSUPPORTED;
  result = tc_scp_output_check(mac, (size_t)mode);
  if (result != TC_SCP_OK)
    return result;
  status[0] = (uint8_t)(status_word >> 8);
  status[1] = (uint8_t)status_word;
  parts[0] = chaining_value;
  parts[1] = response_data;
  parts[2] = (TC_bytes){status, sizeof status};
  result = scp_aes_cmac_parts(session_rmac, parts, 3, tag);
  if (result == TC_SCP_OK)
    memcpy(mac.data, tag, (size_t)mode);
  TC_secure_zero(tag, sizeof tag);
  return result;
}

#if TC_SCP_ENABLE_03
TC_SCP_result TC_SCP03_response_mac(TC_bytes session_rmac, TC_SCP03_mode mode,
                                    TC_bytes chaining_value, TC_bytes response_data,
                                    uint16_t status_word, TC_buffer mac)
{
  if (!scp03_key_valid(session_rmac) || !scp03_mode_valid(mode))
    return TC_SCP_ARGUMENT;
  return scp_aes_response_mac(session_rmac, mode, chaining_value, response_data, status_word, mac);
}
#endif

static TC_SCP_result scp_aes_cipher_prepare(TC_bytes key, uint32_t counter, int response,
                                            TC_AES_dynamic_key* cipher, uint8_t iv[16])
{
  if (!messaging_key_valid(key) || counter == 0)
    return TC_SCP_ARGUMENT;
  memset(iv, 0, 16);
  iv[12] = (uint8_t)(counter >> 24);
  iv[13] = (uint8_t)(counter >> 16);
  iv[14] = (uint8_t)(counter >> 8);
  iv[15] = (uint8_t)counter;
  if (response)
    iv[0] = 0x80;
  if (TC_AES_dynamic_key_init(cipher, key) != TC_OK ||
      TC_AES_dynamic_encrypt(cipher, (TC_buffer){iv, 16}) != TC_OK) {
    TC_AES_dynamic_key_clear(cipher);
    TC_secure_zero(iv, 16);
    return TC_SCP_ERROR;
  }
  return TC_SCP_OK;
}

static TC_SCP_result scp_aes_ciphertext_length(size_t clear_length, size_t* length)
{
  const size_t padding = clear_length == 0 ? 0 : 16u - clear_length % 16u;
  if (clear_length > SIZE_MAX - padding)
    return TC_SCP_LIMIT;
  *length = clear_length + padding;
  return TC_SCP_OK;
}

static TC_SCP_result scp_aes_encrypt(TC_bytes key, uint32_t counter, int response,
                                     TC_bytes plaintext, TC_buffer ciphertext, size_t* written)
{
  TC_AES_dynamic_key cipher;
  uint8_t iv[16];
  size_t needed;
  TC_SCP_result result;
  if (written == NULL || !tc_internal_span_valid(plaintext.data, plaintext.length) ||
      !tc_internal_span_valid(ciphertext.data, ciphertext.capacity) ||
      !tc_internal_ranges_disjoint(ciphertext.data, ciphertext.capacity, plaintext.data,
                                   plaintext.length))
    return TC_SCP_ARGUMENT;
  if (plaintext.length == 0) {
    *written = 0;
    return TC_SCP_OK;
  }
  result = scp_aes_ciphertext_length(plaintext.length, &needed);
  if (result != TC_SCP_OK)
    return result;
  if (ciphertext.capacity < needed)
    return TC_SCP_LIMIT;
  result = scp_aes_cipher_prepare(key, counter, response, &cipher, iv);
  if (result != TC_SCP_OK)
    return result;
  memcpy(ciphertext.data, plaintext.data, plaintext.length);
  tc_internal_iso9797_pad80_write(ciphertext.data + plaintext.length, needed - plaintext.length);
  if (TC_AES_dynamic_CBC_encrypt(&cipher, (TC_buffer){iv, 16},
                                 (TC_buffer){ciphertext.data, needed}) != TC_OK) {
    TC_secure_zero(ciphertext.data, needed);
    result = TC_SCP_ERROR;
  } else {
    *written = needed;
  }
  TC_AES_dynamic_key_clear(&cipher);
  TC_secure_zero(iv, sizeof iv);
  return result;
}

static TC_SCP_result scp_aes_decrypt(TC_bytes key, uint32_t counter, int response,
                                     TC_buffer ciphertext, size_t* written)
{
  TC_AES_dynamic_key cipher;
  uint8_t iv[16];
  size_t padding;
  TC_SCP_result result;
  if (written == NULL || !tc_internal_span_valid(ciphertext.data, ciphertext.capacity) ||
      (ciphertext.capacity != 0 && ciphertext.capacity % 16u != 0))
    return TC_SCP_ARGUMENT;
  if (ciphertext.capacity == 0) {
    *written = 0;
    return TC_SCP_OK;
  }
  result = scp_aes_cipher_prepare(key, counter, response, &cipher, iv);
  if (result != TC_SCP_OK)
    return result;
  if (TC_AES_dynamic_CBC_decrypt(&cipher, (TC_buffer){iv, 16}, ciphertext) != TC_OK) {
    result = TC_SCP_ERROR;
  } else {
    padding = tc_internal_iso9797_pad80_length(ciphertext.data + ciphertext.capacity - 16u, 16u);
    if (padding == 0) {
      TC_secure_zero(ciphertext.data, ciphertext.capacity);
      result = TC_SCP_INVALID;
    } else {
      *written = ciphertext.capacity - padding;
      TC_secure_zero(ciphertext.data + *written, padding);
    }
  }
  TC_AES_dynamic_key_clear(&cipher);
  TC_secure_zero(iv, sizeof iv);
  return result;
}

#if TC_SCP_ENABLE_03
TC_SCP_result TC_SCP03_command_encrypt(TC_bytes key, uint32_t counter, TC_bytes plaintext,
                                       TC_buffer ciphertext, size_t* written)
{
  if (!scp03_key_valid(key))
    return TC_SCP_ARGUMENT;
  return scp_aes_encrypt(key, counter, 0, plaintext, ciphertext, written);
}
#endif

#if TC_SCP_ENABLE_03
TC_SCP_result TC_SCP03_response_encrypt(TC_bytes key, uint32_t counter, TC_bytes plaintext,
                                        TC_buffer ciphertext, size_t* written)
{
  if (!scp03_key_valid(key))
    return TC_SCP_ARGUMENT;
  return scp_aes_encrypt(key, counter, 1, plaintext, ciphertext, written);
}
#endif

#if TC_SCP_ENABLE_03
TC_SCP_result TC_SCP03_command_decrypt(TC_bytes key, uint32_t counter, TC_buffer ciphertext,
                                       size_t* written)
{
  if (!scp03_key_valid(key))
    return TC_SCP_ARGUMENT;
  return scp_aes_decrypt(key, counter, 0, ciphertext, written);
}
#endif

#if TC_SCP_ENABLE_03
TC_SCP_result TC_SCP03_response_decrypt(TC_bytes key, uint32_t counter, TC_buffer ciphertext,
                                        size_t* written)
{
  if (!scp03_key_valid(key))
    return TC_SCP_ARGUMENT;
  return scp_aes_decrypt(key, counter, 1, ciphertext, written);
}
#endif

static size_t scp_aes_session_bytes(size_t key_length)
{
  if (!TC_AES_WIDTH_ALLOWED(TC_AES_MESSAGING_WIDTHS, key_length) ||
      key_length > (SIZE_MAX - sizeof(tc_scp_aes_session)) / 3u)
    return 0;
  return sizeof(tc_scp_aes_session) + 3u * key_length;
}

#if TC_SCP_ENABLE_03
size_t TC_SCP03_session_size(size_t key_length)
{
  return TC_AES_WIDTH_ALLOWED(TC_SCP03_AES_MASK, key_length) ? scp_aes_session_bytes(key_length)
                                                             : 0;
}
#endif

#if TC_SCP_ENABLE_11
size_t TC_SCP11_session_size(size_t key_length)
{
  return TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, key_length) ? scp_aes_session_bytes(key_length)
                                                             : 0;
}
#endif

static size_t scp_aes_session_alignment(void)
{
  struct alignment_probe {
    char byte;
    tc_scp_aes_session header;
  };
  return offsetof(struct alignment_probe, header);
}

#if TC_SCP_ENABLE_03
size_t TC_SCP03_session_alignment(void)
{
  return scp_aes_session_alignment();
}
#endif

#if TC_SCP_ENABLE_11
size_t TC_SCP11_session_alignment(void)
{
  return scp_aes_session_alignment();
}
#endif

tc_scp_aes_session* tc_scp_aes_session_get(TC_buffer storage, uint32_t protocol)
{
  tc_scp_aes_session* session;
  size_t alignment = scp_aes_session_alignment();
  if (!tc_internal_span_valid(storage.data, storage.capacity) || storage.data == NULL ||
      ((uintptr_t)storage.data % alignment) != 0 || storage.capacity < sizeof *session)
    return NULL;
  session = (tc_scp_aes_session*)storage.data;
  if (session->magic != protocol || session->total_size > storage.capacity ||
      session->total_size != scp_aes_session_bytes(session->key_length) ||
      (session->role != TC_SCP_ROLE_HOST && session->role != TC_SCP_ROLE_CARD) ||
      session->state < TC_SCP_SESSION_INITIALIZED || session->state > TC_SCP_SESSION_ABORTED ||
      (session->state != TC_SCP_SESSION_ABORTED &&
       !messaging_mode_valid((TC_SCP03_mode)session->mode)))
    return NULL;
  return session;
}

static int scp_aes_session_io_valid(const tc_scp_aes_session* session, TC_bytes input,
                                    TC_buffer output, TC_bytes descriptor, TC_bytes count)
{
  const TC_bytes writable[] = {{(const uint8_t*)session, session->total_size},
                               {output.data, output.capacity},
                               descriptor,
                               count};
  return tc_internal_writes_disjoint(writable, sizeof writable / sizeof writable[0], &input, 1);
}

#if TC_SCP_ENABLE_11
TC_SCP_result TC_SCP11_messaging_init_with_policy(TC_buffer storage, TC_SCP_role role,
                                                  TC_SCP03_mode mode,
                                                  const TC_SCP11_auth_parameters* parameters,
                                                  const TC_SCP11_session_keys* keys,
                                                  TC_bytes receipt, TC_SCP11_command_policy policy,
                                                  void* policy_context)
{
  tc_scp_aes_session* session;
  TC_SCP03_session_keys destination;
  size_t needed;
  uint8_t security_level;
  if (parameters == NULL || keys == NULL || !messaging_mode_valid(mode) ||
      (role != TC_SCP_ROLE_HOST && role != TC_SCP_ROLE_CARD))
    return TC_SCP_ARGUMENT;
  if (!tc_scp11_variant_enabled(parameters->variant) || !tc_scp11_role_enabled(role))
    return TC_SCP_UNSUPPORTED;
  if (parameters->variant == TC_SCP11_C && role == TC_SCP_ROLE_CARD && policy == NULL)
    return TC_SCP_ARGUMENT;
  const TC_buffer source[] = {keys->encryption, keys->command_mac, keys->response_mac};
  const size_t key_length = keys->key_length;
  if (parameters->key_length != key_length || receipt.length != 16 ||
      !tc_internal_span_valid(receipt.data, receipt.length) ||
      !tc_internal_span_valid(storage.data, storage.capacity))
    return TC_SCP_ARGUMENT;
  if (!TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, key_length))
    return TC_SCP_UNSUPPORTED;
  needed = scp_aes_session_bytes(key_length);
  if (needed == 0)
    return TC_SCP_UNSUPPORTED;
  if (storage.capacity < needed)
    return TC_SCP_LIMIT;
  if ((uintptr_t)storage.data % scp_aes_session_alignment() != 0 ||
      !tc_internal_ranges_disjoint(storage.data, storage.capacity, receipt.data, receipt.length) ||
      !tc_internal_ranges_disjoint(storage.data, storage.capacity, keys, sizeof *keys) ||
      !tc_internal_ranges_disjoint(storage.data, storage.capacity, parameters, sizeof *parameters))
    return TC_SCP_ARGUMENT;
  for (size_t i = 0; i < sizeof source / sizeof source[0]; ++i)
    if (source[i].capacity != key_length ||
        !tc_internal_span_valid(source[i].data, source[i].capacity) ||
        !tc_internal_ranges_disjoint(storage.data, storage.capacity, source[i].data, key_length))
      return TC_SCP_ARGUMENT;

  security_level = TC_SCP_SECURITY_C_MAC | TC_SCP_SECURITY_R_MAC;
  if (parameters->key_usage == 0x3c)
    security_level |= TC_SCP_SECURITY_C_ENCRYPTION | TC_SCP_SECURITY_R_ENCRYPTION;
  else if (parameters->variant == TC_SCP11_C && parameters->key_usage == 0x74)
    security_level |= TC_SCP_SECURITY_C_ENCRYPTION;
  else if (parameters->variant == TC_SCP11_C && parameters->key_usage == 0x1c)
    security_level = TC_SCP_SECURITY_C_MAC | TC_SCP_SECURITY_C_ENCRYPTION;
  else if (parameters->key_usage != 0x34)
    return TC_SCP_INVALID;

  TC_secure_zero(storage.data, storage.capacity);
  session = (tc_scp_aes_session*)storage.data;
  session->magic = TC_SCP11_SESSION_MAGIC;
  session->total_size = needed;
  session->key_length = (uint8_t)key_length;
  session->role = (uint8_t)role;
  session->mode = (uint8_t)mode;
  session->state = TC_SCP_SESSION_ACTIVE;
  session->security_level = security_level;
  session->base_security_level = security_level;
#if TC_SCP11_ENABLE_CARD
  session->scp11_variant = (uint8_t)parameters->variant;
  session->command_policy = policy;
  session->policy_context = policy_context;
#else
  (void)policy_context;
#endif
  memcpy(session->chaining_value, receipt.data, receipt.length);
  tc_scp_aes_session_keys(session, &destination);
  memcpy(destination.encryption.data, source[0].data, key_length);
  memcpy(destination.command_mac.data, source[1].data, key_length);
  memcpy(destination.response_mac.data, source[2].data, key_length);
  return TC_SCP_OK;
}
TC_SCP_result TC_SCP11_messaging_init(TC_buffer storage, TC_SCP_role role, TC_SCP03_mode mode,
                                      const TC_SCP11_auth_parameters* parameters,
                                      const TC_SCP11_session_keys* keys, TC_bytes receipt)
{
  if (parameters != NULL && parameters->variant == TC_SCP11_C)
    return TC_SCP_UNSUPPORTED;
  return TC_SCP11_messaging_init_with_policy(storage, role, mode, parameters, keys, receipt, NULL,
                                             NULL);
}

#endif

static uint8_t scp_aes_secure_messaging_bit(uint8_t cla)
{
  /* Further CLA coding uses bit 6 to leave room for channel numbers 4–19. */
  return (cla & 0x40u) ? 0x20u : 0x04u;
}

static int scp_aes_expects_response(const tc_scp_aes_session* session)
{
  /* SCP11c offline scripts use command-only messaging. */
  return session->magic != TC_SCP11_SESSION_MAGIC ||
         (session->security_level & TC_SCP_SECURITY_R_MAC);
}

static int scp_aes_status_protected(uint16_t status_word)
{
  return status_word == 0x9000u || (status_word & 0xff00u) == 0x6200u ||
         (status_word & 0xff00u) == 0x6300u;
}

static TC_SCP_result protected_capacity(size_t length, unsigned encrypt, size_t mac_length,
                                        size_t* required)
{
  if (encrypt) {
    const TC_SCP_result result = scp_aes_ciphertext_length(length, &length);
    if (result != TC_SCP_OK)
      return result;
  }
  if (length > SIZE_MAX - mac_length)
    return TC_SCP_LIMIT;
  *required = length + mac_length;
  return TC_SCP_OK;
}

static size_t message_mac_length(const tc_scp_aes_session* session, int response)
{
  const unsigned flag = response ? TC_SCP_SECURITY_R_MAC : TC_SCP_SECURITY_C_MAC;
  return session->security_level & flag ? session->mode : 0u;
}

static TC_SCP_result scp_message_capacity(uint32_t protocol, TC_buffer storage,
                                          TC_SCP_message_operation operation, uint16_t status_word,
                                          size_t length, size_t* required)
{
  const tc_scp_aes_session* session = tc_scp_aes_session_get(storage, protocol);
  if (!session || !required || operation < TC_SCP_COMMAND_PROTECT ||
      operation > TC_SCP_RESPONSE_UNPROTECT ||
      !tc_internal_writes_disjoint((TC_bytes[]){{(const uint8_t*)required, sizeof *required}}, 1,
                                   (TC_bytes[]){{storage.data, storage.capacity}}, 1))
    return TC_SCP_ARGUMENT;

  const int response = operation >= TC_SCP_RESPONSE_PROTECT;
  const int protect = operation == TC_SCP_COMMAND_PROTECT || operation == TC_SCP_RESPONSE_PROTECT;
  const TC_SCP_role role = protect != response ? TC_SCP_ROLE_HOST : TC_SCP_ROLE_CARD;
  if (!tc_scp_aes_session_active(session, role) || (session->pending_response != 0) != response)
    return TC_SCP_INVALID;
  if (response && !scp_aes_status_protected(status_word)) {
    if (protect && length != 0)
      return TC_SCP_ARGUMENT;
    *required = 0;
    return TC_SCP_OK;
  }

  const size_t mac_length = message_mac_length(session, response);
  if (!protect) {
    /* Leave authentication and rejection of short tags to the operation. */
    *required = length >= mac_length ? length - mac_length : 0;
    return TC_SCP_OK;
  }
  const unsigned encryption =
      response ? TC_SCP_SECURITY_R_ENCRYPTION : TC_SCP_SECURITY_C_ENCRYPTION;
  size_t capacity;
  const TC_SCP_result result =
      protected_capacity(length, session->security_level & encryption, mac_length, &capacity);
  if (result != TC_SCP_OK)
    return result;
  if (!response && capacity > 255u)
    return TC_SCP_ARGUMENT;
  *required = capacity;
  return TC_SCP_OK;
}

#if TC_SCP_ENABLE_03
TC_SCP_result TC_SCP03_message_capacity(TC_buffer storage, TC_SCP_message_operation operation,
                                        uint16_t status_word, size_t input_length, size_t* required)
{
  return scp_message_capacity(TC_SCP03_SESSION_MAGIC, storage, operation, status_word, input_length,
                              required);
}
#endif
#if TC_SCP_ENABLE_11
TC_SCP_result TC_SCP11_message_capacity(TC_buffer storage, TC_SCP_message_operation operation,
                                        uint16_t status_word, size_t input_length, size_t* required)
{
  return scp_message_capacity(TC_SCP11_SESSION_MAGIC, storage, operation, status_word, input_length,
                              required);
}
#endif

#if TC_AES_MESSAGING_HOST
static TC_SCP_result scp_aes_session_response_ne(uint32_t protocol, TC_buffer storage,
                                                 uint32_t clear_ne, uint32_t* protected_ne)
{
  const tc_scp_aes_session* session = tc_scp_aes_session_get(storage, protocol);
  if (session == NULL || clear_ne > TC_APDU_SHORT_MAX_NE || protected_ne == NULL ||
      !tc_internal_ranges_disjoint(storage.data, storage.capacity, protected_ne,
                                   sizeof *protected_ne))
    return TC_SCP_ARGUMENT;
  if (!tc_scp_aes_session_active(session, TC_SCP_ROLE_HOST) || !scp_aes_expects_response(session))
    return TC_SCP_INVALID;

  size_t data_length = clear_ne;
  if (session->security_level & TC_SCP_SECURITY_R_ENCRYPTION) {
    const TC_SCP_result result = scp_aes_ciphertext_length(clear_ne, &data_length);
    if (result != TC_SCP_OK)
      return result;
  }
  if (session->security_level & TC_SCP_SECURITY_R_MAC)
    data_length += session->mode;
  *protected_ne =
      (uint32_t)(data_length <= TC_APDU_SHORT_MAX_NE ? data_length : TC_APDU_SHORT_MAX_NE);
  return TC_SCP_OK;
}

#if TC_SCP_ENABLE_03 && TC_SCP03_ENABLE_HOST
TC_SCP_result TC_SCP03_session_response_ne(TC_buffer storage, uint32_t clear_ne,
                                           uint32_t* protected_ne)
{
  return scp_aes_session_response_ne(TC_SCP03_SESSION_MAGIC, storage, clear_ne, protected_ne);
}
#endif
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_HOST
TC_SCP_result TC_SCP11_session_response_ne(TC_buffer storage, uint32_t clear_ne,
                                           uint32_t* protected_ne)
{
  return scp_aes_session_response_ne(TC_SCP11_SESSION_MAGIC, storage, clear_ne, protected_ne);
}
#endif

static TC_SCP_result scp_aes_session_command_protect(uint32_t protocol, TC_buffer storage,
                                                     TC_SCP_command command, TC_buffer output,
                                                     TC_SCP_command* protected_command,
                                                     size_t* written)
{
  tc_scp_aes_session* session = tc_scp_aes_session_get(storage, protocol);
  TC_SCP03_session_keys keys;
  TC_SCP_result result;
  size_t data_length = command.data.length;
  uint8_t next_chaining[16];
  TC_SCP_command authenticated = command;
  if (session == NULL || protected_command == NULL || written == NULL)
    return TC_SCP_ARGUMENT;
  if (!tc_scp_aes_session_active(session, TC_SCP_ROLE_HOST) || session->pending_response)
    return TC_SCP_INVALID;
  if (!scp_aes_session_io_valid(
          session, command.data, output,
          (TC_bytes){(const uint8_t*)protected_command, sizeof *protected_command},
          (TC_bytes){(const uint8_t*)written, sizeof *written}))
    return TC_SCP_ARGUMENT;

  uint32_t next_counter = session->command_counter;
  const int encrypt = (session->security_level & TC_SCP_SECURITY_C_ENCRYPTION) != 0;
  const size_t mac_length = message_mac_length(session, 0);
  size_t total;
  result = protected_capacity(data_length, (unsigned)encrypt, mac_length, &total);
  if (result != TC_SCP_OK)
    return result;
  if (total > 255u)
    return TC_SCP_ARGUMENT;
  if (output.capacity < total)
    return TC_SCP_LIMIT;

  tc_scp_aes_session_keys(session, &keys);
  if (encrypt) {
    if (next_counter == UINT32_MAX) {
      tc_scp_aes_session_abort(protocol, storage);
      return TC_SCP_LIMIT;
    }
    ++next_counter;
    result = scp_aes_encrypt((TC_bytes){keys.encryption.data, keys.key_length}, next_counter, 0,
                             command.data, output, &data_length);
    if (result != TC_SCP_OK)
      return result;
  } else if (data_length != 0) {
    memcpy(output.data, command.data.data, data_length);
  }

  if (mac_length != 0) {
    authenticated.data = (TC_bytes){output.data, data_length};
    result = tc_scp_aes_command_mac(
        (TC_bytes){keys.command_mac.data, keys.key_length}, (TC_SCP03_mode)session->mode,
        (TC_bytes){session->chaining_value, sizeof session->chaining_value}, authenticated,
        (TC_buffer){output.data + data_length, mac_length},
        (TC_buffer){next_chaining, sizeof next_chaining});
    if (result != TC_SCP_OK) {
      TC_secure_zero(output.data, data_length);
      TC_secure_zero(next_chaining, sizeof next_chaining);
      return result;
    }
    memcpy(session->chaining_value, next_chaining, sizeof next_chaining);
    TC_secure_zero(next_chaining, sizeof next_chaining);
    command.cla |= scp_aes_secure_messaging_bit(command.cla);
  }
  command.data = (TC_bytes){output.data, total};
  *protected_command = command;
  *written = total;
  session->command_counter = next_counter;
  session->pending_response = (uint8_t)scp_aes_expects_response(session);
  return TC_SCP_OK;
}

#if TC_SCP_ENABLE_03 && TC_SCP03_ENABLE_HOST
TC_SCP_result TC_SCP03_session_command_protect(TC_buffer storage, TC_SCP_command command,
                                               TC_buffer output, TC_SCP_command* protected_command,
                                               size_t* written)
{
  return scp_aes_session_command_protect(TC_SCP03_SESSION_MAGIC, storage, command, output,
                                         protected_command, written);
}
#endif

#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_HOST
TC_SCP_result TC_SCP11_session_command_protect(TC_buffer storage, TC_SCP_command command,
                                               TC_buffer output, TC_SCP_command* protected_command,
                                               size_t* written)
{
  return scp_aes_session_command_protect(TC_SCP11_SESSION_MAGIC, storage, command, output,
                                         protected_command, written);
}
#endif
#endif

#if TC_AES_MESSAGING_CARD
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
static int scp11c_command_permitted(const TC_SCP_command* command)
{
  if (command->ins == 0xd8 || command->ins == 0xf0)
    return 0; /* PUT KEY and SET STATUS are prohibited in SCP11c. */
  if (command->ins != 0xe4)
    return 1;

  /* DELETE must identify a card-content AID. Key selectors are forbidden. */
  TC_bytes fields = command->data;
  const TC_TLV_limits limits = {fields.length, fields.length, 1, 1};
  int has_aid = 0;
  while (fields.length != 0) {
    TC_TLV_element element;
    if (tc_tlv_read_definite(fields, TC_TLV_ISO7816, &limits, &element) != TC_TLV_OK ||
        tc_tlv_tag_is(&element, 0xd0) || tc_tlv_tag_is(&element, 0xd2))
      return 0;
    if (tc_tlv_tag_is(&element, 0x4f)) {
      if (element.value.length < 5 || element.value.length > 16)
        return 0;
      has_aid = 1;
    }
    fields.data += element.encoded.length;
    fields.length -= element.encoded.length;
  }
  return has_aid;
}
#endif

static TC_SCP_result scp_aes_session_command_unprotect(uint32_t protocol, TC_buffer storage,
                                                       TC_SCP_command protected_command,
                                                       TC_buffer clear_data,
                                                       TC_SCP_command* command)
{
  tc_scp_aes_session* session = tc_scp_aes_session_get(storage, protocol);
  TC_SCP03_session_keys keys;
  TC_SCP_result result;
  TC_SCP_command authenticated = protected_command;
  uint8_t expected[16], next_chaining[16];
  size_t copied = 0;
  if (session == NULL || command == NULL)
    return TC_SCP_ARGUMENT;
  if (!tc_scp_aes_session_active(session, TC_SCP_ROLE_CARD) || session->pending_response)
    return TC_SCP_INVALID;
  if (!scp_aes_session_io_valid(session, protected_command.data, clear_data,
                                (TC_bytes){(const uint8_t*)command, sizeof *command},
                                (TC_bytes){NULL, 0}))
    return TC_SCP_ARGUMENT;

  uint32_t next_counter = session->command_counter;
  size_t protected_length = protected_command.data.length;
  const uint8_t messaging_bit = scp_aes_secure_messaging_bit(protected_command.cla);
  const size_t mac_length = message_mac_length(session, 0);
  if (mac_length != 0 &&
      (protected_length < mac_length || !(protected_command.cla & messaging_bit)))
    goto invalid;
  protected_length -= mac_length;
  if (clear_data.capacity < protected_length)
    return TC_SCP_LIMIT;

  tc_scp_aes_session_keys(session, &keys);
  if (mac_length != 0) {
    authenticated.data.length = protected_length;
    result = tc_scp_aes_command_mac(
        (TC_bytes){keys.command_mac.data, keys.key_length}, (TC_SCP03_mode)session->mode,
        (TC_bytes){session->chaining_value, sizeof session->chaining_value}, authenticated,
        (TC_buffer){expected, mac_length}, (TC_buffer){next_chaining, sizeof next_chaining});
    if (result != TC_SCP_OK ||
        TC_ct_equal((TC_bytes){expected, mac_length},
                    (TC_bytes){protected_command.data.data + protected_length, mac_length}) !=
            TC_OK)
      goto invalid;
  }
  if (protected_length != 0) {
    memcpy(clear_data.data, protected_command.data.data, protected_length);
    copied = protected_length;
  }
  size_t clear_length = protected_length;
  if (session->security_level & TC_SCP_SECURITY_C_ENCRYPTION) {
    if (next_counter == UINT32_MAX)
      goto invalid;
    ++next_counter;
    result = scp_aes_decrypt((TC_bytes){keys.encryption.data, keys.key_length}, next_counter, 0,
                             (TC_buffer){clear_data.data, protected_length}, &clear_length);
    if (result != TC_SCP_OK)
      goto invalid;
  }
  if (mac_length != 0)
    protected_command.cla &= (uint8_t)~messaging_bit;
  protected_command.data = (TC_bytes){clear_data.data, clear_length};
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
  if ((session->scp11_variant == TC_SCP11_C && !scp11c_command_permitted(&protected_command)) ||
      (session->command_policy != NULL &&
       session->command_policy(session->policy_context, &protected_command) != TC_SCP_OK))
    goto invalid;
#endif
  *command = protected_command;
  if (mac_length != 0)
    memcpy(session->chaining_value, next_chaining, sizeof next_chaining);
  session->command_counter = next_counter;
  session->pending_response = (uint8_t)scp_aes_expects_response(session);
  TC_secure_zero(expected, sizeof expected);
  TC_secure_zero(next_chaining, sizeof next_chaining);
  return TC_SCP_OK;

invalid:
  TC_secure_zero(expected, sizeof expected);
  TC_secure_zero(next_chaining, sizeof next_chaining);
  if (copied != 0)
    TC_secure_zero(clear_data.data, copied);
  tc_scp_aes_session_abort(protocol, storage);
  return TC_SCP_INVALID;
}

#if TC_SCP_ENABLE_03 && TC_SCP03_ENABLE_CARD
TC_SCP_result TC_SCP03_session_command_unprotect(TC_buffer storage,
                                                 TC_SCP_command protected_command,
                                                 TC_buffer clear_data, TC_SCP_command* command)
{
  return scp_aes_session_command_unprotect(TC_SCP03_SESSION_MAGIC, storage, protected_command,
                                           clear_data, command);
}
#endif

#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
TC_SCP_result TC_SCP11_session_command_unprotect(TC_buffer storage,
                                                 TC_SCP_command protected_command,
                                                 TC_buffer clear_data, TC_SCP_command* command)
{
  return scp_aes_session_command_unprotect(TC_SCP11_SESSION_MAGIC, storage, protected_command,
                                           clear_data, command);
}
#endif
#endif

#if TC_AES_MESSAGING_CARD
static TC_SCP_result scp_aes_session_response_protect(uint32_t protocol, TC_buffer storage,
                                                      TC_bytes response_data, uint16_t status_word,
                                                      TC_buffer output, size_t* written)
{
  tc_scp_aes_session* session = tc_scp_aes_session_get(storage, protocol);
  TC_SCP03_session_keys keys;
  TC_SCP_result result;
  size_t data_length = response_data.length;
  if (session == NULL || written == NULL)
    return TC_SCP_ARGUMENT;
  if (!tc_scp_aes_session_active(session, TC_SCP_ROLE_CARD) || !session->pending_response)
    return TC_SCP_INVALID;
  if (!scp_aes_session_io_valid(session, response_data, output, (TC_bytes){NULL, 0},
                                (TC_bytes){(const uint8_t*)written, sizeof *written}))
    return TC_SCP_ARGUMENT;
  if (!scp_aes_status_protected(status_word)) {
    if (response_data.length != 0)
      return TC_SCP_ARGUMENT;
    *written = 0;
    session->pending_response = 0;
    return TC_SCP_OK;
  }

  const int encrypt = (session->security_level & TC_SCP_SECURITY_R_ENCRYPTION) != 0;
  const size_t mac_length = message_mac_length(session, 1);
  size_t total;
  result = protected_capacity(data_length, (unsigned)encrypt, mac_length, &total);
  if (result != TC_SCP_OK)
    return result;
  if (output.capacity < total)
    return TC_SCP_LIMIT;

  tc_scp_aes_session_keys(session, &keys);
  if (encrypt) {
    result = scp_aes_encrypt((TC_bytes){keys.encryption.data, keys.key_length},
                             session->command_counter, 1, response_data, output, &data_length);
    if (result != TC_SCP_OK)
      return result;
  } else if (data_length != 0) {
    memcpy(output.data, response_data.data, data_length);
  }
  if (mac_length != 0) {
    result = scp_aes_response_mac(
        (TC_bytes){keys.response_mac.data, keys.key_length}, (TC_SCP03_mode)session->mode,
        (TC_bytes){session->chaining_value, sizeof session->chaining_value},
        (TC_bytes){output.data, data_length}, status_word,
        (TC_buffer){output.data + data_length, mac_length});
    if (result != TC_SCP_OK) {
      TC_secure_zero(output.data, data_length);
      return result;
    }
  }
  *written = data_length + mac_length;
  session->pending_response = 0;
  return TC_SCP_OK;
}

#if TC_SCP_ENABLE_03 && TC_SCP03_ENABLE_CARD
TC_SCP_result TC_SCP03_session_response_protect(TC_buffer storage, TC_bytes response_data,
                                                uint16_t status_word, TC_buffer output,
                                                size_t* written)
{
  return scp_aes_session_response_protect(TC_SCP03_SESSION_MAGIC, storage, response_data,
                                          status_word, output, written);
}
#endif

#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
TC_SCP_result TC_SCP11_session_response_protect(TC_buffer storage, TC_bytes response_data,
                                                uint16_t status_word, TC_buffer output,
                                                size_t* written)
{
  return scp_aes_session_response_protect(TC_SCP11_SESSION_MAGIC, storage, response_data,
                                          status_word, output, written);
}
#endif
#endif

#if TC_AES_MESSAGING_HOST
static TC_SCP_result scp_aes_session_response_unprotect(uint32_t protocol, TC_buffer storage,
                                                        TC_bytes protected_response_data,
                                                        uint16_t status_word, TC_buffer clear_data,
                                                        size_t* written)
{
  tc_scp_aes_session* session = tc_scp_aes_session_get(storage, protocol);
  TC_SCP03_session_keys keys;
  TC_SCP_result result;
  size_t protected_length = protected_response_data.length;
  size_t clear_length;
  uint8_t expected[16];
  if (session == NULL || written == NULL)
    return TC_SCP_ARGUMENT;
  if (!tc_scp_aes_session_active(session, TC_SCP_ROLE_HOST) || !session->pending_response)
    return TC_SCP_INVALID;
  if (!scp_aes_session_io_valid(session, protected_response_data, clear_data, (TC_bytes){NULL, 0},
                                (TC_bytes){(const uint8_t*)written, sizeof *written}))
    return TC_SCP_ARGUMENT;
  if (!scp_aes_status_protected(status_word)) {
    if (protected_length != 0)
      goto invalid_response;
    *written = 0;
    session->pending_response = 0;
    return TC_SCP_OK;
  }

  const size_t mac_length = message_mac_length(session, 1);
  if (protected_length < mac_length)
    goto invalid_response;
  protected_length -= mac_length;
  if (clear_data.capacity < protected_length)
    return TC_SCP_LIMIT;

  tc_scp_aes_session_keys(session, &keys);
  if (mac_length != 0) {
    result = scp_aes_response_mac(
        (TC_bytes){keys.response_mac.data, keys.key_length}, (TC_SCP03_mode)session->mode,
        (TC_bytes){session->chaining_value, sizeof session->chaining_value},
        (TC_bytes){protected_response_data.data, protected_length}, status_word,
        (TC_buffer){expected, mac_length});
    if (result != TC_SCP_OK ||
        TC_ct_equal((TC_bytes){expected, mac_length},
                    (TC_bytes){protected_response_data.data + protected_length, mac_length}) !=
            TC_OK)
      goto invalid_response;
  }
  if (protected_length != 0)
    memcpy(clear_data.data, protected_response_data.data, protected_length);
  clear_length = protected_length;
  if (session->security_level & TC_SCP_SECURITY_R_ENCRYPTION) {
    result =
        scp_aes_decrypt((TC_bytes){keys.encryption.data, keys.key_length}, session->command_counter,
                        1, (TC_buffer){clear_data.data, clear_length}, &clear_length);
    if (result != TC_SCP_OK)
      goto invalid_response;
  }
  *written = clear_length;
  session->pending_response = 0;
  TC_secure_zero(expected, sizeof expected);
  return TC_SCP_OK;

invalid_response:
  TC_secure_zero(expected, sizeof expected);
  TC_secure_zero(clear_data.data, clear_data.capacity);
  tc_scp_aes_session_abort(protocol, storage);
  return TC_SCP_INVALID;
}

#if TC_SCP_ENABLE_03 && TC_SCP03_ENABLE_HOST
TC_SCP_result TC_SCP03_session_response_unprotect(TC_buffer storage,
                                                  TC_bytes protected_response_data,
                                                  uint16_t status_word, TC_buffer clear_data,
                                                  size_t* written)
{
  return scp_aes_session_response_unprotect(
      TC_SCP03_SESSION_MAGIC, storage, protected_response_data, status_word, clear_data, written);
}
#endif

#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_HOST
TC_SCP_result TC_SCP11_session_response_unprotect(TC_buffer storage,
                                                  TC_bytes protected_response_data,
                                                  uint16_t status_word, TC_buffer clear_data,
                                                  size_t* written)
{
  return scp_aes_session_response_unprotect(
      TC_SCP11_SESSION_MAGIC, storage, protected_response_data, status_word, clear_data, written);
}
#endif
#endif

static void clear_messaging_storage(uint32_t protocol, TC_buffer storage)
{
#if TC_SCP_ENABLE_03 && TC_SCP_ENABLE_11
  const uint32_t other =
      protocol == TC_SCP03_SESSION_MAGIC ? TC_SCP11_SESSION_MAGIC : TC_SCP03_SESSION_MAGIC;
  if (tc_scp_aes_session_get(storage, other) != NULL)
    return;
#else
  (void)protocol;
#endif
  if (storage.capacity != 0 && tc_internal_span_valid(storage.data, storage.capacity))
    TC_secure_zero(storage.data, storage.capacity);
}

void tc_scp_aes_session_abort(uint32_t protocol, TC_buffer storage)
{
  tc_scp_aes_session* session = tc_scp_aes_session_get(storage, protocol);
  uint32_t magic;
  size_t total;
  uint8_t key_length;
  uint8_t role;
  if (session == NULL) {
    clear_messaging_storage(protocol, storage);
    return;
  }
  magic = session->magic;
  total = session->total_size;
  key_length = session->key_length;
  role = session->role;
  TC_secure_zero(storage.data, total);
  session = (tc_scp_aes_session*)storage.data;
  session->magic = magic;
  session->total_size = total;
  session->key_length = key_length;
  session->role = role;
  session->state = TC_SCP_SESSION_ABORTED;
}

#if TC_SCP_ENABLE_03
void TC_SCP03_session_abort(TC_buffer storage)
{
  tc_scp_aes_session_abort(TC_SCP03_SESSION_MAGIC, storage);
}
#endif

#if TC_SCP_ENABLE_11
void TC_SCP11_session_abort(TC_buffer storage)
{
  tc_scp_aes_session_abort(TC_SCP11_SESSION_MAGIC, storage);
}
#endif

#if TC_SCP_ENABLE_03
void TC_SCP03_session_clear(TC_buffer storage)
{
  clear_messaging_storage(TC_SCP03_SESSION_MAGIC, storage);
}
#endif

#if TC_SCP_ENABLE_11
void TC_SCP11_session_clear(TC_buffer storage)
{
  clear_messaging_storage(TC_SCP11_SESSION_MAGIC, storage);
}
#endif

#endif
