/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_SCP_AES_MESSAGE_INTERNAL_H_
#define TC_SCP_AES_MESSAGE_INTERNAL_H_
#include <tiny_crypto/scp.h>
#include "internal.h"

#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
#define TC_SCP03_SESSION_MAGIC 0x53435033u
#define TC_SCP11_SESSION_MAGIC 0x53435011u
typedef struct {
  uint32_t magic;
  size_t total_size;
  uint32_t command_counter;
  uint8_t chaining_value[16];
  uint8_t key_length;
  uint8_t role;
  uint8_t mode;
  uint8_t implementation;
  uint8_t state;
  uint8_t security_level;
  uint8_t base_security_level;
  uint8_t pending_response;
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
  uint8_t scp11_variant;
  TC_SCP11_command_policy command_policy;
  void* policy_context;
#endif
} tc_scp_aes_session;

static inline int tc_scp_aes_buffers_disjoint(TC_buffer left, TC_buffer right)
{
  return tc_internal_ranges_disjoint(left.data, left.capacity, right.data, right.capacity);
}

static inline int tc_scp_aes_expects_response(const tc_scp_aes_session* session)
{
  /* SCP11c offline scripts use command-only messaging. */
  return session->magic != TC_SCP11_SESSION_MAGIC ||
         (session->security_level & TC_SCP_SECURITY_R_MAC);
}

/* Session operations. The messaging values match TC_SCP_message_operation. */
typedef enum {
  TC_SCP_AES_COMMAND_PROTECT = TC_SCP_COMMAND_PROTECT,
  TC_SCP_AES_COMMAND_UNPROTECT = TC_SCP_COMMAND_UNPROTECT,
  TC_SCP_AES_RESPONSE_PROTECT = TC_SCP_RESPONSE_PROTECT,
  TC_SCP_AES_RESPONSE_UNPROTECT = TC_SCP_RESPONSE_UNPROTECT,
  TC_SCP_AES_RESPONSE_NE,
  TC_SCP_AES_EXTERNAL_COMMAND,
  TC_SCP_AES_EXTERNAL_FINISH,
  TC_SCP_AES_EXTERNAL_ACCEPT,
  TC_SCP_AES_CHANGE_RMAC,
  TC_SCP_AES_END_RMAC
} tc_scp_aes_operation;

/* 1 when the session's role and phase allow the operation. The native checks
 * and the host ABI share these rules. The host ABI reports a refusal here as
 * STATE. An aborted session allows nothing. */
static inline TC_ALWAYS_INLINE int tc_scp_aes_in_phase(const tc_scp_aes_session* session,
                                                       tc_scp_aes_operation operation)
{
  if (session == NULL)
    return 0;
  const int host = session->role == TC_SCP_ROLE_HOST;
  const int card = session->role == TC_SCP_ROLE_CARD;
  const int active = session->state == TC_SCP_SESSION_ACTIVE;
  const int idle = active && !session->pending_response;
  const int due = active && session->pending_response;
  const int peer = host && session->state == TC_SCP_SESSION_PEER_AUTHENTICATED;
  const unsigned response = TC_SCP_SECURITY_R_MAC | TC_SCP_SECURITY_R_ENCRYPTION;
  switch (operation) {
  case TC_SCP_AES_COMMAND_PROTECT:
    return host && idle;
  case TC_SCP_AES_COMMAND_UNPROTECT:
    return card && idle;
  case TC_SCP_AES_RESPONSE_PROTECT:
    return card && due;
  case TC_SCP_AES_RESPONSE_UNPROTECT:
    return host && due;
  case TC_SCP_AES_RESPONSE_NE:
    return host && active && tc_scp_aes_expects_response(session);
  case TC_SCP_AES_EXTERNAL_COMMAND:
    return peer && !session->pending_response;
  case TC_SCP_AES_EXTERNAL_FINISH:
    return peer && session->pending_response;
  case TC_SCP_AES_EXTERNAL_ACCEPT:
    return card && session->state == TC_SCP_SESSION_INITIALIZED;
  case TC_SCP_AES_CHANGE_RMAC:
    return idle;
  case TC_SCP_AES_END_RMAC:
    return idle &&
           (session->security_level & response) != (session->base_security_level & response);
  }
  return 0;
}

#if TC_SCP_ENABLE_03
/* 1 when a BEGIN R-MAC at this level adds response protection to the session. */
static inline int tc_scp_aes_rmac_in_phase(const tc_scp_aes_session* session, uint8_t level)
{
  if (!tc_scp_aes_in_phase(session, TC_SCP_AES_CHANGE_RMAC) ||
      !(session->security_level & TC_SCP_SECURITY_C_MAC))
    return 0;
  if (level == TC_SCP_SECURITY_R_MAC)
    return !(session->security_level & TC_SCP_SECURITY_R_MAC);
  return !(session->security_level & TC_SCP_SECURITY_R_ENCRYPTION) &&
         (session->security_level & TC_SCP_SECURITY_C_ENCRYPTION);
}
#endif

static inline void tc_scp_aes_session_keys(tc_scp_aes_session* session, TC_SCP03_session_keys* keys)
{
  uint8_t* bytes = (uint8_t*)(session + 1);
  keys->encryption = (TC_buffer){bytes, session->key_length};
  keys->command_mac = (TC_buffer){bytes + session->key_length, session->key_length};
  keys->response_mac = (TC_buffer){bytes + 2u * session->key_length, session->key_length};
  keys->key_length = session->key_length;
}

#if TC_SCP_ENABLE_03
static inline int scp03_key_valid(TC_bytes key)
{
  return tc_internal_span_valid(key.data, key.length) &&
         TC_AES_WIDTH_ALLOWED(TC_SCP03_AES_MASK, key.length);
}

static inline int scp03_mode_valid(TC_SCP03_mode mode)
{
  return (mode == TC_SCP03_S8 && TC_SCP03_ENABLE_S8) ||
         (mode == TC_SCP03_S16 && TC_SCP03_ENABLE_S16);
}

#endif

tc_scp_aes_session* tc_scp_aes_session_get(TC_buffer storage, uint32_t protocol);
TC_SCP_result tc_scp_aes_session_clear(uint32_t protocol, TC_buffer storage);
void tc_scp_aes_session_abort(uint32_t protocol, TC_buffer storage);
TC_SCP_result tc_scp_aes_command_mac(TC_bytes session_mac, TC_SCP03_mode mode,
                                     TC_bytes chaining_value, TC_SCP_command command, TC_buffer mac,
                                     TC_buffer next_chaining_value);
#endif
#endif
