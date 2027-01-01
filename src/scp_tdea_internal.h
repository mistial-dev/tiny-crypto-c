/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_SCP_TDEA_INTERNAL_H_
#define TC_SCP_TDEA_INTERNAL_H_

#include "scp_buffer_internal.h"
#include "des_internal.h"

static inline void tc_scp_tdea_activate(uint8_t* first_command, uint8_t* state, uint8_t* card,
                                        uint8_t* host)
{
  *first_command = 0;
  *state = TC_SCP_SESSION_ACTIVE;
  TC_secure_zero(card, TC_SCP_TDEA_CRYPTOGRAM_BYTES);
  TC_secure_zero(host, TC_SCP_TDEA_CRYPTOGRAM_BYTES);
}

/* SCP01 and SCP02 session operations tied to a role and a phase. */
typedef enum {
  TC_SCP_TDEA_AUTHENTICATE_PEER,
  TC_SCP_TDEA_EXTERNAL_COMMAND,
  TC_SCP_TDEA_EXTERNAL_FINISH,
  TC_SCP_TDEA_CARD_CRYPTOGRAM,
  TC_SCP_TDEA_EXTERNAL_ACCEPT,
  TC_SCP_TDEA_COMMAND_PROTECT,
  TC_SCP_TDEA_COMMAND_UNPROTECT
} tc_scp_tdea_operation;

/* 1 when the role and phase allow the operation. The native checks and the
 * host ABI share these rules. The host ABI reports a refusal here as STATE.
 * An aborted session allows nothing. */
static inline TC_ALWAYS_INLINE int tc_scp_tdea_in_phase(uint8_t role, uint8_t state,
                                                        tc_scp_tdea_operation operation)
{
  const int host = role == TC_SCP_ROLE_HOST;
  const int card = role == TC_SCP_ROLE_CARD;
  switch (operation) {
  case TC_SCP_TDEA_AUTHENTICATE_PEER:
    return host && state == TC_SCP_SESSION_INITIALIZED;
  case TC_SCP_TDEA_EXTERNAL_COMMAND:
    return host && state == TC_SCP_SESSION_PEER_AUTHENTICATED;
  case TC_SCP_TDEA_EXTERNAL_FINISH:
    return host && state == TC_SCP_SESSION_RESPONSE_PENDING;
  case TC_SCP_TDEA_CARD_CRYPTOGRAM:
  case TC_SCP_TDEA_EXTERNAL_ACCEPT:
    return card && state == TC_SCP_SESSION_INITIALIZED;
  case TC_SCP_TDEA_COMMAND_PROTECT:
    return host && state == TC_SCP_SESSION_ACTIVE;
  case TC_SCP_TDEA_COMMAND_UNPROTECT:
    return card && state == TC_SCP_SESSION_ACTIVE;
  }
  return 0;
}

#if TC_SCP_ENABLE_02
/* Values of TC_SCP02_session.rmac_active. */
enum { RMAC_DISABLED, RMAC_BEGIN, RMAC_EXPLICIT };

/* SCP02 response authentication operations. */
typedef enum {
  TC_SCP02_RESPONSE_PROTECT,
  TC_SCP02_RESPONSE_UNPROTECT,
  TC_SCP02_BEGIN_RMAC,
  TC_SCP02_CARD_END_RMAC,
  TC_SCP02_HOST_END_RMAC
} tc_scp02_operation;

static inline TC_ALWAYS_INLINE int tc_scp02_in_phase(const TC_SCP02_session* session,
                                                     tc_scp02_operation operation)
{
  const int host = session->role == TC_SCP_ROLE_HOST;
  const int card = session->role == TC_SCP_ROLE_CARD;
  const int active = session->state == TC_SCP_SESSION_ACTIVE;
  switch (operation) {
  case TC_SCP02_RESPONSE_PROTECT:
    return card && active && session->rmac_active;
  case TC_SCP02_RESPONSE_UNPROTECT:
    return host && active && session->rmac_active;
  case TC_SCP02_BEGIN_RMAC:
    return active && !session->first_command && session->rmac_active == RMAC_DISABLED;
  case TC_SCP02_CARD_END_RMAC:
    return card && active && session->rmac_active == RMAC_BEGIN;
  case TC_SCP02_HOST_END_RMAC:
    return host && active && session->rmac_active == RMAC_BEGIN;
  }
  return 0;
}
#endif

int tc_scp_span_is(TC_bytes span, size_t length);
int tc_scp_disjoint(const void* output, size_t length, TC_bytes input);
int tc_scp_tdea_storage_disjoint(const void* session, size_t session_size,
                                 const TC_SCP_TDEA_workspace* workspace, const TC_bytes* buffers,
                                 size_t buffer_count);
int tc_scp_tdea_io_disjoint(const void* session, size_t session_size,
                            const TC_SCP_TDEA_workspace* workspace, const TC_bytes* writes,
                            size_t write_count, const TC_bytes* inputs, size_t input_count);
TC_status tc_scp_key_load(TC_SCP_TDEA_workspace* workspace, TC_bytes key);
void tc_scp_tdea_encrypt(TC_SCP_TDEA_workspace* workspace, uint8_t block[8]);
#if TC_SCP01_ENABLE_HOST || TC_SCP_ENABLE_02
TC_status tc_scp_tdea_cbc_encrypt(TC_SCP_TDEA_workspace* workspace, uint8_t* data, size_t length);
#endif
#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
TC_status tc_scp_tdea_cbc_decrypt(TC_SCP_TDEA_workspace* workspace, uint8_t* data, size_t length);
#endif
TC_status tc_scp_full_mac(TC_SCP_TDEA_workspace* workspace, TC_bytes data, const uint8_t iv[8],
                          uint8_t tag[8]);
TC_status tc_scp_retail_mac(TC_SCP_TDEA_workspace* workspace, TC_bytes data, const uint8_t iv[8],
                            uint8_t tag[8]);
TC_status tc_scp_pad80(TC_bytes input, TC_buffer output, size_t prefix, size_t* written);
#if TC_SCP01_ENABLE_CARD
int tc_scp01_clear_length(const uint8_t* data, size_t length, size_t* clear_length);
#endif
TC_SCP_result tc_scp_command_mac(TC_SCP_TDEA_workspace* workspace, TC_bytes key,
                                 const uint8_t chain[8], TC_SCP_command command, int retail,
                                 int encrypt_icv, int unmodified, size_t wire_length,
                                 uint8_t tag[8]);
uint8_t tc_scp_mac_cla(uint8_t cla, int protected_header);
uint8_t tc_scp_wire_cla(uint8_t cla);
#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
uint8_t tc_scp_clear_cla(uint8_t cla);
#endif
int tc_scp_level_valid(uint8_t level, int rmac);

enum {
  TC_SCP_EXTERNAL_RETAIL = 1,
  TC_SCP_EXTERNAL_UNMODIFIED = 2,
};
int tc_scp_external_cla(uint8_t cla, int supplementary);
#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
TC_SCP_result tc_scp_tdea_verify_peer(const void* session, size_t session_size,
                                      const TC_SCP_TDEA_workspace* workspace,
                                      const uint8_t expected[TC_SCP_TDEA_CRYPTOGRAM_BYTES],
                                      TC_bytes received, uint8_t* state);
TC_SCP_result tc_scp_external_build(TC_SCP_TDEA_workspace* workspace, TC_bytes key,
                                    TC_SCP_command auth, unsigned mac_options, TC_buffer output,
                                    uint8_t tag[8], TC_SCP_command* command);
#endif
#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
TC_SCP_result tc_scp_external_check(TC_SCP_TDEA_workspace* workspace, TC_bytes key,
                                    TC_SCP_command command, unsigned mac_options,
                                    const uint8_t host_cryptogram[8], uint8_t tag[8]);
#endif
TC_SCP_result tc_scp01_cryptogram(TC_SCP_TDEA_workspace* workspace, TC_bytes key, TC_bytes host,
                                  TC_bytes card, TC_buffer output, int host_cryptogram);
TC_SCP_result tc_scp02_cryptogram(TC_SCP_TDEA_workspace* workspace, TC_bytes key, TC_bytes host,
                                  TC_bytes sequence, TC_bytes card, TC_buffer output,
                                  int host_cryptogram);

TC_SCP_result
tc_scp02_session_keys_derive_for_counters(TC_SCP_TDEA_workspace* workspace,
                                          TC_bytes static_encryption, TC_bytes static_mac,
                                          TC_bytes static_data_encryption, TC_bytes command_counter,
                                          TC_bytes response_counter, TC_SCP02_session_keys* out);
TC_SCP_result tc_scp_compare(const uint8_t expected[8], TC_bytes received);

/* The SCP01 and SCP02 session core. Each protocol describes one of its
 * sessions with this view. The pointers borrow the session's fields. */
typedef struct {
  void* session;
  size_t session_size;
  TC_SCP_TDEA_workspace* workspace;
  const uint8_t* command_mac_key; /* 16 bytes */
  const uint8_t* encryption_key;  /* 16 bytes */
  uint8_t* card_cryptogram;
  uint8_t* host_cryptogram;
  uint8_t* command_icv;
  uint8_t* security_level;
  uint8_t* state;
  uint8_t* first_command;
  uint8_t role;
  uint8_t retail_mac;      /* SCP02 retail C-MAC, SCP01 full TDEA C-MAC */
  uint8_t encrypt_icv;     /* encrypt the chaining ICV after the first command */
  uint8_t unmodified_mac;  /* C-MAC over the APDU before secure messaging */
  uint8_t length_prefixed; /* SCP01 encrypts Lc, data and optional padding */
  uint8_t supplementary;   /* accepts further interindustry CLA values */
  uint8_t rmac_levels;     /* accepts the R-MAC security level */
  void (*activate)(void* session);
  void (*abort)(void* session);
} tc_scp_tdea_session;

/* A build with both protocols links one copy of the session core from
 * scp_tdea.c. A build with one protocol compiles scp_tdea_session_internal.h
 * into that protocol's file, where the view's fields are constants and the
 * other protocol's branches fold away. */
#define TC_SCP_TDEA_SESSION_SHARED (TC_SCP_ENABLE_01 && TC_SCP_ENABLE_02)
#if TC_SCP_TDEA_SESSION_SHARED
#define TC_SCP_TDEA_SESSION_API
#define TC_SCP_TDEA_VIEW_API static
#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
TC_SCP_result tc_scp_tdea_external_finish(const tc_scp_tdea_session* s, uint16_t status_word);
TC_SCP_result tc_scp_tdea_authenticate_peer(const tc_scp_tdea_session* s, TC_bytes received);
TC_SCP_result tc_scp_tdea_host_external(const tc_scp_tdea_session* s, uint8_t cla,
                                        uint8_t security_level, TC_buffer output,
                                        TC_SCP_command* command);
TC_SCP_result tc_scp_tdea_command_protect(const tc_scp_tdea_session* s, TC_SCP_command command,
                                          TC_buffer output, size_t* written);
#endif
#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
TC_SCP_result tc_scp_tdea_session_cryptogram(const tc_scp_tdea_session* s, TC_buffer output);
TC_SCP_result tc_scp_tdea_external_accept(const tc_scp_tdea_session* s, TC_SCP_command command);
TC_SCP_result tc_scp_tdea_command_unprotect(const tc_scp_tdea_session* s, TC_bytes input,
                                            TC_buffer clear, TC_SCP_command* command);
#endif
#else
#define TC_SCP_TDEA_SESSION_API static inline
/* Inlining the view lets the compiler see its constant fields. */
#define TC_SCP_TDEA_VIEW_API static inline TC_ALWAYS_INLINE
#endif

#endif
