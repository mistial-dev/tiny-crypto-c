/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include "scp_tdea_internal.h"
#if !TC_SCP_TDEA_SESSION_SHARED
#include "scp_tdea_session_internal.h"
#endif

#if TC_SCP_ENABLE_01
TC_SCP_result TC_SCP01_implementation_check(uint8_t implementation)
{
  return implementation == 0x05 || implementation == 0x15 ? TC_SCP_OK : TC_SCP_UNSUPPORTED;
}

TC_SCP_result TC_SCP01_session_init(TC_SCP01_session* session,
                                    const TC_SCP01_session_request* request,
                                    TC_SCP_TDEA_workspace* workspace)
{
  TC_SCP_result result;
  if (session == NULL || request == NULL || workspace == NULL ||
      (request->role != TC_SCP_ROLE_HOST && request->role != TC_SCP_ROLE_CARD))
    return TC_SCP_ARGUMENT;
#if !TC_SCP01_ENABLE_HOST
  if (request->role == TC_SCP_ROLE_HOST)
    return TC_SCP_UNSUPPORTED;
#endif
#if !TC_SCP01_ENABLE_CARD
  if (request->role == TC_SCP_ROLE_CARD)
    return TC_SCP_UNSUPPORTED;
#endif
  result = TC_SCP01_implementation_check(request->implementation);
  if (result != TC_SCP_OK)
    return result;
  const TC_bytes inputs[] = {{(const uint8_t*)request, sizeof *request},
                             request->static_encryption,
                             request->static_mac,
                             request->host_challenge,
                             request->card_challenge};
  if (!tc_scp_tdea_storage_disjoint(session, sizeof *session, workspace, inputs,
                                    sizeof inputs / sizeof inputs[0]))
    return TC_SCP_ARGUMENT;
  if (session->workspace != NULL && session->workspace != workspace)
    return TC_SCP_ARGUMENT;
  TC_secure_zero(session, sizeof *session);
  session->workspace = workspace;
  result = TC_SCP01_session_keys_derive(workspace, request->static_encryption, request->static_mac,
                                        request->host_challenge, request->card_challenge,
                                        &session->keys);
  const TC_bytes encryption = {session->keys.encryption, sizeof session->keys.encryption};
  if (result == TC_SCP_OK)
    result =
        tc_scp01_cryptogram(workspace, encryption, request->host_challenge, request->card_challenge,
                            (TC_buffer){session->card_cryptogram, 8}, 0);
  if (result == TC_SCP_OK)
    result =
        tc_scp01_cryptogram(workspace, encryption, request->host_challenge, request->card_challenge,
                            (TC_buffer){session->host_cryptogram, 8}, 1);
  if (result != TC_SCP_OK) {
    TC_SCP01_session_clear(session);
    return result;
  }
  session->implementation = request->implementation;
  session->role = (uint8_t)request->role;
  session->state = TC_SCP_SESSION_INITIALIZED;
  session->first_command = 1;
  return TC_SCP_OK;
}

static void activate(TC_SCP01_session* session)
{
  tc_scp_tdea_activate(&session->first_command, &session->state, session->card_cryptogram,
                       session->host_cryptogram);
}

static void activate_callback(void* session)
{
  activate((TC_SCP01_session*)session);
}

static void abort_callback(void* session)
{
  TC_SCP01_session_abort((TC_SCP01_session*)session);
}

/* The fields the shared TDEA session core works on. */
TC_SCP_TDEA_VIEW_API tc_scp_tdea_session session_view(TC_SCP01_session* session)
{
  return (tc_scp_tdea_session){.session = session,
                               .session_size = sizeof *session,
                               .workspace = session->workspace,
                               .command_mac_key = session->keys.command_mac,
                               .encryption_key = session->keys.encryption,
                               .card_cryptogram = session->card_cryptogram,
                               .host_cryptogram = session->host_cryptogram,
                               .command_icv = session->command_icv,
                               .security_level = &session->security_level,
                               .state = &session->state,
                               .first_command = &session->first_command,
                               .role = session->role,
                               .encrypt_icv = session->implementation == 0x15,
                               .length_prefixed = 1,
                               .activate = activate_callback,
                               .abort = abort_callback};
}

#if TC_SCP01_ENABLE_HOST
TC_SCP_result TC_SCP01_session_authenticate_peer(TC_SCP01_session* session,
                                                 TC_bytes card_cryptogram)
{
  if (session == NULL)
    return TC_SCP_ARGUMENT;
  const tc_scp_tdea_session s = session_view(session);
  return tc_scp_tdea_authenticate_peer(&s, card_cryptogram);
}

TC_SCP_result TC_SCP01_host_external_command(TC_SCP01_session* session, uint8_t cla,
                                             uint8_t security_level, TC_buffer output,
                                             TC_SCP_command* command)
{
  if (session == NULL)
    return TC_SCP_ARGUMENT;
  const tc_scp_tdea_session s = session_view(session);
  return tc_scp_tdea_host_external(&s, cla, security_level, output, command);
}

TC_SCP_result TC_SCP01_host_external_finish(TC_SCP01_session* session, uint16_t status_word)
{
  if (session == NULL)
    return TC_SCP_ARGUMENT;
  const tc_scp_tdea_session s = session_view(session);
  return tc_scp_tdea_external_finish(&s, status_word);
}

TC_SCP_result TC_SCP01_command_protect(TC_SCP01_session* session, TC_SCP_command command,
                                       TC_buffer output, size_t* written)
{
  if (session == NULL)
    return TC_SCP_ARGUMENT;
  const tc_scp_tdea_session s = session_view(session);
  return tc_scp_tdea_command_protect(&s, command, output, written);
}
#endif

#if TC_SCP01_ENABLE_CARD
TC_SCP_result TC_SCP01_card_session_cryptogram(const TC_SCP01_session* session, TC_buffer output)
{
  if (session == NULL)
    return TC_SCP_ARGUMENT;
  /* The core only reads the session here. */
  const tc_scp_tdea_session s = session_view((TC_SCP01_session*)session);
  return tc_scp_tdea_session_cryptogram(&s, output);
}

TC_SCP_result TC_SCP01_card_external_accept(TC_SCP01_session* session, TC_SCP_command command)
{
  if (session == NULL)
    return TC_SCP_ARGUMENT;
  const tc_scp_tdea_session s = session_view(session);
  return tc_scp_tdea_external_accept(&s, command);
}

TC_SCP_result TC_SCP01_command_unprotect(TC_SCP01_session* session, TC_bytes input, TC_buffer clear,
                                         TC_SCP_command* command)
{
  if (session == NULL)
    return TC_SCP_ARGUMENT;
  const tc_scp_tdea_session s = session_view(session);
  return tc_scp_tdea_command_unprotect(&s, input, clear, command);
}
#endif

void TC_SCP01_session_abort(TC_SCP01_session* session)
{
  if (session != NULL) {
    TC_secure_zero(&session->keys, sizeof session->keys);
    TC_secure_zero(session->card_cryptogram, sizeof session->card_cryptogram);
    TC_secure_zero(session->host_cryptogram, sizeof session->host_cryptogram);
    TC_secure_zero(session->command_icv, sizeof session->command_icv);
    if (session->workspace != NULL)
      TC_secure_zero(session->workspace, sizeof *session->workspace);
    session->security_level = 0;
    session->state = TC_SCP_SESSION_ABORTED;
  }
}
void TC_SCP01_session_clear(TC_SCP01_session* session)
{
  if (session != NULL) {
    if (session->workspace != NULL)
      TC_secure_zero(session->workspace, sizeof *session->workspace);
    TC_secure_zero(session, sizeof *session);
  }
}
#endif
