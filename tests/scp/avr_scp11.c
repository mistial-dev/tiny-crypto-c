// SPDX-License-Identifier: GPL-2.0-or-later
#include <tiny_crypto/tiny_crypto.h>

/* Both roles and their scratch live in static storage so the report counts
 * them with the transport buffers. Fixed private scalars are for this probe. */
static TC_EC_workspace workspace;
static uint64_t host_storage[32], card_storage[32];
static uint8_t host_key[5][16], card_key[5][16];
static uint8_t sd_point[65], sd_ephemeral_point[65], oce_point[65];
static uint8_t command_data[83], response[86], scratch[67], clear[32];

static TC_SCP_result prepare_keys(TC_SCP11_session_keys* keys, uint8_t bytes[5][16])
{
  return TC_SCP11_session_keys_init(keys, (TC_buffer){bytes[0], 16}, (TC_buffer){bytes[1], 16},
                                    (TC_buffer){bytes[2], 16}, (TC_buffer){bytes[3], 16},
                                    (TC_buffer){bytes[4], 16});
}

int main(void)
{
  static const uint8_t sd_scalar[32] = {[31] = 1};
  static const uint8_t sd_ephemeral_scalar[32] = {[31] = 2};
  static const uint8_t oce_scalar[32] = {[31] = 3};
  const TC_bytes sd_private = {sd_scalar, sizeof sd_scalar};
  const TC_bytes sd_ephemeral = {sd_ephemeral_scalar, sizeof sd_ephemeral_scalar};
  const TC_bytes oce_private = {oce_scalar, sizeof oce_scalar};
  const TC_buffer host = {(uint8_t*)host_storage, sizeof host_storage};
  const TC_buffer card = {(uint8_t*)card_storage, sizeof card_storage};
  const TC_buffer output = {response, sizeof response};
  const TC_buffer workspace_bytes = {scratch, sizeof scratch};
  const TC_buffer plaintext = {clear, sizeof clear};
  const TC_SCP11_configuration configuration = {.curve = TC_EC_P256, .key_version = 0x11};
  const TC_SCP11_auth_parameters auth = {TC_SCP11_B, 0x3c, 16, 0x11, {0}, {0}};
  TC_work_budget work = {UINT32_MAX};
  TC_SCP11_session_keys host_keys, card_keys;
  TC_SCP11_card_response reply = {.output = output};
  TC_bytes verified_receipt;
  size_t command_length, crt_length;

  if (TC_EC_public_key(TC_EC_P256, sd_private, (TC_buffer){sd_point, sizeof sd_point}, &workspace,
                       &work) != TC_EC_OK ||
      TC_EC_public_key(TC_EC_P256, sd_ephemeral,
                       (TC_buffer){sd_ephemeral_point, sizeof sd_ephemeral_point}, &workspace,
                       &work) != TC_EC_OK ||
      TC_EC_public_key(TC_EC_P256, oce_private, (TC_buffer){oce_point, sizeof oce_point},
                       &workspace, &work) != TC_EC_OK ||
      prepare_keys(&host_keys, host_key) != TC_SCP_OK ||
      prepare_keys(&card_keys, card_key) != TC_SCP_OK ||
      TC_SCP11_auth_command_data(TC_EC_P256, &auth, (TC_bytes){oce_point, sizeof oce_point},
                                 (TC_buffer){command_data, sizeof command_data}, &command_length,
                                 &crt_length) != TC_SCP_OK)
    return 1;

  const TC_bytes auth_command = {command_data, command_length};
  const TC_SCP11_card_reply_request card_request = {
      .command = auth_command,
      .local_static_private = sd_private,
      .local_ephemeral_private = sd_ephemeral,
      .local_public = {sd_ephemeral_point, sizeof sd_ephemeral_point}};
  if (TC_SCP11_card_reply(&configuration, &card_request, &card_keys, &workspace, &work,
                          workspace_bytes, &reply) != TC_SCP_OK)
    return 2;
  const TC_SCP11_host_confirm_request host_request = {
      .command = auth_command,
      .response = reply.encoded,
      .trusted_sd_public = {sd_point, sizeof sd_point},
      .local_ephemeral_private = oce_private};
  if (TC_SCP11_host_confirm(&configuration, &host_request, &host_keys, &workspace, &work,
                            workspace_bytes, &verified_receipt) != TC_SCP_OK ||
      TC_SCP11_messaging_init(host, TC_SCP_ROLE_HOST, TC_SCP03_S8, &auth, &host_keys,
                              verified_receipt) != TC_SCP_OK ||
      TC_SCP11_messaging_init(card, TC_SCP_ROLE_CARD, TC_SCP03_S8, &auth, &card_keys,
                              reply.receipt) != TC_SCP_OK)
    return 3;

  static const uint8_t payload[] = {0x12, 0x34};
  const TC_SCP_command command = {0x80, 0xca, 0, 0, {payload, sizeof payload}};
  TC_SCP_command protected_command, received;
  size_t written;
  if (TC_SCP11_session_command_protect(host, command, output, &protected_command, &written) !=
          TC_SCP_OK ||
      TC_SCP11_session_command_unprotect(card, protected_command, plaintext, &received) !=
          TC_SCP_OK ||
      TC_SCP11_session_response_protect(card, (TC_bytes){payload, sizeof payload}, 0x9000, output,
                                        &written) != TC_SCP_OK ||
      TC_SCP11_session_response_unprotect(host, (TC_bytes){response, written}, 0x9000, plaintext,
                                          &written) != TC_SCP_OK)
    return 4;
  TC_SCP11_session_clear(host);
  TC_SCP11_session_clear(card);
  TC_SCP11_session_keys_clear(&host_keys);
  TC_SCP11_session_keys_clear(&card_keys);
  return written != sizeof payload || clear[0] != payload[0] || clear[1] != payload[1];
}
