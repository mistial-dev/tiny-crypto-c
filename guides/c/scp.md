<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Exchange an encrypted command and response in C

Run this example with both roles in one process. Follow the host's command through protection
and recovery on the card, then follow the response back. The two roles need separate storage
because each tracks its own progress through the exchange.

```c
/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include <tiny_crypto/scp.h>

#include <string.h>

/* Local exchange with fixed credentials for demonstration. An application
 * provisions its own keys and generates fresh challenges for each channel. */
int main(void)
{
  static const uint8_t enc_key[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
  static const uint8_t mac_key[16] = {16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};
  static const uint8_t host_nonce[8] = {0, 1, 2, 3, 4, 5, 6, 7};
  static const uint8_t card_nonce[8] = {8, 9, 10, 11, 12, 13, 14, 15};
  static const uint8_t request[] = {'q', 'u', 'e', 'r', 'y'};
  static const uint8_t reply[] = {0x01, 0x02};
  static uint64_t host_storage[64], card_storage[64];
  const size_t size = TC_SCP03_session_size(sizeof enc_key);
  const size_t alignment = TC_SCP03_session_alignment();
  const TC_SCP03_configuration configuration = {
      0x60, {enc_key, sizeof enc_key}, {mac_key, sizeof mac_key}};
  const TC_SCP03_challenges challenges = {{host_nonce, sizeof host_nonce},
                                          {card_nonce, sizeof card_nonce}};
  const TC_SCP_command command = {0xc7, 0xca, 0, 0, {request, sizeof request}};
  uint8_t cryptogram[sizeof card_nonce], wire[32], clear[32];
  TC_SCP_command protected_command, received;
  size_t length;
  int result = 1;

#if TC_AES_SBOX_RUNTIME_TABLES
  TC_AES_init_sbox();
#endif

  if (size == 0 || size > sizeof host_storage || alignment == 0 ||
      (uintptr_t)host_storage % alignment || (uintptr_t)card_storage % alignment) {
    return result;
  }
  const TC_buffer host = {(uint8_t*)host_storage, size};
  const TC_buffer card = {(uint8_t*)card_storage, size};
  const TC_buffer protected_output = {wire, sizeof wire};
  const TC_buffer clear_output = {clear, sizeof clear};
  TC_bytes card_cryptogram;
  if (TC_SCP03_card_begin(card, &configuration, challenges,
                          (TC_buffer){cryptogram, sizeof cryptogram},
                          &card_cryptogram) != TC_SCP_OK ||
      card_cryptogram.length != 8) {
    goto cleanup;
  }
  cryptogram[0] ^= 1;
  if (TC_SCP03_host_begin(host, &configuration, challenges, card_cryptogram) != TC_SCP_INVALID) {
    goto cleanup;
  }
  TC_SCP03_session_clear(host);
  cryptogram[0] ^= 1;
  if (TC_SCP03_host_begin(host, &configuration, challenges, card_cryptogram) != TC_SCP_OK ||
      TC_SCP03_host_external_command(host, 0x84, 0x33, protected_output, &protected_command) !=
          TC_SCP_OK ||
      TC_SCP03_card_external_accept(card, protected_command) != TC_SCP_OK ||
      TC_SCP03_host_external_finish(host, 0x9000) != TC_SCP_OK) {
    goto cleanup;
  }
  if (TC_SCP03_session_command_protect(host, command, protected_output, &protected_command,
                                       &length) != TC_SCP_OK ||
      TC_SCP03_session_command_unprotect(card, protected_command, clear_output, &received) !=
          TC_SCP_OK ||
      received.cla != command.cla || received.ins != command.ins ||
      received.p1 != command.p1 || received.p2 != command.p2 ||
      received.data.length != sizeof request ||
      memcmp(received.data.data, request, sizeof request) != 0) {
    goto cleanup;
  }
  if (TC_SCP03_session_response_protect(card, (TC_bytes){reply, sizeof reply}, 0x9000,
                                        protected_output, &length) != TC_SCP_OK ||
      TC_SCP03_session_response_unprotect(host, (TC_bytes){wire, length}, 0x9000, clear_output,
                                          &length) != TC_SCP_OK ||
      length != sizeof reply || memcmp(clear, reply, sizeof reply) != 0) {
    goto cleanup;
  }
  result = 0;

cleanup:
  TC_SCP03_session_clear(host);
  TC_SCP03_session_clear(card);
  return result;
}
```
