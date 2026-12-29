/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include <string.h>
#include "../aes/test_vectors.h"

#if TC_AES_ENABLE_ECB_ENCRYPT || !TC_AES_ENABLE_ECB_DECRYPT
#error "The decrypt-only probe must not require an encryptor"
#endif

int main(void)
{
  struct TC_AES_key_ctx ctx;
  uint8_t block[TC_AES_BLOCKLEN];
  memcpy(block, aes128_ecb_ciphertext, sizeof block);
  TC_status status = TC_AES_key_init(&ctx, (TC_bytes){aes128_key, sizeof aes128_key});
  if (status == TC_OK)
    status = TC_AES_ECB_decrypt(&ctx, (TC_buffer){block, sizeof block});
  TC_AES_key_ctx_clear(&ctx);
  return status != TC_OK || memcmp(block, nist_plaintext, sizeof block) != 0;
}
