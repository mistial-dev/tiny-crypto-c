/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes_dynamic.h>
#include <tiny_crypto/des.h>

/* A declaration of an excluded entry point would conflict with these names. */
enum {
  TC_AES_ECB_decrypt,
  TC_AES_CBC_encrypt,
  TC_AES_dynamic_decrypt,
  TC_AES_dynamic_CBC_decrypt,
  TC_AES_dynamic_CMAC_init,
  TC_DES_ECB_encrypt,
  TC_DES_CBC_encrypt,
  TC_DES_CBC_decrypt,
  TC_DES_CBC_encrypt_inverse,
  TC_DES_CFB1_decrypt,
  TC_DES_CFB8_encrypt,
  TC_DES_CFB64_encrypt
};

int main(void)
{
  const uint8_t key[32] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
                           0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
                           0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};
  /* NIST SP 800-38B AES-256 example 13, empty message. */
  uint8_t tag[16] = {0x02, 0x89, 0x62, 0xf6, 0x1b, 0x7b, 0xf8, 0x9e,
                     0xfc, 0x6b, 0x55, 0x1f, 0x46, 0x67, 0xd9, 0x83};
  TC_AES_dynamic_key aes;
  uint8_t block[16] = {0}, iv[16] = {0};
  const TC_bytes message = {NULL, 0};
  const TC_bytes expected = {tag, sizeof tag};
  const TC_buffer data = {block, sizeof block};
  const TC_buffer chaining = {iv, sizeof iv};

  if (TC_AES_dynamic_key_init(&aes, (TC_bytes){key, sizeof key}) != TC_OK ||
      TC_AES_dynamic_CMAC_verify(&aes, message, expected) != TC_OK)
    return 1;
  tag[0] ^= 1;
  if (TC_AES_dynamic_CMAC_verify(&aes, message, expected) != TC_MISMATCH ||
      TC_AES_dynamic_encrypt(&aes, data) != TC_ERROR ||
      TC_AES_dynamic_CBC_encrypt(&aes, chaining, data) != TC_ERROR || block[0] != 0 || iv[0] != 0)
    return 2;
  if (TC_AES_dynamic_key_init(&aes, (TC_bytes){key, 16}) != TC_OK ||
      TC_AES_dynamic_encrypt(&aes, data) != TC_OK ||
      TC_AES_dynamic_CBC_encrypt(&aes, chaining, data) != TC_OK)
    return 3;
  if (!TC_AES_DYNAMIC_KEY_LENGTH_SUPPORTED(16) || TC_AES_DYNAMIC_KEY_LENGTH_SUPPORTED(24) ||
      !TC_AES_DYNAMIC_KEY_LENGTH_SUPPORTED(32) ||
      TC_AES_dynamic_key_init(&aes, (TC_bytes){key, 24}) != TC_ERROR ||
      TC_AES_dynamic_encrypt(&aes, data) != TC_ERROR)
    return 4;
  TC_AES_dynamic_key_clear(&aes);
  return 0;
}
