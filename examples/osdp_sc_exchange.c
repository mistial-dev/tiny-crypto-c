/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include <tiny_crypto/osdp_sc.h>

int main(void)
{
  /* Fixed inputs make this local exchange reproducible. A deployment provisions
   * a secret SCBK and obtains fresh 8-byte challenges from a secure RNG. */
  const uint8_t scbk[16] = {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
                            0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f};
  const uint8_t acu_random[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  const uint8_t pd_random[8] = {9, 10, 11, 12, 13, 14, 15, 16};
  const uint8_t payload[] = {1, 2, 3};
  /* The application encodes these authenticated prefixes. The length bytes
   * include the padded payload, four-byte tag, and link trailer. */
  const uint8_t command[] = {0x53, 1, 0x1d, 0, 9, 2, 0x17, 0x69};
  const uint8_t reply[] = {0x53, 0x81, 0x0d, 0, 9, 2, 0x16, 0x40};
  const TC_OSDP_SC_key key = {TC_OSDP_SC_PROVISIONED, {scbk, sizeof scbk}};
  const TC_bytes a = {acu_random, sizeof acu_random}, b = {pd_random, sizeof pd_random};
  const TC_bytes empty = {0};
  const TC_buffer no_output = {0};
  TC_OSDP_SC_session acu = {0}, pd = {0};
  uint8_t pd_proof[16], acu_proof[16], rmac[16], ciphertext[16], plaintext[16], tag[4];
  size_t written;
  int result = 1;

#if TC_AES_SBOX_RUNTIME_TABLES
  TC_AES_init_sbox();
#endif

  if (TC_OSDP_SC_acu_start(&acu, &key, a) != TC_OSDP_SC_OK ||
      TC_OSDP_SC_pd_start(&pd, &key, a, b, (TC_buffer){pd_proof, sizeof pd_proof}) !=
          TC_OSDP_SC_OK ||
      TC_OSDP_SC_acu_verify(&acu, b, (TC_bytes){pd_proof, sizeof pd_proof},
                            (TC_buffer){acu_proof, sizeof acu_proof}) != TC_OSDP_SC_OK ||
      TC_OSDP_SC_pd_complete(&pd, (TC_bytes){acu_proof, sizeof acu_proof},
                             (TC_buffer){rmac, sizeof rmac}) != TC_OSDP_SC_OK ||
      TC_OSDP_SC_acu_complete(&acu, (TC_bytes){rmac, sizeof rmac}) != TC_OSDP_SC_OK)
    goto cleanup;

  const TC_bytes cmd = {command, sizeof command}, ack = {reply, sizeof reply};
  const TC_buffer tag_output = {tag, sizeof tag};
  const TC_bytes tag_input = {tag, sizeof tag};
  if (TC_OSDP_SC_seal(&acu, cmd, (TC_bytes){payload, sizeof payload},
                      (TC_buffer){ciphertext, sizeof ciphertext}, tag_output) != TC_OSDP_SC_OK ||
      TC_OSDP_SC_open(&pd, cmd, (TC_bytes){ciphertext, sizeof ciphertext}, tag_input,
                      (TC_buffer){plaintext, sizeof plaintext}, &written) != TC_OSDP_SC_OK ||
      TC_ct_equal((TC_bytes){plaintext, written}, (TC_bytes){payload, sizeof payload}) != TC_OK ||
      TC_OSDP_SC_seal(&pd, ack, empty, no_output, tag_output) != TC_OSDP_SC_OK ||
      TC_OSDP_SC_open(&acu, ack, empty, tag_input, no_output, &written) != TC_OSDP_SC_OK ||
      written != 0)
    goto cleanup;
  result = 0;

cleanup:
  TC_OSDP_SC_clear(&pd);
  TC_OSDP_SC_clear(&acu);
  TC_secure_zero(pd_proof, sizeof pd_proof);
  TC_secure_zero(acu_proof, sizeof acu_proof);
  TC_secure_zero(rmac, sizeof rmac);
  TC_secure_zero(ciphertext, sizeof ciphertext);
  TC_secure_zero(plaintext, sizeof plaintext);
  TC_secure_zero(tag, sizeof tag);
  return result;
}
