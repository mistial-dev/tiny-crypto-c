/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Opt-in AES1 adapter for firmware whose furi_hal_crypto_load_key/unload_key
 * pair owns the same AES1 mutex used by every firmware crypto operation. */
#include <tiny_crypto/crypto_hal.h>
#if TC_ENABLE_AES && (TC_AES_HARDWARE_BLOCK || TC_AES_HARDWARE_CBC_ENCRYPT ||                       \
                      TC_AES_HARDWARE_CBC_MAC)
#include <furi_hal_crypto.h>
#include <furi_hal_cortex.h>
#include <stm32wbxx.h>
#include <string.h>

#if !defined(TC_FLIPPER_AES1_MUTEX_BRIDGE_CONFIRMED) ||                                    \
    TC_FLIPPER_AES1_MUTEX_BRIDGE_CONFIRMED != 1
#error "Confirm the firmware AES1 mutex bridge before building this adapter"
#endif

static uint32_t load_be32(const uint8_t* bytes)
{
  return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
         ((uint32_t)bytes[2] << 8) | bytes[3];
}

static void clear_registers(void)
{
  CLEAR_BIT(AES1->CR, AES_CR_EN);
  AES1->KEYR0 = AES1->KEYR1 = AES1->KEYR2 = AES1->KEYR3 = 0;
  AES1->KEYR4 = AES1->KEYR5 = AES1->KEYR6 = AES1->KEYR7 = 0;
  AES1->IVR0 = AES1->IVR1 = AES1->IVR2 = AES1->IVR3 = 0;
}

#if TC_AES_HARDWARE_BLOCK
TC_status TC_crypto_hal_aes_encrypt_block(const uint8_t* key, size_t key_bytes,
                                          uint8_t block[16])
{
  uint32_t dummy_key[8] = {0};
  uint32_t dummy_iv[4] = {0};
  TC_status result = TC_ERROR;
  if (key_bytes != 16)
    return TC_RESULT_UNSUPPORTED;
  /* A busy key slot leaves every output unchanged, so software takes over. */
  if (!furi_hal_crypto_load_key((const uint8_t*)dummy_key, (const uint8_t*)dummy_iv))
    return TC_RESULT_UNSUPPORTED;

  CLEAR_BIT(AES1->CR, AES_CR_EN);
  MODIFY_REG(AES1->CR, AES_CR_DATATYPE | AES_CR_KEYSIZE | AES_CR_CHMOD | AES_CR_MODE,
             AES_CR_DATATYPE_1); /* 8-bit swap applies to DINR/DOUTR, not KEYR. */
  AES1->KEYR3 = load_be32(key);
  AES1->KEYR2 = load_be32(key + 4);
  AES1->KEYR1 = load_be32(key + 8);
  AES1->KEYR0 = load_be32(key + 12);
  SET_BIT(AES1->CR, AES_CR_CCFC);
  SET_BIT(AES1->CR, AES_CR_EN);
  for (size_t i = 0; i < 4; ++i) {
    uint32_t word;
    memcpy(&word, block + 4 * i, sizeof word);
    AES1->DINR = word;
  }
  FuriHalCortexTimer timer = furi_hal_cortex_timer_get(1000);
  while (!READ_BIT(AES1->SR, AES_SR_CCF)) {
    if (furi_hal_cortex_timer_is_expired(timer))
      goto cleanup;
  }
  SET_BIT(AES1->CR, AES_CR_CCFC);
  for (size_t i = 0; i < 4; ++i) {
    uint32_t word = AES1->DOUTR;
    memcpy(block + 4 * i, &word, sizeof word);
  }
  result = TC_OK;
cleanup:
  clear_registers();
  furi_hal_crypto_unload_key();
  return result;
}
#endif

#if TC_AES_HARDWARE_CBC_ENCRYPT
TC_status TC_crypto_hal_aes_cbc_encrypt(const uint8_t* key, size_t key_bytes,
                                        uint8_t iv[16], uint8_t* blocks, size_t length)
{
  uint32_t dummy_key[8] = {0};
  uint32_t dummy_iv[4] = {0};
  TC_status result = TC_ERROR;
  if (key_bytes != 16)
    return TC_RESULT_UNSUPPORTED;
  if (!length)
    return TC_OK;
  /* A busy key slot leaves every output unchanged, so software takes over. */
  if (!furi_hal_crypto_load_key((const uint8_t*)dummy_key, (const uint8_t*)dummy_iv))
    return TC_RESULT_UNSUPPORTED;

  CLEAR_BIT(AES1->CR, AES_CR_EN);
  MODIFY_REG(AES1->CR, AES_CR_DATATYPE | AES_CR_KEYSIZE | AES_CR_CHMOD | AES_CR_MODE,
             AES_CR_DATATYPE_1 | AES_CR_CHMOD_0);
  AES1->KEYR3 = load_be32(key);
  AES1->KEYR2 = load_be32(key + 4);
  AES1->KEYR1 = load_be32(key + 8);
  AES1->KEYR0 = load_be32(key + 12);
  AES1->IVR3 = load_be32(iv);
  AES1->IVR2 = load_be32(iv + 4);
  AES1->IVR1 = load_be32(iv + 8);
  AES1->IVR0 = load_be32(iv + 12);
  SET_BIT(AES1->CR, AES_CR_CCFC);
  SET_BIT(AES1->CR, AES_CR_EN);
  for (size_t offset = 0; offset < length; offset += 16) {
    for (size_t i = 0; i < 4; ++i) {
      uint32_t word;
      memcpy(&word, blocks + offset + 4 * i, sizeof word);
      AES1->DINR = word;
    }
    FuriHalCortexTimer timer = furi_hal_cortex_timer_get(1000);
    while (!READ_BIT(AES1->SR, AES_SR_CCF)) {
      if (furi_hal_cortex_timer_is_expired(timer))
        goto cleanup;
    }
    SET_BIT(AES1->CR, AES_CR_CCFC);
    for (size_t i = 0; i < 4; ++i) {
      uint32_t word = AES1->DOUTR;
      memcpy(blocks + offset + 4 * i, &word, sizeof word);
    }
  }
  memcpy(iv, blocks + length - 16, 16);
  result = TC_OK;
cleanup:
  clear_registers();
  furi_hal_crypto_unload_key();
  return result;
}
#endif

#if TC_AES_HARDWARE_CBC_MAC
TC_status TC_crypto_hal_aes_cbc_mac_update(const uint8_t* key, size_t key_bytes,
                                           uint8_t mac[16], const uint8_t* blocks,
                                           size_t length)
{
  uint32_t dummy_key[8] = {0};
  uint32_t dummy_iv[4] = {0};
  TC_status result = TC_ERROR;
  if (key_bytes != 16)
    return TC_RESULT_UNSUPPORTED;
  if (!length)
    return TC_OK;
  /* A busy key slot leaves every output unchanged, so software takes over. */
  if (!furi_hal_crypto_load_key((const uint8_t*)dummy_key, (const uint8_t*)dummy_iv))
    return TC_RESULT_UNSUPPORTED;

  CLEAR_BIT(AES1->CR, AES_CR_EN);
  MODIFY_REG(AES1->CR, AES_CR_DATATYPE | AES_CR_KEYSIZE | AES_CR_CHMOD | AES_CR_MODE,
             AES_CR_DATATYPE_1 | AES_CR_CHMOD_0);
  AES1->KEYR3 = load_be32(key);
  AES1->KEYR2 = load_be32(key + 4);
  AES1->KEYR1 = load_be32(key + 8);
  AES1->KEYR0 = load_be32(key + 12);
  AES1->IVR3 = load_be32(mac);
  AES1->IVR2 = load_be32(mac + 4);
  AES1->IVR1 = load_be32(mac + 8);
  AES1->IVR0 = load_be32(mac + 12);
  SET_BIT(AES1->CR, AES_CR_CCFC);
  SET_BIT(AES1->CR, AES_CR_EN);
  for (size_t offset = 0; offset < length; offset += 16) {
    for (size_t i = 0; i < 4; ++i) {
      uint32_t word;
      memcpy(&word, blocks + offset + 4 * i, sizeof word);
      AES1->DINR = word;
    }
    FuriHalCortexTimer timer = furi_hal_cortex_timer_get(1000);
    while (!READ_BIT(AES1->SR, AES_SR_CCF)) {
      if (furi_hal_cortex_timer_is_expired(timer))
        goto cleanup;
    }
    SET_BIT(AES1->CR, AES_CR_CCFC);
    for (size_t i = 0; i < 4; ++i) {
      uint32_t word = AES1->DOUTR;
      memcpy(mac + 4 * i, &word, sizeof word);
    }
  }
  result = TC_OK;
cleanup:
  clear_registers();
  furi_hal_crypto_unload_key();
  return result;
}
#endif
#endif
