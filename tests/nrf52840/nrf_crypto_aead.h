/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRF_CRYPTO_AEAD_H_
#define TEST_NRF_CRYPTO_AEAD_H_
#include "nrf_crypto_stub.h"
extern const nrf_crypto_aead_info_t g_nrf_crypto_aes_ccm_128_info;
ret_code_t nrf_crypto_aead_init(nrf_crypto_aead_context_t* context,
                                const nrf_crypto_aead_info_t* info, uint8_t* key);
ret_code_t nrf_crypto_aead_crypt(nrf_crypto_aead_context_t* context,
                                 nrf_crypto_operation_t operation, uint8_t* nonce,
                                 uint8_t nonce_length, uint8_t* aad, size_t aad_length,
                                 uint8_t* input, size_t input_length, uint8_t* output, uint8_t* mac,
                                 uint8_t mac_length);
ret_code_t nrf_crypto_aead_uninit(void* context);
#endif
