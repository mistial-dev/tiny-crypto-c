/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRF_CRYPTO_AES_H_
#define TEST_NRF_CRYPTO_AES_H_
#include "nrf_crypto_stub.h"
extern const nrf_crypto_aes_info_t g_nrf_crypto_aes_cbc_128_info;
extern const nrf_crypto_aes_info_t g_nrf_crypto_aes_ecb_128_info;
ret_code_t nrf_crypto_aes_init(nrf_crypto_aes_context_t* context, const nrf_crypto_aes_info_t* info,
                               nrf_crypto_operation_t operation);
ret_code_t nrf_crypto_aes_key_set(nrf_crypto_aes_context_t* context, uint8_t* key);
ret_code_t nrf_crypto_aes_iv_set(nrf_crypto_aes_context_t* context, uint8_t* iv);
ret_code_t nrf_crypto_aes_update(nrf_crypto_aes_context_t* context, uint8_t* input, size_t length,
                                 uint8_t* output);
ret_code_t nrf_crypto_aes_uninit(nrf_crypto_aes_context_t* context);
#endif
