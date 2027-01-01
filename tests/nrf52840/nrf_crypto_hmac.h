/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRF_CRYPTO_HMAC_H_
#define TEST_NRF_CRYPTO_HMAC_H_
#include "nrf_crypto_stub.h"
extern const nrf_crypto_hmac_info_t g_nrf_crypto_hmac_sha256_info;
extern const nrf_crypto_hmac_info_t g_nrf_crypto_hmac_sha512_info;
ret_code_t nrf_crypto_hmac_init(nrf_crypto_hmac_context_t* context,
                                const nrf_crypto_hmac_info_t* info, const uint8_t* key,
                                size_t key_length);
ret_code_t nrf_crypto_hmac_update(nrf_crypto_hmac_context_t* context, const uint8_t* input,
                                  size_t length);
ret_code_t nrf_crypto_hmac_finalize(nrf_crypto_hmac_context_t* context, uint8_t* tag,
                                    size_t* tag_length);
#endif
