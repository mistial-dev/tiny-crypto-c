/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRF_CRYPTO_HASH_H_
#define TEST_NRF_CRYPTO_HASH_H_
#include "nrf_crypto_stub.h"
extern const nrf_crypto_hash_info_t g_nrf_crypto_hash_sha256_info;
extern const nrf_crypto_hash_info_t g_nrf_crypto_hash_sha512_info;
ret_code_t nrf_crypto_hash_init(nrf_crypto_hash_context_t* context,
                                const nrf_crypto_hash_info_t* info);
ret_code_t nrf_crypto_hash_update(nrf_crypto_hash_context_t* context, const uint8_t* input,
                                  size_t length);
ret_code_t nrf_crypto_hash_finalize(nrf_crypto_hash_context_t* context, uint8_t* digest,
                                    size_t* digest_size);
#endif
