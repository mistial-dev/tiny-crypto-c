/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRF_CRYPTO_ECDH_H_
#define TEST_NRF_CRYPTO_ECDH_H_
#include "nrf_crypto_ecc.h"
typedef struct {
  unsigned used;
} nrf_crypto_ecdh_context_t;
ret_code_t nrf_crypto_ecdh_compute(nrf_crypto_ecdh_context_t* context,
                                   const nrf_crypto_ecc_private_key_t* private_key,
                                   const nrf_crypto_ecc_public_key_t* public_key, uint8_t* secret,
                                   size_t* length);
#endif
