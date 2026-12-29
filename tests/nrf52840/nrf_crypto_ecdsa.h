/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRF_CRYPTO_ECDSA_H_
#define TEST_NRF_CRYPTO_ECDSA_H_
#include "nrf_crypto_ecc.h"
typedef struct {
  unsigned used;
} nrf_crypto_ecdsa_verify_context_t;
ret_code_t nrf_crypto_ecdsa_verify(nrf_crypto_ecdsa_verify_context_t* context,
                                   const nrf_crypto_ecc_public_key_t* public_key,
                                   const uint8_t* digest, size_t digest_length,
                                   const uint8_t* signature, size_t signature_length);
#endif
