/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRF_CRYPTO_ECC_H_
#define TEST_NRF_CRYPTO_ECC_H_
#include "nrf_crypto_stub.h"
typedef struct {
  uint8_t raw_private_key_size, raw_public_key_size;
} nrf_crypto_ecc_curve_info_t;
typedef struct {
  uint8_t bytes[66];
} nrf_crypto_ecc_private_key_t;
typedef struct {
  uint8_t bytes[132];
} nrf_crypto_ecc_public_key_t;
extern const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp192r1_curve_info;
extern const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp224r1_curve_info;
extern const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp256r1_curve_info;
extern const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp384r1_curve_info;
extern const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp521r1_curve_info;
extern const nrf_crypto_ecc_curve_info_t g_nrf_crypto_ecc_secp256k1_curve_info;
ret_code_t nrf_crypto_ecc_private_key_from_raw(const nrf_crypto_ecc_curve_info_t* info,
                                               nrf_crypto_ecc_private_key_t* key,
                                               const uint8_t* raw, size_t length);
ret_code_t nrf_crypto_ecc_public_key_from_raw(const nrf_crypto_ecc_curve_info_t* info,
                                              nrf_crypto_ecc_public_key_t* key, const uint8_t* raw,
                                              size_t length);
ret_code_t nrf_crypto_ecc_private_key_free(nrf_crypto_ecc_private_key_t* key);
ret_code_t nrf_crypto_ecc_public_key_free(nrf_crypto_ecc_public_key_t* key);
#endif
