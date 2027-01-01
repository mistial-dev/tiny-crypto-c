/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRF_CRYPTO_STUB_H_
#define TEST_NRF_CRYPTO_STUB_H_
#include <stddef.h>
#include <stdint.h>
typedef int ret_code_t;
#define NRF_SUCCESS 0
typedef enum { NRF_CRYPTO_ENCRYPT = 1, NRF_CRYPTO_DECRYPT = 2 } nrf_crypto_operation_t;
typedef struct {
  unsigned mode;
} nrf_crypto_aes_info_t;
typedef struct {
  uint8_t key[16], iv[16];
  unsigned mode;
} nrf_crypto_aes_context_t;
typedef struct {
  unsigned mode;
} nrf_crypto_hash_info_t;
typedef struct {
  size_t length;
  unsigned mode;
} nrf_crypto_hash_context_t;
typedef struct {
  unsigned mode;
} nrf_crypto_hmac_info_t;
typedef struct {
  size_t length;
  unsigned mode;
} nrf_crypto_hmac_context_t;
typedef struct {
  unsigned mode;
} nrf_crypto_aead_info_t;
typedef struct {
  uint8_t key[16];
} nrf_crypto_aead_context_t;
#endif
