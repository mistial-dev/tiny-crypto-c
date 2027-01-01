/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRF_CRYPTO_RNG_H_
#define TEST_NRF_CRYPTO_RNG_H_
#include "nrf_crypto_stub.h"
ret_code_t nrf_crypto_rng_vector_generate(uint8_t* output, size_t length);
#endif
