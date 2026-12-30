/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_FURI_HAL_CRYPTO_H_
#define TEST_FURI_HAL_CRYPTO_H_
#include <stdbool.h>
#include <stdint.h>
bool furi_hal_crypto_load_key(const uint8_t* key, const uint8_t* iv);
bool furi_hal_crypto_unload_key(void);
#endif
