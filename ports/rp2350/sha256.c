/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later
 * RP2350 one-shot SHA-256 through the Pico SDK's hardware owner lock. */
#include <tiny_crypto/crypto_hal.h>
#if TC_ENABLE_SHA256 && TC_SHA256_HARDWARE_DIGEST
#include <pico/error.h>
#include <pico/sha256.h>
#include <string.h>

#if !PICO_RP2350
#error "This SHA-256 adapter requires RP2350"
#endif

TC_status TC_crypto_hal_sha256_digest(TC_bytes data, uint8_t digest[32])
{
  pico_sha256_state_t state;
  sha256_result_t result;
  if (pico_sha256_try_start(&state, SHA256_BIG_ENDIAN, false) != PICO_OK)
    return TC_RESULT_UNSUPPORTED;
  pico_sha256_update_blocking(&state, data.data, data.length);
  pico_sha256_finish(&state, &result);
  memcpy(digest, result.bytes, sizeof result.bytes);
  TC_secure_zero(&result, sizeof result);
  TC_secure_zero(&state, sizeof state);
  return TC_OK;
}
#endif
