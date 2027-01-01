/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_RP2350_TRNG_H_
#define TC_RP2350_TRNG_H_

#include <pico/mutex.h>
#include <tiny_crypto/common.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The caller initializes mutex, coordinates every TRNG user through it, and
 * keeps both objects alive for the lifetime of the random source. timeout_us
 * bounds a complete fill request. Do not use this adapter from an ISR. */
typedef struct {
  mutex_t* mutex;
  uint32_t timeout_us;
} tc_rp2350_trng;

TC_random_source tc_rp2350_trng_random_source(tc_rp2350_trng* context);

#ifdef __cplusplus
}
#endif
#endif
