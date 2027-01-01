/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_RP2350_HARDWARE_TRNG_H_
#define TEST_RP2350_HARDWARE_TRNG_H_
#include <stdint.h>
#define TRNG_RNG_ISR_VN_ERR_BITS 8u
#define TRNG_RNG_ISR_CRNGT_ERR_BITS 4u
#define TRNG_RNG_ISR_AUTOCORR_ERR_BITS 2u
#define TRNG_RNG_ISR_EHR_VALID_BITS 1u
#define TRNG_RNG_ICR_EHR_VALID_BITS 1u
#define TRNG_RNG_ICR_BITS 15u
typedef struct {
  uint32_t rnd_source_enable, trng_sw_reset, sample_cnt1, trng_config;
  uint32_t trng_debug_control, rng_debug_en_input, rng_icr, rng_isr;
  uint32_t ehr_data[6];
} trng_hw_t;
extern trng_hw_t* trng_hw;
#endif
