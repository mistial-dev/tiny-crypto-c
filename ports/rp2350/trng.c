/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later
 * RP2350 TRNG with hardware health tests left enabled. */
#include "trng.h"
#include <hardware/structs/trng.h>
#include <pico/time.h>
#include <string.h>

#if !PICO_RP2350
#error "This entropy adapter requires RP2350"
#endif

#define TC_RP2350_TRNG_FAULTS                                                                    \
  (TRNG_RNG_ISR_VN_ERR_BITS | TRNG_RNG_ISR_CRNGT_ERR_BITS |                                   \
   TRNG_RNG_ISR_AUTOCORR_ERR_BITS)

static TC_status trng_fill(void* user, uint8_t* output, size_t length)
{
  tc_rp2350_trng* context = (tc_rp2350_trng*)user;
  uint8_t sample[24];
  TC_status status = TC_ERROR;
  int started = 0;
  if (!length)
    return TC_OK;
  if (!context || !context->mutex || !context->timeout_us || !output)
    return TC_ERROR;
  if (!mutex_try_enter(context->mutex, NULL))
    return TC_ERROR;
  if (trng_hw->rnd_source_enable & 1u)
    goto cleanup;

  trng_hw->trng_sw_reset = 1u;
  trng_hw->sample_cnt1 = 25u;
  trng_hw->trng_config = 0u;
  trng_hw->trng_debug_control = 0u;
  trng_hw->rng_debug_en_input = 0u;
  trng_hw->rng_icr = TRNG_RNG_ICR_BITS;
  trng_hw->rnd_source_enable = 1u;
  started = 1;
  const uint64_t start = time_us_64();
  for (size_t offset = 0; offset < length; offset += sizeof sample) {
    uint32_t flags;
    do {
      flags = trng_hw->rng_isr;
      if (flags & TC_RP2350_TRNG_FAULTS)
        goto cleanup;
      if (time_us_64() - start >= context->timeout_us)
        goto cleanup;
    } while (!(flags & TRNG_RNG_ISR_EHR_VALID_BITS));
    for (size_t i = 0; i < 6; ++i) {
      const uint32_t word = trng_hw->ehr_data[i];
      memcpy(sample + i * sizeof word, &word, sizeof word);
    }
    trng_hw->rng_icr = TRNG_RNG_ICR_EHR_VALID_BITS;
    size_t take = length - offset;
    if (take > sizeof sample)
      take = sizeof sample;
    memcpy(output + offset, sample, take);
  }
  status = TC_OK;
cleanup:
  if (started)
    trng_hw->rnd_source_enable = 0u;
  TC_secure_zero(sample, sizeof sample);
  if (status != TC_OK)
    TC_secure_zero(output, length);
  mutex_exit(context->mutex);
  return status;
}

TC_random_source tc_rp2350_trng_random_source(tc_rp2350_trng* context)
{
  const TC_random_source source = {trng_fill, context};
  return source;
}
