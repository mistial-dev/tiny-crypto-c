/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_FURI_HAL_CORTEX_H_
#define TEST_FURI_HAL_CORTEX_H_
#include <stdbool.h>
#include <stdint.h>
typedef struct {
  uint32_t value;
} FuriHalCortexTimer;
FuriHalCortexTimer furi_hal_cortex_timer_get(uint32_t microseconds);
bool furi_hal_cortex_timer_is_expired(FuriHalCortexTimer timer);
#endif
