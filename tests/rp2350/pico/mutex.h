/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_RP2350_PICO_MUTEX_H_
#define TEST_RP2350_PICO_MUTEX_H_
#include <stdbool.h>
#include <stdint.h>
typedef struct {
  unsigned held;
} mutex_t;
bool mutex_try_enter(mutex_t* mutex, uint32_t* owner);
void mutex_exit(mutex_t* mutex);
#endif
