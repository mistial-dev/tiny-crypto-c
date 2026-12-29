/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_RP2350_PICO_SHA256_H_
#define TEST_RP2350_PICO_SHA256_H_
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
typedef struct {
  unsigned held;
} pico_sha256_state_t;
typedef union {
  uint8_t bytes[32];
  uint32_t words[8];
} sha256_result_t;
enum sha256_endianness { SHA256_LITTLE_ENDIAN, SHA256_BIG_ENDIAN };
int pico_sha256_try_start(pico_sha256_state_t* state, enum sha256_endianness endianness,
                          bool use_dma);
void pico_sha256_update_blocking(pico_sha256_state_t* state, const uint8_t* data,
                                 size_t data_size_bytes);
void pico_sha256_finish(pico_sha256_state_t* state, sha256_result_t* result);
#endif
