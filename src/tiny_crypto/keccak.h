/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Storage of one Keccak sponge (FIPS 202), for the public workspaces and
 * contexts that hold one. The library has no public sponge functions.
 * Contracts: docs/api.md. */
#ifndef TINY_CRYPTO_KECCAK_H_
#define TINY_CRYPTO_KECCAK_H_
#include <tiny_crypto/common.h>

/** Sponge storage. Members are private. */
typedef struct {
  uint64_t state[25]; /* lanes of FIPS 202 section 3.1.2, lane (x, y) at x + 5y */
  uint8_t rate;       /* block size in bytes */
  uint8_t position;   /* next byte within the block */
} TC_Keccak_state;

#endif
