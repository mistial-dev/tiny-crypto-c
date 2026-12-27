/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* The field GF(2^255 - 19) of Curve25519 and edwards25519 (RFC 7748 section
 * 4.1). The arithmetic, including the constant-time swap, is in
 * field_internal.h. An X25519 user writes the prime below into the first
 * TC_CURVE25519_LIMBS limbs of its storage and calls tc_field_init. */
#ifndef TC_CURVE25519_INTERNAL_H_
#define TC_CURVE25519_INTERNAL_H_

#include "field_internal.h"

#define TC_CURVE25519_LIMBS (256 / TC_MP_WORD_BITS)

/* Write p = 2^255 - 19 to TC_CURVE25519_LIMBS limbs. */
static inline void tc_curve25519_prime(tc_mp_word* p)
{
  memset(p, 0xff, TC_CURVE25519_LIMBS * sizeof *p);
  p[0] = (tc_mp_word) ~(tc_mp_word)18u;
  p[TC_CURVE25519_LIMBS - 1] >>= 1;
}

#endif
