/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Arithmetic modulo an odd prime p on the shared multi-precision limbs, for
 * the Curve25519 and Curve448 fields. Elements are n little-endian limbs below
 * p, held in Montgomery form. Addition, subtraction, multiplication and swap
 * run in time that depends only on n, so they may carry secrets (RFC 7748
 * section 5 asks this of X25519). tc_field_power branches on its exponent,
 * which must be public.
 *
 * The limbs follow the EC width, TC_EC_WORD_BITS, which can differ from the
 * RSA one. Each unit that includes this header keeps its own static copies of
 * the arithmetic, and the linker drops the unused ones. */
#ifndef TC_FIELD_INTERNAL_H_
#define TC_FIELD_INTERNAL_H_

#include <tiny_crypto/ec.h>

#define TC_MP_WORD_BITS TC_EC_WORD_BITS
#define TC_MP_LOCAL 1
#include "mp_arith_internal.h"

/* A prepared field. r2 (R^2 mod p) and one (R mod p) are n limbs each in the
 * storage given to tc_field_init. */
typedef struct {
  tc_mp_modulus modulus;
  tc_mp_word* r2;
  tc_mp_word* one;
} tc_field;

/* out = a * b. out may equal a or b. */
static inline void tc_field_multiply(const tc_field* f, tc_mp_word* out, const tc_mp_word* a,
                                     const tc_mp_word* b)
{
  tc_mp_montgomery(out, a, b, &f->modulus);
}

/* out = a + b. out may equal a or b. */
static inline void tc_field_add(const tc_field* f, tc_mp_word* out, const tc_mp_word* a,
                                const tc_mp_word* b)
{
  tc_mp_add_mod(out, a, b, f->modulus.p, f->modulus.n, f->modulus.reduced);
}

/* out = a - b. out may equal a or b. */
static inline void tc_field_subtract(const tc_field* f, tc_mp_word* out, const tc_mp_word* a,
                                     const tc_mp_word* b)
{
  tc_mp_sub_mod(out, a, b, f->modulus.p, f->modulus.n);
}

/* Exchange a and b when bit is 1 and keep them when it is 0, with the same
 * instructions and memory accesses either way (RFC 7748 section 5, cswap). */
static inline void tc_field_swap(const tc_field* f, tc_mp_word* a, tc_mp_word* b, unsigned bit)
{
  tc_mp_swap(a, b, tc_mp_mask(bit), f->modulus.n);
}

/* Enter Montgomery form: out = a * R for a below p. out may equal a. */
static inline void tc_field_enter(const tc_field* f, tc_mp_word* out, const tc_mp_word* a)
{
  tc_mp_montgomery(out, a, f->r2, &f->modulus);
}

/* Leave Montgomery form: out = a / R. out may equal a. unit is n limbs of
 * scratch, distinct from a. */
static inline void tc_field_leave(const tc_field* f, tc_mp_word* out, const tc_mp_word* a,
                                  tc_mp_word* unit)
{
  memset(unit, 0, f->modulus.n * sizeof *unit);
  unit[0] = 1;
  tc_mp_montgomery(out, a, unit, &f->modulus);
}

/* out = base^exponent for a public big-endian exponent. out is distinct from
 * base. */
static inline void tc_field_power(const tc_field* f, tc_mp_word* out, const tc_mp_word* base,
                                  TC_bytes exponent)
{
  tc_mp_power_public(out, base, exponent, f->one, &f->modulus);
}

/* Prepare arithmetic modulo the odd prime that the caller has written to the
 * first n limbs of storage. storage (4n limbs) and product (2n + 2 limbs) are
 * disjoint and stay with the field. */
static inline void tc_field_init(tc_field* f, tc_mp_word* storage, size_t n, tc_mp_word* product)
{
  f->modulus.p = storage;
  f->modulus.n = n;
  f->modulus.n0 = tc_mp_montgomery_factor(storage[0]);
  f->r2 = storage + n;
  f->one = storage + 2 * n;
  f->modulus.reduced = storage + 3 * n;
  f->modulus.product = product;
  tc_mp_montgomery_r2(f->r2, storage, n, f->modulus.reduced);
  memset(f->one, 0, n * sizeof *f->one);
  f->one[0] = 1;
  tc_field_enter(f, f->one, f->one);
}

#endif
