/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Point arithmetic and EdDSA verification on edwards25519 and edwards448
 * (RFC 8032 section 5, FIPS 186-5 section 7). Contracts: edwards_internal.h.
 * Every value here is public, so the running time follows the data. */
#include "edwards_internal.h"

#if TC_ENABLE_ED25519 || TC_ENABLE_ED448
#include "internal.h"
#include "field_internal.h"

/* Slot numbers in the workspace. A point is three slots: X, Y and Z. */
enum {
  SLOT_FIELD = 0, /* p, r2, one and scratch of tc_field */
  SLOT_D = 4,
  SLOT_BASE = 5, /* B */
  SLOT_KEY = 8,  /* A, then -A */
  SLOT_SUM = 11, /* B - A */
  SLOT_Q = 14,   /* accumulator */
  SLOT_T = 17,   /* seven temporaries */
  SLOT_S = 24,
  SLOT_K = 25
};
typedef char tc_eddsa_slot_count[(SLOT_K + 1 == TC_EDDSA_SLOTS) ? 1 : -1];

/* One verification in progress: the curve, the caller's workspace, the field
 * modulo p and the limbs per element. */
typedef struct {
  const tc_edwards_curve* curve;
  TC_EdDSA_workspace* w;
  tc_field f;
  size_t n;
} edwards_state;

/* The slots of the smaller curve are packed at its own width. */
static tc_mp_word* slot(const edwards_state* s, unsigned number)
{
  return &s->w->slots[0][0] + (size_t)number * s->n;
}

/* One of the seven temporaries, numbered from 0. */
static tc_mp_word* temporary(const edwards_state* s, unsigned number)
{
  return slot(s, SLOT_T + number);
}

/* Copy a TC_EDWARDS_STORAGE constant into RAM, from flash on AVR. */
static void load_constant(uint8_t* out, const uint8_t* constant, size_t length)
{
#if defined(__AVR__) && TC_AVR_PROGMEM
  memcpy_P(out, constant, length);
#else
  memcpy(out, constant, length);
#endif
}

/* Import a little-endian byte constant of at most field_bytes into an element.
 * Uses workspace->bytes. */
static void import_constant(const edwards_state* s, tc_mp_word* out, const uint8_t* constant,
                            size_t length)
{
  load_constant(s->w->bytes, constant, length);
  tc_mp_from_le_padded(out, s->w->bytes, length, s->n * sizeof *out);
}

/* Nonzero when every limb of the element is zero. */
static int is_zero(const edwards_state* s, const tc_mp_word* value)
{
  return tc_mp_zero_mask(value, s->n) != 0;
}

/* out = base^(p >> shift), or base^(p - 2) for shift 0. out and scratch are
 * elements distinct from base. Uses workspace->bytes. */
static void power_of_p(const edwards_state* s, tc_mp_word* out, const tc_mp_word* base,
                       unsigned shift, tc_mp_word* scratch)
{
  memcpy(scratch, s->f.modulus.p, s->n * sizeof *scratch);
  if (!shift)
    scratch[0] = (tc_mp_word)(scratch[0] - 2u); /* the low limb of p is at least 0xed */
  while (shift--)
    tc_mp_shift_right(scratch, s->n, 0);
  tc_mp_to_be(s->w->bytes, scratch, s->curve->field_bytes);
  tc_field_power(&s->f, out, base, (TC_bytes){s->w->bytes, s->curve->field_bytes});
}

/* out = left + right in projective coordinates (RFC 8032 sections 5.1.4 and
 * 5.2.4, without the extended T coordinate). The formula is complete on both
 * curves because a is a square and d is not, so it also doubles and accepts
 * the neutral point. out may equal either input. */
static void point_add(const edwards_state* s, tc_mp_word* out, const tc_mp_word* left,
                      const tc_mp_word* right)
{
  const size_t n = s->n;
  const tc_field* f = &s->f;
  tc_mp_word* zz = temporary(s, 0);
  tc_mp_word* xx = temporary(s, 1);
  tc_mp_word* yy = temporary(s, 2);
  tc_mp_word* e = temporary(s, 3);
  tc_mp_word* g = temporary(s, 4);
  tc_mp_word* cross = temporary(s, 5);
  tc_mp_word* difference = temporary(s, 6);
  tc_field_multiply(f, zz, left + 2 * n, right + 2 * n); /* A = Z1 Z2 */
  tc_field_multiply(f, xx, left, right);                 /* C = X1 X2 */
  tc_field_multiply(f, yy, left + n, right + n);         /* D = Y1 Y2 */
  tc_field_add(f, e, left, left + n);
  tc_field_add(f, g, right, right + n);
  tc_field_multiply(f, cross, e, g);
  tc_field_subtract(f, cross, cross, xx);
  tc_field_subtract(f, cross, cross, yy);
  /* The inputs are consumed, so out may be written from here. */
  tc_field_multiply(f, e, xx, yy);
  tc_field_multiply(f, e, e, slot(s, SLOT_D));
  tc_field_multiply(f, g, zz, zz);
  tc_field_subtract(f, difference, g, e); /* F = A^2 - d C D */
  tc_field_add(f, g, g, e);               /* G = A^2 + d C D */
  tc_field_multiply(f, out, zz, cross);
  tc_field_multiply(f, out, out, difference); /* X3 */
  if (s->curve->a_minus_one)
    tc_field_add(f, yy, yy, xx);
  else
    tc_field_subtract(f, yy, yy, xx);
  tc_field_multiply(f, out + n, zz, g);
  tc_field_multiply(f, out + n, out + n, yy);       /* Y3 = A G (D - a C) */
  tc_field_multiply(f, out + 2 * n, difference, g); /* Z3 = F G */
}

/* value = -value. Uses temporary 6. */
static void negate(const edwards_state* s, tc_mp_word* value)
{
  tc_mp_word* zero = temporary(s, 6);
  memset(zero, 0, s->n * sizeof *zero);
  tc_field_subtract(&s->f, value, zero, value);
}

/* Decode an encoded_bytes point into projective Montgomery coordinates with
 * the canonical rules of RFC 8032 sections 5.1.3 and 5.2.3. Returns 0 for a
 * non-canonical encoding or a y with no x. */
static int point_decode(const edwards_state* s, tc_mp_word* point, const uint8_t* encoded)
{
  const tc_field* f = &s->f;
  const size_t n = s->n;
  const size_t width = s->curve->field_bytes;
  const unsigned sign = encoded[s->curve->encoded_bytes - 1] >> 7;
  tc_mp_word* x = point;
  tc_mp_word* y = point + n;
  tc_mp_word* u = temporary(s, 0);
  tc_mp_word* v = temporary(s, 1);
  tc_mp_word* square = temporary(s, 2);
  tc_mp_word* factor = temporary(s, 3);
  tc_mp_word* radicand = temporary(s, 4);
  tc_mp_word* root = temporary(s, 5);
  tc_mp_from_le_padded(y, encoded, width, n * sizeof *y);
  if (s->curve->encoded_bytes > width) {
    /* The extra byte holds the sign and bits 448 to 454 of y, which is below
     * 2^448 (RFC 8032 section 5.2.3 step 1). */
    if (encoded[width] & 0x7fu)
      return 0;
  } else
    y[n - 1] &= (tc_mp_word) ~(tc_mp_word)((tc_mp_word)1u << (TC_MP_WORD_BITS - 1));
  if (!tc_mp_subtract(u, y, f->modulus.p, n))
    return 0; /* y >= p */
  tc_field_enter(f, y, y);
  memcpy(point + 2 * n, f->one, n * sizeof *point);
  /* x^2 = u / v with u = y^2 - 1 and v = d y^2 - a. */
  tc_field_multiply(f, square, y, y);
  tc_field_subtract(f, u, square, f->one);
  tc_field_multiply(f, v, square, slot(s, SLOT_D));
  if (s->curve->a_minus_one) {
    tc_field_add(f, v, v, f->one);
    /* p = 5 mod 8: x = u v^3 (u v^7)^((p-5)/8). */
    tc_field_multiply(f, square, v, v);
    tc_field_multiply(f, square, square, v); /* v^3 */
    tc_field_multiply(f, factor, u, square);
    tc_field_multiply(f, radicand, factor, square);
    tc_field_multiply(f, radicand, radicand, v);
    power_of_p(s, root, radicand, 3, square);
  } else {
    tc_field_subtract(f, v, v, f->one);
    /* p = 3 mod 4: x = u^3 v (u^5 v^3)^((p-3)/4). */
    tc_field_multiply(f, square, u, u);
    tc_field_multiply(f, factor, square, u);
    tc_field_multiply(f, factor, factor, v);
    tc_field_multiply(f, radicand, factor, square);
    tc_field_multiply(f, radicand, radicand, v);
    tc_field_multiply(f, radicand, radicand, v);
    power_of_p(s, root, radicand, 2, square);
  }
  tc_field_multiply(f, x, factor, root);
  tc_field_multiply(f, square, x, x);
  tc_field_multiply(f, square, square, v);
  if (!tc_mp_equal(square, u, n)) {
    /* v x^2 = -u gives the root x sqrt(-1) (RFC 8032 section 5.1.3 step 3). */
    tc_field_add(f, square, square, u);
    if (!s->curve->sqrt_m1 || !is_zero(s, square))
      return 0;
    import_constant(s, root, s->curve->sqrt_m1, width);
    tc_field_enter(f, root, root);
    tc_field_multiply(f, x, x, root);
  }
  tc_field_leave(f, root, x, square);
  if (sign && is_zero(s, root))
    return 0; /* negative zero, step 4 */
  if ((unsigned)(root[0] & 1u) != sign)
    negate(s, x);
  return 1;
}

/* Write the encoding of point to workspace->bytes (RFC 8032 sections 5.1.2
 * and 5.2.2). */
static void point_encode(const edwards_state* s, const tc_mp_word* point)
{
  const size_t n = s->n;
  const size_t width = s->curve->field_bytes;
  const size_t length = s->curve->encoded_bytes;
  tc_mp_word* inverse = temporary(s, 0);
  tc_mp_word* x = temporary(s, 1);
  tc_mp_word* y = temporary(s, 2);
  tc_mp_word* unit = temporary(s, 3);
  power_of_p(s, inverse, point + 2 * n, 0, unit);
  tc_field_multiply(&s->f, x, point, inverse);
  tc_field_multiply(&s->f, y, point + n, inverse);
  tc_field_leave(&s->f, x, x, unit);
  tc_field_leave(&s->f, y, y, unit);
  memset(s->w->bytes, 0, length);
  tc_mp_to_le(s->w->bytes, y, width);
  s->w->bytes[length - 1] |= (uint8_t)((x[0] & 1u) << 7);
}

/* Nonzero when the order of point divides the cofactor, so that doubling it
 * cofactor_doublings times reaches the neutral point (0, 1). */
static int small_order(const edwards_state* s, const tc_mp_word* point)
{
  tc_mp_word* q = slot(s, SLOT_Q);
  memcpy(q, point, 3 * s->n * sizeof *q);
  for (unsigned i = 0; i < s->curve->cofactor_doublings; ++i)
    point_add(s, q, q, q);
  return is_zero(s, q) && tc_mp_equal(q + s->n, q + 2 * s->n, s->n);
}

/* Q = [s]B + [k](-A), one doubling per bit and at most one addition chosen by
 * the two scalar bits (the Straus-Shamir method). */
static void double_multiply(const edwards_state* s, const tc_mp_word* scalar_s,
                            const tc_mp_word* scalar_k)
{
  const size_t n = s->n;
  tc_mp_word* q = slot(s, SLOT_Q);
  memset(q, 0, n * sizeof *q);
  memcpy(q + n, s->f.one, n * sizeof *q);
  memcpy(q + 2 * n, s->f.one, n * sizeof *q);
  point_add(s, slot(s, SLOT_SUM), slot(s, SLOT_BASE), slot(s, SLOT_KEY));
  for (size_t bit = n * TC_MP_WORD_BITS; bit; --bit) {
    const size_t word = (bit - 1) / TC_MP_WORD_BITS;
    const unsigned shift = (unsigned)((bit - 1) % TC_MP_WORD_BITS);
    const unsigned pick = (unsigned)((scalar_s[word] >> shift) & 1u) |
                          (unsigned)(((scalar_k[word] >> shift) & 1u) << 1);
    point_add(s, q, q, q);
    if (pick)
      point_add(s, q, q, slot(s, pick == 1 ? SLOT_BASE : pick == 2 ? SLOT_KEY : SLOT_SUM));
  }
}

/* Prepare arithmetic modulo p and load d in Montgomery form. */
static void field_setup(edwards_state* s)
{
  tc_mp_word* p = slot(s, SLOT_FIELD);
  tc_mp_word* d = slot(s, SLOT_D);
  s->curve->prime(p);
  tc_field_init(&s->f, p, s->n, s->w->product);
  import_constant(s, d, s->curve->d, s->curve->d_bytes);
  tc_field_enter(&s->f, d, d);
  if (s->curve->d_negative)
    negate(s, d);
}

/* The verification steps of RFC 8032 sections 5.1.7 and 5.2.7 on arguments
 * that tc_edwards_verify has validated and charged. The caller wipes. */
static TC_result check(edwards_state* s, tc_edwards_hash hash, const tc_edwards_input* input)
{
  const tc_edwards_curve* curve = s->curve;
  const size_t width = curve->field_bytes;
  const size_t length = curve->encoded_bytes;
  const uint8_t* encoded_s = input->signature.data + length;
  tc_mp_word* scalar_s = slot(s, SLOT_S);
  tc_mp_word* scalar_k = slot(s, SLOT_K);
  tc_mp_word* order = temporary(s, 0);

  /* 0 <= S < L. The extra byte of an Ed448 scalar must be zero. */
  if (length > width && encoded_s[width])
    return TC_RESULT_INVALID;
  tc_mp_from_le_padded(scalar_s, encoded_s, width, s->n * sizeof *scalar_s);
  import_constant(s, order, curve->order, width);
  if (!tc_mp_subtract(temporary(s, 1), scalar_s, order, s->n))
    return TC_RESULT_INVALID;

  field_setup(s);
  if (!point_decode(s, slot(s, SLOT_KEY), input->public_key.data) ||
      small_order(s, slot(s, SLOT_KEY)))
    return TC_RESULT_INVALID;
  negate(s, slot(s, SLOT_KEY));
  uint8_t base[TC_EDDSA_FIELD_BITS / 8 + 1];
  load_constant(base, curve->base, length);
  if (!point_decode(s, slot(s, SLOT_BASE), base))
    return TC_RESULT_ERROR;

  const TC_result hashed = hash(input, s->w);
  if (hashed != TC_RESULT_OK)
    return hashed;
  /* k = hash mod L. The double-length hash spans the first temporaries, and
   * the accumulator slots hold L and the division scratch. */
  tc_mp_word* wide = temporary(s, 0);
  const size_t digest = 2 * length;
  const size_t wide_words = (digest + sizeof *wide - 1) / sizeof *wide;
  tc_mp_from_le_padded(wide, s->w->bytes, digest, wide_words * sizeof *wide);
  tc_mp_word* divisor = slot(s, SLOT_Q);
  import_constant(s, divisor, curve->order, width);
  tc_mp_reduce_words(scalar_k, wide, wide_words, divisor, s->n, divisor + s->n);

  double_multiply(s, scalar_s, scalar_k);
  point_encode(s, slot(s, SLOT_Q));
  return memcmp(s->w->bytes, input->signature.data, length) == 0 ? TC_RESULT_OK : TC_RESULT_INVALID;
}

TC_result tc_edwards_verify(const tc_edwards_curve* curve, tc_edwards_hash hash,
                            const tc_edwards_input* input, TC_EdDSA_workspace* workspace,
                            TC_work_budget* work)
{
  if (!workspace || !work || !input->public_key.data || !input->signature.data)
    return TC_RESULT_ARGUMENT;
  const TC_bytes writes[] = {{(const uint8_t*)workspace, sizeof *workspace},
                             {(const uint8_t*)work, sizeof *work}};
  const TC_bytes inputs[] = {input->public_key, input->signature, input->context};
  if (!tc_internal_writes_disjoint(writes, 2, inputs, 3))
    return TC_RESULT_ARGUMENT;
  for (size_t i = 0; i < 2; ++i)
    if (!tc_internal_parts_valid(input->message, input->message_parts, writes[i].data,
                                 writes[i].length))
      return TC_RESULT_ARGUMENT;
  if (input->public_key.length != curve->encoded_bytes ||
      input->signature.length != 2u * (size_t)curve->encoded_bytes)
    return TC_RESULT_INVALID;
  if (work->remaining < curve->work)
    return TC_RESULT_LIMIT;
  work->remaining -= curve->work;

  edwards_state s;
  s.curve = curve;
  s.w = workspace;
  s.n = curve->field_bytes / sizeof(tc_mp_word);
  const TC_result result = check(&s, hash, input);
  TC_secure_zero(workspace, sizeof *workspace);
  return result;
}

#endif
