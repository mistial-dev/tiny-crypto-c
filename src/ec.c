/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "ec_internal.h"
#include "internal.h"
#if TC_ENABLE_EC
#include <tiny_crypto/hash.h>
#include "hash_core_internal.h"
#define TC_MP_WORD_BITS TC_EC_WORD_BITS
/* The EC limb width can differ from the RSA one, so this unit keeps its own
 * copies of the arithmetic. */
#define TC_MP_LOCAL 1
#include "mp_arith_internal.h"
#if defined(__AVR__) && TC_AVR_PROGMEM
#include <avr/pgmspace.h>
#define EC_STORAGE PROGMEM
#define EC_BYTE(p) pgm_read_byte(p)
#else
#define EC_STORAGE
#define EC_BYTE(p) (*(p))
#endif
#define EC_ORDER_MASK (TC_EC_VERIFY_MASK | TC_EC_SIGN_MASK)
#define EC_VERIFY_MASK (TC_EC_VERIFY_MASK | (TC_ECDSA_SIGN_VERIFY ? TC_EC_SIGN_MASK : 0))
#define EC_SECRET_MASK (TC_EC_PUBLIC_MASK | TC_EC_GENERATE_MASK | TC_EC_ECDH_MASK | TC_EC_SIGN_MASK)
#define EC_KEY_MASK (TC_EC_PUBLIC_MASK | TC_EC_GENERATE_MASK | TC_EC_ECDH_MASK)
#define EC_MULTIPLY_MASK (EC_SECRET_MASK | EC_VERIFY_MASK)
#define EC_POINT_CHECK_MASK                                                                        \
  (TC_EC_VALIDATE_MASK | TC_EC_CVC_VALIDATE_MASK | TC_EC_ECDH_MASK | EC_VERIFY_MASK)

enum { EC_POINT_VALIDATION_WORK = 1, P521_BITS = 521, P521_BYTES = (P521_BITS + 7) / 8 };

typedef TC_EC_word word;
typedef struct {
  TC_EC_workspace* w;
  size_t words, bytes, storage_bytes, bits;
#if TC_EC_GENERAL_A_SLOTS
  int a_minus_3;
#endif
#if EC_ORDER_MASK
  word order_factor;
#endif
#if TC_EC_WORD_BITS == 64 || TC_EC_GENERAL_A_SLOTS
  word field_factor;
#endif
#if EC_VERIFY_MASK && TC_EC_VERIFY_MODE == TC_EC_VERIFY_MODE_SHAMIR
  const uint8_t* parameters;
#endif
} ec_state;

/* SEC 2 v2.0 parameters. Rows are p, n, b, R^2 mod p, GxR mod p, GyR mod p,
 * with R = 2^(8 * coordinate_bytes). These curves have a = -3, h = 1. */
#if TC_EC_ENABLE_P192
static const uint8_t params_192[6][24] EC_STORAGE = {
    {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
    {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0x99, 0xde, 0xf8, 0x36, 0x14, 0x6b, 0xc9, 0xb1, 0xb4, 0xd2, 0x28, 0x31},
    {0x64, 0x21, 0x05, 0x19, 0xe5, 0x9c, 0x80, 0xe7, 0x0f, 0xa7, 0xe9, 0xab,
     0x72, 0x24, 0x30, 0x49, 0xfe, 0xb8, 0xde, 0xec, 0xc1, 0x46, 0xb9, 0xb1},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
    {0x95, 0x4c, 0xc8, 0xf9, 0xf3, 0xd2, 0x18, 0xf7, 0x8a, 0x4b, 0xd3, 0xf7,
     0x76, 0xd1, 0x29, 0x09, 0x0d, 0x8c, 0xb3, 0x0c, 0x33, 0x2f, 0xa1, 0x08},
    {0x6a, 0x29, 0x3d, 0x83, 0x6a, 0xed, 0xa8, 0x4d, 0xde, 0x22, 0xb5, 0x24,
     0x89, 0x66, 0xf0, 0x5e, 0x7b, 0x12, 0xa3, 0x37, 0x1e, 0x42, 0x22, 0x89}};
#if EC_ORDER_MASK & TC_EC_CURVE_P192_BIT
/* R² modulo the group order, with R = 2^192. */
static const uint8_t order_r2_192[24] EC_STORAGE = {0x28, 0xbe, 0x56, 0x77, 0xea, 0x05, 0x81, 0xa2,
                                                    0x46, 0x96, 0xea, 0x5b, 0xbb, 0x3a, 0x6b, 0xee,
                                                    0xce, 0x66, 0xba, 0xcc, 0xde, 0xb3, 0x59, 0x61};
#endif
#endif
#if TC_EC_ENABLE_P256
static const uint8_t params_256[6][32] EC_STORAGE = {
    {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
    {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
     0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51},
    {0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd,
     0x55, 0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53,
     0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b},
    {0x00, 0x00, 0x00, 0x04, 0xff, 0xff, 0xff, 0xfd, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xfb, 0xff, 0xff,
     0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03},
    {0x18, 0x90, 0x5f, 0x76, 0xa5, 0x37, 0x55, 0xc6, 0x79, 0xfb, 0x73,
     0x2b, 0x77, 0x62, 0x25, 0x10, 0x75, 0xba, 0x95, 0xfc, 0x5f, 0xed,
     0xb6, 0x01, 0x79, 0xe7, 0x30, 0xd4, 0x18, 0xa9, 0x14, 0x3c},
    {0x85, 0x71, 0xff, 0x18, 0x25, 0x88, 0x5d, 0x85, 0xd2, 0xe8, 0x86,
     0x88, 0xdd, 0x21, 0xf3, 0x25, 0x8b, 0x4a, 0xb8, 0xe4, 0xba, 0x19,
     0xe4, 0x5c, 0xdd, 0xf2, 0x53, 0x57, 0xce, 0x95, 0x56, 0x0a},
};
#if EC_ORDER_MASK & TC_EC_CURVE_P256_BIT
static const uint8_t order_r2_256[32] EC_STORAGE = {
    0x66, 0xe1, 0x2d, 0x94, 0xf3, 0xd9, 0x56, 0x20, 0x28, 0x45, 0xb2, 0x39, 0x2b, 0x6b, 0xec, 0x59,
    0x46, 0x99, 0x79, 0x9c, 0x49, 0xbd, 0x6f, 0xa6, 0x83, 0x24, 0x4c, 0x95, 0xbe, 0x79, 0xee, 0xa2};
#endif
#endif
#if TC_EC_ENABLE_P384
static const uint8_t params_384[6][48] EC_STORAGE = {
    {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff},
    {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2,
     0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73},
    {0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b,
     0xe3, 0xf8, 0x2d, 0x19, 0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12,
     0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a, 0xc6, 0x56, 0x39, 0x8d,
     0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
     0xff, 0xff, 0xff, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
     0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xfe, 0x00, 0x00, 0x00, 0x01},
    {0x4d, 0x3a, 0xad, 0xc2, 0x29, 0x9e, 0x15, 0x13, 0x81, 0x2f, 0xf7, 0x23,
     0x61, 0x4e, 0xde, 0x2b, 0x64, 0x54, 0x86, 0x84, 0x59, 0xa3, 0x0e, 0xff,
     0x87, 0x9c, 0x3a, 0xfc, 0x54, 0x1b, 0x4d, 0x6e, 0x20, 0xe3, 0x78, 0xe2,
     0xa0, 0xd6, 0xce, 0x38, 0x3d, 0xd0, 0x75, 0x66, 0x49, 0xc0, 0xb5, 0x28},
    {0x2b, 0x78, 0xab, 0xc2, 0x5a, 0x15, 0xc5, 0xe9, 0xdd, 0x80, 0x02, 0x26,
     0x39, 0x69, 0xa8, 0x40, 0xc6, 0xc3, 0x52, 0x19, 0x68, 0xf4, 0xff, 0xd9,
     0x8b, 0xad, 0xe7, 0x56, 0x2e, 0x83, 0xb0, 0x50, 0xa1, 0xbf, 0xa8, 0xbf,
     0x7b, 0xb4, 0xa9, 0xac, 0x23, 0x04, 0x3d, 0xad, 0x4b, 0x03, 0xa4, 0xfe},
};
#if EC_ORDER_MASK & TC_EC_CURVE_P384_BIT
static const uint8_t order_r2_384[48] EC_STORAGE = {
    0x0c, 0x84, 0xee, 0x01, 0x2b, 0x39, 0xbf, 0x21, 0x3f, 0xb0, 0x5b, 0x7a, 0x28, 0x26, 0x68, 0x95,
    0xd4, 0x0d, 0x49, 0x17, 0x4a, 0xab, 0x1c, 0xc5, 0xbc, 0x3e, 0x48, 0x3a, 0xfc, 0xb8, 0x29, 0x47,
    0xff, 0x3d, 0x81, 0xe5, 0xdf, 0x1a, 0xa4, 0x19, 0x2d, 0x31, 0x9b, 0x24, 0x19, 0xb4, 0x09, 0xa9};
#endif
#endif

#include "ec_curve_parameters.h"

typedef struct {
  TC_EC_curve curve;
  unsigned bit;
  size_t bits;
  size_t bytes;
  const uint8_t* parameters;
  const uint8_t* order_r2;
  int a_minus_3;
} ec_curve_info;

static const ec_curve_info* curve_info(TC_EC_curve curve){static const ec_curve_info curves[] = {
#if TC_EC_ENABLE_P192
  {TC_EC_P192, TC_EC_CURVE_P192_BIT, 192, 24, &params_192[0][0],
#if EC_ORDER_MASK & TC_EC_CURVE_P192_BIT
   order_r2_192,
#else
       NULL,
#endif
   1},
#endif
#if TC_EC_ENABLE_P256
  {TC_EC_P256, TC_EC_CURVE_P256_BIT, 256, 32, &params_256[0][0],
#if EC_ORDER_MASK & TC_EC_CURVE_P256_BIT
   order_r2_256,
#else
       NULL,
#endif
   1},
#endif
#if TC_EC_ENABLE_P384
  {TC_EC_P384, TC_EC_CURVE_P384_BIT, 384, 48, &params_384[0][0],
#if EC_ORDER_MASK & TC_EC_CURVE_P384_BIT
   order_r2_384,
#else
       NULL,
#endif
   1},
#endif
#if TC_EC_ENABLE_P521
#if TC_EC_WORD_BITS == 8
  {TC_EC_P521, TC_EC_CURVE_P521_BIT, 521, 66, &params_p521_8[0][0],
#if EC_ORDER_MASK & TC_EC_CURVE_P521_BIT
   order_r2_p521_8,
#else
   NULL,
#endif
   1},
#elif TC_EC_WORD_BITS == 32
      {TC_EC_P521, TC_EC_CURVE_P521_BIT, 521, 66, &params_p521_32[0][0],
#if EC_ORDER_MASK & TC_EC_CURVE_P521_BIT
       order_r2_p521_32,
#else
       NULL,
#endif
       1},
#else
      {TC_EC_P521, TC_EC_CURVE_P521_BIT, 521, 66, &params_p521_64[0][0],
#if EC_ORDER_MASK & TC_EC_CURVE_P521_BIT
       order_r2_p521_64,
#else
       NULL,
#endif
       1},
#endif
#endif
#if TC_EC_ENABLE_BRAINPOOL_P256
  {TC_EC_BRAINPOOL_P256, TC_EC_CURVE_BRAINPOOL_P256_BIT, 256, 32, &params_bp256[0][0],
#if EC_ORDER_MASK & TC_EC_CURVE_BRAINPOOL_P256_BIT
   order_r2_bp256, 0},
#else
       NULL, 0},
#endif
#endif
#if TC_EC_ENABLE_BRAINPOOL_P384
  {TC_EC_BRAINPOOL_P384, TC_EC_CURVE_BRAINPOOL_P384_BIT, 384, 48, &params_bp384[0][0],
#if EC_ORDER_MASK & TC_EC_CURVE_BRAINPOOL_P384_BIT
   order_r2_bp384, 0},
#else
       NULL, 0},
#endif
#endif
#if TC_EC_ENABLE_BRAINPOOL_P512
  {TC_EC_BRAINPOOL_P512, TC_EC_CURVE_BRAINPOOL_P512_BIT, 512, 64, &params_bp512[0][0],
#if EC_ORDER_MASK & TC_EC_CURVE_BRAINPOOL_P512_BIT
   order_r2_bp512, 0},
#else
       NULL, 0},
#endif
#endif
};
for (size_t i = 0; i < sizeof curves / sizeof curves[0]; ++i)
  if (curves[i].curve == curve)
    return &curves[i];
return NULL;
}

/* Workspace fields: four Jacobian points in slots 0..11, eight temporaries
 * T(0)..T(7) in 12..19, then the curve constants and the scalar. */
enum {
  EC_P = 20,
  EC_N,
  EC_B,
  EC_R2,
  EC_ONE,
  EC_SCALAR,
#if TC_EC_GENERAL_A_SLOTS
  EC_A,
#endif
  EC_SUM
};
#if TC_EC_VERIFY_MODE == TC_EC_VERIFY_MODE_SHAMIR
#define EC_SLOTS_USED (EC_SUM + 3)
#else
#define EC_SLOTS_USED (EC_SCALAR + 1 + TC_EC_GENERAL_A_SLOTS)
#endif
/* The workspace holds exactly the slots this file indexes. */
typedef char ec_field_slots_match[TC_EC_FIELD_SLOTS == EC_SLOTS_USED ? 1 : -1];
#define F(s, i) ((s)->w->fields[(i)])
#define T(s, i) F(s, 12 + (i))

static void add(ec_state* s, word* out, const word* a, const word* b)
{
  tc_mp_add_mod(out, a, b, F(s, EC_P), s->words, s->w->reduced);
}

static void sub(ec_state* s, word* out, const word* a, const word* b)
{
  tc_mp_sub_mod(out, a, b, F(s, EC_P), s->words);
}

/* Montgomery multiplication. The factor depends on the selected prime and
 * limb width. Carry propagation has a fixed loop bound. */
static word field_factor(const ec_state* s)
{
#if TC_EC_WORD_BITS == 64 || TC_EC_GENERAL_A_SLOTS
  return s->field_factor;
#else
  /* The low limb of every supported NIST field prime is -1 at these widths. */
  (void)s;
  return 1;
#endif
}

static void mul(ec_state* s, word* out, const word* a, const word* b)
{
  const tc_mp_modulus field = {F(s, EC_P), s->words, field_factor(s), s->w->product, s->w->reduced};
  tc_mp_montgomery(out, a, b, &field);
}

static void copy(ec_state* s, word* out, const word* in)
{
  if (out != in)
    memcpy(out, in, s->storage_bytes);
}

static int curve_a_minus_3(const ec_state* s)
{
#if TC_EC_GENERAL_A_SLOTS
  return s->a_minus_3;
#else
  (void)s;
  return 1;
#endif
}

/* Jacobian coordinates: affine x = X/Z^2, y = Y/Z^3. Z = 0 is infinity.
 * a = -3 lets the doubling slope use 3(X-Z^2)(X+Z^2). */
#if EC_MULTIPLY_MASK
static void point_double(ec_state* s, unsigned out, unsigned in)
{
  word *x = F(s, in), *y = F(s, in + 1), *z = F(s, in + 2);
  mul(s, T(s, 0), x, x);
  mul(s, T(s, 1), y, y);
  mul(s, T(s, 2), T(s, 1), T(s, 1));
  add(s, T(s, 3), x, T(s, 1));
  mul(s, T(s, 3), T(s, 3), T(s, 3));
  sub(s, T(s, 3), T(s, 3), T(s, 0));
  sub(s, T(s, 3), T(s, 3), T(s, 2));
  add(s, T(s, 3), T(s, 3), T(s, 3));
  mul(s, T(s, 4), z, z);
  if (curve_a_minus_3(s)) {
    sub(s, T(s, 5), x, T(s, 4));
    add(s, T(s, 4), x, T(s, 4));
    mul(s, T(s, 5), T(s, 5), T(s, 4));
    add(s, T(s, 4), T(s, 5), T(s, 5));
    add(s, T(s, 4), T(s, 4), T(s, 5));
  } else {
#if TC_EC_GENERAL_A_SLOTS
    mul(s, T(s, 5), T(s, 4), T(s, 4));
    mul(s, T(s, 5), T(s, 5), F(s, EC_A));
    add(s, T(s, 4), T(s, 0), T(s, 0));
    add(s, T(s, 4), T(s, 4), T(s, 0));
    add(s, T(s, 4), T(s, 5), T(s, 4));
#endif
  }
  mul(s, F(s, out), T(s, 4), T(s, 4));
  sub(s, F(s, out), F(s, out), T(s, 3));
  sub(s, F(s, out), F(s, out), T(s, 3));
  sub(s, T(s, 3), T(s, 3), F(s, out));
  mul(s, F(s, out + 1), T(s, 4), T(s, 3));
  add(s, T(s, 2), T(s, 2), T(s, 2));
  add(s, T(s, 2), T(s, 2), T(s, 2));
  add(s, T(s, 2), T(s, 2), T(s, 2));
  sub(s, F(s, out + 1), F(s, out + 1), T(s, 2));
  mul(s, F(s, out + 2), y, z);
  add(s, F(s, out + 2), F(s, out + 2), F(s, out + 2));
}

/* Compute R0 + R1 in slots 6..8. Secret-scalar callers precompute doubling
 * in slots 9..11. Public-scalar callers compute it only for equal points. */
static void point_add(ec_state* s, int public_inputs)
{
  word equal, first_infinity, second_infinity;
  unsigned i;
  mul(s, T(s, 0), F(s, 2), F(s, 2));
  mul(s, T(s, 1), F(s, 5), F(s, 5));
  mul(s, T(s, 2), F(s, 0), T(s, 1));
  mul(s, T(s, 3), F(s, 3), T(s, 0));
  mul(s, T(s, 1), T(s, 1), F(s, 5));
  mul(s, T(s, 0), T(s, 0), F(s, 2));
  mul(s, T(s, 4), F(s, 1), T(s, 1));
  mul(s, T(s, 5), F(s, 4), T(s, 0));
  sub(s, T(s, 3), T(s, 3), T(s, 2));
  sub(s, T(s, 5), T(s, 5), T(s, 4));
  equal = (word)(tc_mp_zero_mask(T(s, 3), s->words) & tc_mp_zero_mask(T(s, 5), s->words));
  first_infinity = tc_mp_zero_mask(F(s, 2), s->words);
  second_infinity = tc_mp_zero_mask(F(s, 5), s->words);
  mul(s, T(s, 6), T(s, 3), T(s, 3));
  mul(s, T(s, 7), T(s, 6), T(s, 3));
  mul(s, T(s, 2), T(s, 2), T(s, 6));
  mul(s, F(s, 6), T(s, 5), T(s, 5));
  sub(s, F(s, 6), F(s, 6), T(s, 7));
  sub(s, F(s, 6), F(s, 6), T(s, 2));
  sub(s, F(s, 6), F(s, 6), T(s, 2));
  sub(s, T(s, 2), T(s, 2), F(s, 6));
  mul(s, F(s, 7), T(s, 5), T(s, 2));
  mul(s, T(s, 4), T(s, 4), T(s, 7));
  sub(s, F(s, 7), F(s, 7), T(s, 4));
  mul(s, F(s, 8), F(s, 2), F(s, 5));
  mul(s, F(s, 8), F(s, 8), T(s, 3));
  if (public_inputs && equal)
    point_double(s, 9, 0);
  for (i = 0; i < 3; ++i) {
    tc_mp_select(F(s, 6 + i), F(s, 9 + i), F(s, 6 + i), equal, s->words);
    tc_mp_select(F(s, 6 + i), F(s, 3 + i), F(s, 6 + i), first_infinity, s->words);
    tc_mp_select(F(s, 6 + i), F(s, i), F(s, 6 + i), second_infinity, s->words);
  }
}

/* Constant-time swap of the ladder points (fields 0-2 and 3-5) when bit is 1. */
#if EC_SECRET_MASK
static void swap_points(ec_state* s, unsigned bit)
{
  const word mask = tc_mp_mask(bit);
  for (unsigned coordinate = 0; coordinate < 3; ++coordinate)
    tc_mp_swap(F(s, coordinate), F(s, 3 + coordinate), mask, s->words);
}

static void multiply_point(ec_state* s)
{
  size_t i;
  unsigned coordinate;
  for (i = s->bits; i > 0; --i) {
    unsigned bit =
        (unsigned)((F(s, EC_SCALAR)[(i - 1) / TC_EC_WORD_BITS] >> ((i - 1) % TC_EC_WORD_BITS)) &
                   1u);
    swap_points(s, bit);
    point_double(s, 9, 0);
    point_add(s, 0);
    for (coordinate = 0; coordinate < 3; ++coordinate) {
      copy(s, F(s, coordinate), F(s, 9 + coordinate));
      copy(s, F(s, 3 + coordinate), F(s, 6 + coordinate));
    }
    swap_points(s, bit);
  }
}

#endif

#if EC_VERIFY_MASK && TC_EC_VERIFY_MODE == TC_EC_VERIFY_MODE_SEQUENTIAL
/* Verification scalars are public. Skip point additions for zero bits while
 * retaining the same complete addition formulas for exceptional points. */
static void multiply_point_public(ec_state* s)
{
  for (unsigned coordinate = 0; coordinate < 3; ++coordinate)
    memset(F(s, coordinate), 0, s->storage_bytes);
  for (size_t i = s->bits; i > 0; --i) {
    const unsigned bit =
        (unsigned)((F(s, EC_SCALAR)[(i - 1) / TC_EC_WORD_BITS] >> ((i - 1) % TC_EC_WORD_BITS)) &
                   1u);
    point_double(s, 9, 0);
    for (unsigned coordinate = 0; coordinate < 3; ++coordinate)
      copy(s, F(s, coordinate), F(s, 9 + coordinate));
    if (bit) {
      point_add(s, 1);
      for (unsigned coordinate = 0; coordinate < 3; ++coordinate)
        copy(s, F(s, coordinate), F(s, 6 + coordinate));
    }
  }
}
#endif

/* Fermat inversion over either curve prime. The exponent and loop shape are
 * public; base may contain a secret nonce or point coordinate. */
static void invert_prime(ec_state* s, word* out, const word* base, const word* one,
                         const word* prime, word factor)
{
  copy(s, out, one);
  for (size_t i = s->bits; i > 0; --i) {
    const size_t index = (i - 1) / TC_EC_WORD_BITS;
    word exponent = prime[index];
    if (index == 0)
      exponent = (word)(exponent - 2u);
    const tc_mp_modulus field = {prime, s->words, factor, s->w->product, s->w->reduced};
    tc_mp_montgomery(out, out, out, &field);
    if ((exponent >> ((i - 1) % TC_EC_WORD_BITS)) & 1u)
      tc_mp_montgomery(out, out, base, &field);
  }
}

static void point_to_affine(ec_state* s)
{
  invert_prime(s, F(s, 3), F(s, 2), F(s, EC_ONE), F(s, EC_P), field_factor(s));
  mul(s, F(s, 4), F(s, 3), F(s, 3));
  mul(s, F(s, 0), F(s, 0), F(s, 4));
  mul(s, F(s, 4), F(s, 4), F(s, 3));
  mul(s, F(s, 1), F(s, 1), F(s, 4));
}

#endif

/* Load one big-endian curve parameter row, which may live in AVR flash.
 * Caller inputs in RAM use tc_mp_from_be. */
static void import_parameter(ec_state* s, word* out, const uint8_t* row)
{
#if TC_EC_WORD_BITS == 8
  const uint8_t* end = row + s->bytes;
  while (end != row) {
    --end;
    *out++ = EC_BYTE(end);
  }
#else
  memset(out, 0, s->storage_bytes);
  for (size_t i = 0; i < s->bytes; ++i)
    out[i / sizeof(word)] |=
        (word)((word)EC_BYTE(row + s->bytes - 1 - i) << (8 * (i % sizeof(word))));
#endif
}

static void import_value(ec_state* s, word* out, const uint8_t* bytes)
{
  tc_mp_from_be_padded(out, bytes, s->bytes, s->storage_bytes);
}

static void initialize(ec_state* s, TC_EC_workspace* workspace, TC_EC_curve curve)
{
  const ec_curve_info* info = curve_info(curve);
  const uint8_t* params = info->parameters;
  unsigned i;
  s->w = workspace;
  s->bytes = info->bytes;
  s->bits = info->bits;
  s->words = (info->bits + TC_EC_WORD_BITS - 1) / TC_EC_WORD_BITS;
  s->storage_bytes = s->words * sizeof(word);
#if TC_EC_GENERAL_A_SLOTS
  s->a_minus_3 = info->a_minus_3;
#endif
  memset(workspace, 0, sizeof *workspace);
#if EC_VERIFY_MASK && TC_EC_VERIFY_MODE == TC_EC_VERIFY_MODE_SHAMIR
  s->parameters = params;
#endif
  for (i = 0; i < 4; ++i)
    import_parameter(s, F(s, EC_P + i), params + i * s->bytes);
#if EC_ORDER_MASK
#if EC_ORDER_MASK != TC_EC_ENABLED_CURVES
  if (info->order_r2) {
#endif
    import_parameter(s, F(s, EC_SCALAR), info->order_r2);
    s->order_factor = tc_mp_montgomery_factor(F(s, EC_N)[0]);
#if EC_ORDER_MASK != TC_EC_ENABLED_CURVES
  }
#endif
#endif
#if TC_EC_WORD_BITS == 64 || TC_EC_GENERAL_A_SLOTS
  s->field_factor = tc_mp_montgomery_factor(F(s, EC_P)[0]);
#endif
  import_parameter(s, F(s, 3), params + 4 * s->bytes);
  import_parameter(s, F(s, 4), params + 5 * s->bytes);
  F(s, EC_ONE)[0] = 1;
  mul(s, F(s, EC_ONE), F(s, EC_ONE), F(s, EC_R2));
  mul(s, F(s, EC_B), F(s, EC_B), F(s, EC_R2));
#if TC_EC_GENERAL_A_SLOTS
  if (!s->a_minus_3)
    import_parameter(s, F(s, EC_A), params + 6 * s->bytes);
#endif
}

#if EC_POINT_CHECK_MASK
static int validate_point(ec_state* s)
{
  if (!tc_mp_subtract(s->w->reduced, F(s, 3), F(s, EC_P), s->words) ||
      !tc_mp_subtract(s->w->reduced, F(s, 4), F(s, EC_P), s->words))
    return 0;
  mul(s, F(s, 3), F(s, 3), F(s, EC_R2));
  mul(s, F(s, 4), F(s, 4), F(s, EC_R2));
  copy(s, F(s, 5), F(s, EC_ONE));
  mul(s, T(s, 0), F(s, 4), F(s, 4));
  mul(s, T(s, 1), F(s, 3), F(s, 3));
  mul(s, T(s, 1), T(s, 1), F(s, 3));
  if (curve_a_minus_3(s)) {
    sub(s, T(s, 1), T(s, 1), F(s, 3));
    sub(s, T(s, 1), T(s, 1), F(s, 3));
    sub(s, T(s, 1), T(s, 1), F(s, 3));
  } else {
#if TC_EC_GENERAL_A_SLOTS
    mul(s, T(s, 2), F(s, EC_A), F(s, 3));
    add(s, T(s, 1), T(s, 1), T(s, 2));
#endif
  }
  add(s, T(s, 1), T(s, 1), F(s, EC_B));
  sub(s, T(s, 0), T(s, 0), T(s, 1));
  return tc_mp_zero_mask(T(s, 0), s->words) != 0;
}

#endif

#if EC_MULTIPLY_MASK
/* The built-in generator coordinates are already Montgomery residues. */
static void prepare_generator(ec_state* s)
{
  copy(s, F(s, 5), F(s, EC_ONE));
}
#endif

#if EC_VERIFY_MASK && TC_EC_VERIFY_MODE == TC_EC_VERIFY_MODE_SHAMIR
/* Load the generator into the addend slots again. */
static void import_generator(ec_state* s)
{
  import_parameter(s, F(s, 3), s->parameters + 4 * s->bytes);
  import_parameter(s, F(s, 4), s->parameters + 5 * s->bytes);
  prepare_generator(s);
}

/* u1*G + u2*Q with one doubling per bit. Both scalars are public, as in
 * multiply_point_public, so each bit pair selects the addend by branch: the
 * public key from the ECDSA workspace, the generator, or their precomputed
 * sum in the EC_SUM slots. */
static void multiply_points_public(ec_state* s, const TC_ECDSA_workspace* workspace)
{
  for (unsigned coordinate = 0; coordinate < 3; ++coordinate)
    memset(F(s, coordinate), 0, s->storage_bytes);
  for (size_t i = s->bits; i > 0; --i) {
    const size_t index = (i - 1) / TC_EC_WORD_BITS, shift = (i - 1) % TC_EC_WORD_BITS;
    const unsigned generator = (unsigned)((workspace->scalars[0][index] >> shift) & 1u);
    const unsigned point = (unsigned)((workspace->scalars[1][index] >> shift) & 1u);
    point_double(s, 9, 0);
    for (unsigned coordinate = 0; coordinate < 3; ++coordinate)
      copy(s, F(s, coordinate), F(s, 9 + coordinate));
    if (!(generator | point))
      continue;
    if (generator & point) {
      for (unsigned coordinate = 0; coordinate < 3; ++coordinate)
        copy(s, F(s, 3 + coordinate), F(s, EC_SUM + coordinate));
    } else if (point) {
      for (unsigned coordinate = 0; coordinate < 3; ++coordinate)
        copy(s, F(s, 3 + coordinate), workspace->point[coordinate]);
    } else {
      import_generator(s);
    }
    point_add(s, 1);
    for (unsigned coordinate = 0; coordinate < 3; ++coordinate)
      copy(s, F(s, coordinate), F(s, 6 + coordinate));
  }
}
#endif

/* Leave the Montgomery domain and write one affine coordinate. */
/* Leave Montgomery form by multiplying by one, through the inversion
 * temporaries point_to_affine has finished with. */
#if EC_KEY_MASK
static void export_coordinate(ec_state* s, uint8_t* output, unsigned coordinate)
{
  memset(F(s, 3), 0, s->storage_bytes);
  F(s, 3)[0] = 1;
  mul(s, F(s, 4), F(s, coordinate), F(s, 3));
  tc_mp_to_be(output, F(s, 4), s->bytes);
}

#endif

static size_t operation_bytes(TC_EC_curve curve, unsigned mask)
{
  const ec_curve_info* info = curve_info(curve);
  return info && (mask & info->bit) ? info->bytes : 0;
}

#if TC_SCP_ENABLE_11
size_t tc_ec_scp11_coordinate_bytes(TC_EC_curve curve)
{
  return operation_bytes(curve, TC_SCP11_CURVE_MASK);
}
#endif

#if TC_EC_PUBLIC_OPERATIONS
size_t TC_EC_coordinate_bytes(TC_EC_curve curve)
{
  const ec_curve_info* info = curve_info(curve);
  return info ? info->bytes : 0;
}

/* Work units per operation. A scalar multiplication or an inversion costs one
 * unit per curve bit. */
uint32_t TC_EC_operation_work(TC_EC_curve curve, TC_EC_operation operation)
{
  const ec_curve_info* info = curve_info(curve);
  if (!info)
    return 0;
  const uint32_t bits = (uint32_t)info->bits;
  const unsigned bit = info->bit;
  switch (operation) {
  case TC_EC_OPERATION_PUBLIC_KEY:
    return bit & TC_EC_PUBLIC_MASK ? 2 * bits : 0; /* multiplication and affine conversion */
  case TC_EC_OPERATION_VALIDATE:
    return bit & TC_EC_VALIDATE_MASK ? EC_POINT_VALIDATION_WORK : 0;
  case TC_EC_OPERATION_ECDH:
    return bit & TC_EC_ECDH_MASK ? 2 * bits + 1 : 0;
  case TC_EC_OPERATION_VERIFY:
    return bit & TC_EC_VERIFY_MASK ? 4 * bits + 1
                                   : 0; /* order inversion, two multiplications, affine */
  case TC_EC_OPERATION_SIGN:
    return bit & TC_EC_SIGN_MASK ? 3 * bits + 1 + (TC_ECDSA_SIGN_VERIFY ? 4 * bits + 1 : 0) : 0;
  case TC_EC_OPERATION_SIGN_RANDOM:
    return bit & TC_EC_SIGN_RANDOM_MASK ? 3 * bits + 1 + (TC_ECDSA_SIGN_VERIFY ? 4 * bits + 1 : 0)
                                        : 0;
  case TC_EC_OPERATION_SIGN_RFC6979:
    return bit & TC_EC_SIGN_RFC6979_SUPPORTED
               ? 3 * bits + 1 + (TC_ECDSA_SIGN_VERIFY ? 4 * bits + 1 : 0)
               : 0;
  case TC_EC_OPERATION_GENERATE:
    return bit & TC_EC_GENERATE_MASK ? 2 * bits + 1 : 0;
  }
  return 0;
}

#endif

#if EC_SECRET_MASK || TC_EC_VERIFY_MASK
static TC_EC_result charge(TC_EC_curve curve, TC_EC_operation operation, TC_work_budget* work)
{
  const uint32_t cost = TC_EC_operation_work(curve, operation);
  if (work->remaining < cost)
    return TC_EC_LIMIT;
  work->remaining -= cost;
  return TC_EC_OK;
}
#endif

/* A private scalar is in [1, n - 1]. Expects an initialized state. */
#if EC_SECRET_MASK
static int scalar_valid(ec_state* s, const word* scalar)
{
  const word nonzero = (word)~tc_mp_zero_mask(scalar, s->words);
  const word below_order = tc_mp_subtract(s->w->reduced, scalar, F(s, EC_N), s->words);
  return (int)(nonzero & below_order);
}

#endif

#if (TC_EC_SIGN_MASK | TC_EC_GENERATE_MASK) & TC_EC_CURVE_P521_BIT
/* Raw random candidates are fixed-width integers. Discard bits outside the
 * order width before rejection sampling. RFC 6979 already clears them. */
static void mask_random_scalar(TC_EC_curve curve, uint8_t* candidate)
{
  if (curve == TC_EC_P521)
    candidate[0] &= 1u;
}
#endif

#if EC_KEY_MASK
/* Public key or ECDH on validated arguments. output holds the full encoding.
 * The workspace is wiped. */
static TC_EC_result key_operation(TC_EC_curve curve, size_t bytes, const uint8_t* scalar,
                                  const uint8_t* peer, uint8_t* output, TC_EC_workspace* workspace)
{
  ec_state s;
  TC_EC_result status = TC_EC_INVALID;
  initialize(&s, workspace, curve);
  import_value(&s, F(&s, EC_SCALAR), scalar);
  int scalar_is_valid = scalar_valid(&s, F(&s, EC_SCALAR));
  TC_TEST_DECLASSIFY(scalar_is_valid);
  if (!scalar_is_valid)
    goto done;
#if TC_EC_ECDH_MASK
  if (peer) {
    import_value(&s, F(&s, 3), peer + 1);
    import_value(&s, F(&s, 4), peer + 1 + bytes);
    if (!validate_point(&s))
      goto done;
  }
#else
  (void)peer;
#endif
  if (!TC_EC_ECDH_MASK || !peer)
    prepare_generator(&s);
  multiply_point(&s);
  /* A validated scalar and a validated point on these cofactor-one curves
   * can reach infinity here only on a computation fault. */
  word point_at_infinity = tc_mp_zero_mask(F(&s, 2), s.words);
  TC_TEST_DECLASSIFY(point_at_infinity);
  if (point_at_infinity)
    goto done;
  point_to_affine(&s);
  if (TC_EC_ECDH_MASK && peer)
    export_coordinate(&s, output, 0);
  else {
    output[0] = 4;
    export_coordinate(&s, output + 1, 0);
    export_coordinate(&s, output + 1 + bytes, 1);
  }
  status = TC_EC_OK;
done:
  TC_secure_zero(workspace, sizeof *workspace);
  return status;
}

#endif

#if TC_EC_PUBLIC_MASK
TC_EC_result TC_EC_public_key(TC_EC_curve curve, TC_bytes private_key, TC_buffer public_key,
                              TC_EC_workspace* workspace, TC_work_budget* work)
{
  const size_t bytes = operation_bytes(curve, TC_EC_PUBLIC_MASK);
  uint8_t point[1 + 2 * TC_EC_MAX_BYTES];
  const TC_bytes spans[] = {private_key,
                            {public_key.data, public_key.capacity},
                            {(const uint8_t*)workspace, sizeof *workspace},
                            {(const uint8_t*)work, sizeof *work}};
  if (!workspace || !work || !private_key.data || !public_key.data ||
      !tc_internal_writes_disjoint(spans, 4, NULL, 0))
    return TC_EC_ARGUMENT;
  if (!bytes)
    return TC_EC_UNSUPPORTED;
  if (private_key.length != bytes)
    return TC_EC_INVALID;
  if (public_key.capacity < 1 + 2 * bytes)
    return TC_EC_LIMIT;
  TC_EC_result status = charge(curve, TC_EC_OPERATION_PUBLIC_KEY, work);
  if (status != TC_EC_OK)
    return status;
  status = key_operation(curve, bytes, private_key.data, NULL, point, workspace);
  if (status == TC_EC_OK)
    memcpy(public_key.data, point, 1 + 2 * bytes);
  TC_secure_zero(point, sizeof point);
  return status;
}
#endif

#if TC_EC_GENERATE_MASK
TC_EC_result TC_EC_generate_key_pair(TC_EC_curve curve, TC_buffer private_key, TC_buffer public_key,
                                     TC_EC_workspace* workspace, TC_EC_execution* execution)
{
  const size_t bytes = operation_bytes(curve, TC_EC_GENERATE_MASK);
  uint8_t candidate[TC_EC_MAX_BYTES];
  uint8_t point[1 + 2 * TC_EC_MAX_BYTES];
  const TC_bytes spans[] = {{private_key.data, private_key.capacity},
                            {public_key.data, public_key.capacity},
                            {(const uint8_t*)workspace, sizeof *workspace},
                            {(const uint8_t*)execution, sizeof *execution}};
  if (!workspace || !execution || !execution->random.fill || !private_key.data ||
      !public_key.data || !tc_internal_writes_disjoint(spans, 4, NULL, 0))
    return TC_EC_ARGUMENT;
  if (!bytes)
    return TC_EC_UNSUPPORTED;
  if (private_key.capacity < bytes || public_key.capacity < 1 + 2 * bytes)
    return TC_EC_LIMIT;
  TC_EC_result status = TC_EC_LIMIT;
  for (size_t attempt = 0; attempt < execution->random_attempts; ++attempt) {
    status = charge(curve, TC_EC_OPERATION_GENERATE, &execution->work);
    if (status != TC_EC_OK)
      break;
    if (execution->random.fill(execution->random.context, candidate, bytes) != TC_OK) {
      status = TC_EC_ERROR;
      break;
    }
#if TC_EC_GENERATE_MASK & TC_EC_CURVE_P521_BIT
    mask_random_scalar(curve, candidate);
#endif
    /* SEC 1 3.2.1: an out-of-range draw is discarded. */
    status = key_operation(curve, bytes, candidate, NULL, point, workspace);
    if (status == TC_EC_OK) {
      memcpy(private_key.data, candidate, bytes);
      memcpy(public_key.data, point, 1 + 2 * bytes);
      break;
    }
    status = TC_EC_LIMIT;
  }
  TC_secure_zero(candidate, sizeof candidate);
  TC_secure_zero(point, sizeof point);
  return status;
}
#endif

#if TC_EC_ECDH_MASK
TC_EC_result TC_ECDH(TC_EC_curve curve, TC_bytes private_key, TC_bytes peer_public_key,
                     TC_buffer shared_secret, TC_EC_workspace* workspace, TC_work_budget* work)
{
  const size_t bytes = operation_bytes(curve, TC_EC_ECDH_MASK);
  uint8_t secret[TC_EC_MAX_BYTES];
  const TC_bytes spans[] = {private_key,
                            {shared_secret.data, shared_secret.capacity},
                            {(const uint8_t*)workspace, sizeof *workspace},
                            {(const uint8_t*)work, sizeof *work}};
  if (!workspace || !work || !private_key.data || !peer_public_key.data || !shared_secret.data ||
      !tc_internal_writes_disjoint(spans, 4, NULL, 0) ||
      !tc_internal_ranges_disjoint(peer_public_key.data, peer_public_key.length, shared_secret.data,
                                   shared_secret.capacity) ||
      !tc_internal_ranges_disjoint(peer_public_key.data, peer_public_key.length, workspace,
                                   sizeof *workspace) ||
      !tc_internal_ranges_disjoint(peer_public_key.data, peer_public_key.length, work,
                                   sizeof *work))
    return TC_EC_ARGUMENT;
  if (!bytes)
    return TC_EC_UNSUPPORTED;
  if (private_key.length != bytes || peer_public_key.length != 1 + 2 * bytes ||
      peer_public_key.data[0] != 4)
    return TC_EC_INVALID;
  if (shared_secret.capacity < bytes)
    return TC_EC_LIMIT;
  TC_EC_result status = charge(curve, TC_EC_OPERATION_ECDH, work);
  if (status != TC_EC_OK)
    return status;
  status = key_operation(curve, bytes, private_key.data, peer_public_key.data, secret, workspace);
  if (status == TC_EC_OK)
    memcpy(shared_secret.data, secret, bytes);
  TC_secure_zero(secret, sizeof secret);
  return status;
}

#endif

#if TC_EC_VALIDATE_MASK || TC_EC_CVC_VALIDATE_MASK
static TC_EC_result validate_public_key(TC_EC_curve curve, size_t bytes, TC_bytes public_key,
                                        TC_EC_workspace* workspace, TC_work_budget* work)
{
  ec_state s;
  if (!workspace || !work || !public_key.data ||
      !tc_internal_ranges_disjoint(workspace, sizeof *workspace, public_key.data,
                                   public_key.length) ||
      !tc_internal_ranges_disjoint(workspace, sizeof *workspace, work, sizeof *work) ||
      !tc_internal_ranges_disjoint(work, sizeof *work, public_key.data, public_key.length))
    return TC_EC_ARGUMENT;
  if (!bytes)
    return TC_EC_UNSUPPORTED;
  if (public_key.length != 1 + 2 * bytes)
    return TC_EC_INVALID;
  if (work->remaining < EC_POINT_VALIDATION_WORK)
    return TC_EC_LIMIT;
  work->remaining -= EC_POINT_VALIDATION_WORK;
  if (public_key.data[0] != 4)
    return TC_EC_INVALID;
  initialize(&s, workspace, curve);
  import_value(&s, F(&s, 3), public_key.data + 1);
  import_value(&s, F(&s, 4), public_key.data + 1 + bytes);
  const TC_EC_result status = validate_point(&s) ? TC_EC_OK : TC_EC_INVALID;
  TC_secure_zero(workspace, sizeof *workspace);
  return status;
}
#endif

#if TC_EC_VALIDATE_MASK
TC_EC_result TC_EC_validate_public_key(TC_EC_curve curve, TC_bytes public_key,
                                       TC_EC_workspace* workspace, TC_work_budget* work)
{
  return validate_public_key(curve, operation_bytes(curve, TC_EC_VALIDATE_MASK), public_key,
                             workspace, work);
}
#endif

#if TC_EC_CVC_VALIDATE_MASK
size_t tc_ec_cvc_coordinate_bytes(TC_EC_curve curve)
{
  return operation_bytes(curve, TC_EC_CVC_VALIDATE_MASK);
}

TC_EC_result tc_ec_cvc_validate_public_key(TC_EC_curve curve, TC_bytes public_key,
                                           TC_EC_workspace* workspace)
{
  TC_work_budget work = {EC_POINT_VALIDATION_WORK};
  return validate_public_key(curve, tc_ec_cvc_coordinate_bytes(curve), public_key, workspace,
                             &work);
}
#endif

#if EC_ORDER_MASK
/* Order arithmetic uses a different Montgomery factor than field arithmetic. */
static void order_mul(ec_state* s, word* out, const word* a, const word* b)
{
  const tc_mp_modulus field = {F(s, EC_N), s->words, s->order_factor, s->w->product, s->w->reduced};
  tc_mp_montgomery(out, a, b, &field);
}

/* FIPS 186-5 6.4.1 step 2 and 6.4.2 step 3: keep the leftmost len(n) bits of
 * the digest, then reduce the integer modulo n for the order arithmetic. */
static void digest_scalar(ec_state* s, word* out, const uint8_t* digest, size_t digest_len)
{
  if (digest_len > s->bytes)
    digest_len = s->bytes;
  tc_mp_from_be_padded(out, digest, digest_len, s->storage_bytes);
#if EC_ORDER_MASK & TC_EC_CURVE_P521_BIT
  if (s->bits == P521_BITS && digest_len == P521_BYTES)
    for (unsigned bit = P521_BITS; bit < P521_BYTES * 8; ++bit)
      tc_mp_shift_right(out, s->words, 0);
#endif
  tc_mp_reduce(out, out, 0, F(s, EC_N), s->words, s->w->reduced);
}

#endif

#if EC_VERIFY_MASK
static int verification_scalars(ec_state* s, const uint8_t* digest, size_t digest_len,
                                const uint8_t* signature, TC_ECDSA_workspace* workspace)
{
  import_value(s, F(s, 6), signature);
  import_value(s, F(s, 7), signature + s->bytes);
  if (tc_mp_zero_mask(F(s, 6), s->words) || tc_mp_zero_mask(F(s, 7), s->words) ||
      !tc_mp_subtract(s->w->reduced, F(s, 6), F(s, EC_N), s->words) ||
      !tc_mp_subtract(s->w->reduced, F(s, 7), F(s, EC_N), s->words))
    return 0;

  digest_scalar(s, F(s, 8), digest, digest_len);
  copy(s, F(s, 0), F(s, EC_SCALAR));
  memset(F(s, 1), 0, s->storage_bytes);
  F(s, 1)[0] = 1;
  order_mul(s, F(s, 2), F(s, 1), F(s, 0));
  order_mul(s, F(s, 7), F(s, 7), F(s, 0));
  invert_prime(s, F(s, 9), F(s, 7), F(s, 2), F(s, EC_N), s->order_factor);
  order_mul(s, F(s, 8), F(s, 8), F(s, 0));
  order_mul(s, F(s, 6), F(s, 6), F(s, 0));
  order_mul(s, F(s, 8), F(s, 8), F(s, 9));
  order_mul(s, F(s, 6), F(s, 6), F(s, 9));
  order_mul(s, workspace->scalars[0], F(s, 8), F(s, 1));
  order_mul(s, workspace->scalars[1], F(s, 6), F(s, 1));
  return 1;
}

/* ECDSA verification (SEC 1 4.1.4) on validated arguments. The workspace is
 * wiped. */
static TC_EC_result verify(TC_EC_curve curve, size_t bytes, const uint8_t* public_key,
                           const uint8_t* digest, size_t digest_len, const uint8_t* signature,
                           TC_ECDSA_workspace* workspace)
{
  ec_state s;
  unsigned i;
  TC_EC_result status = TC_EC_INVALID;
  initialize(&s, &workspace->ec, curve);
  if (public_key[0] != 4 || !verification_scalars(&s, digest, digest_len, signature, workspace))
    goto done;

  initialize(&s, &workspace->ec, curve);
  import_value(&s, F(&s, 3), public_key + 1);
  import_value(&s, F(&s, 4), public_key + 1 + bytes);
  if (!validate_point(&s))
    goto done;
#if TC_EC_VERIFY_MODE == TC_EC_VERIFY_MODE_SHAMIR
  for (i = 0; i < 3; ++i)
    copy(&s, workspace->point[i], F(&s, 3 + i));
  initialize(&s, &workspace->ec, curve);
  prepare_generator(&s);
  for (i = 0; i < 3; ++i)
    copy(&s, F(&s, i), workspace->point[i]);
  point_add(&s, 1);
  for (i = 0; i < 3; ++i)
    copy(&s, F(&s, EC_SUM + i), F(&s, 6 + i));
  multiply_points_public(&s, workspace);
#else
  copy(&s, F(&s, EC_SCALAR), workspace->scalars[1]);
  multiply_point_public(&s);
  for (i = 0; i < 3; ++i)
    copy(&s, workspace->point[i], F(&s, i));

  initialize(&s, &workspace->ec, curve);
  prepare_generator(&s);
  copy(&s, F(&s, EC_SCALAR), workspace->scalars[0]);
  multiply_point_public(&s);
  for (i = 0; i < 3; ++i)
    copy(&s, F(&s, 3 + i), workspace->point[i]);
  point_add(&s, 1);
  for (i = 0; i < 3; ++i)
    copy(&s, F(&s, i), F(&s, 6 + i));
#endif
  if (tc_mp_zero_mask(F(&s, 2), s.words))
    goto done;
  point_to_affine(&s);
  memset(F(&s, 3), 0, s.storage_bytes);
  F(&s, 3)[0] = 1;
  mul(&s, F(&s, 0), F(&s, 0), F(&s, 3));
  tc_mp_reduce(F(&s, 0), F(&s, 0), 0, F(&s, EC_N), s.words, s.w->reduced);
  import_value(&s, F(&s, 1), signature);
  if (tc_mp_equal(F(&s, 0), F(&s, 1), s.words))
    status = TC_EC_OK;
done:
  TC_secure_zero(workspace, sizeof *workspace);
  return status;
}

#endif

#if TC_EC_VERIFY_MASK
TC_EC_result TC_ECDSA_verify_digest(TC_EC_curve curve, TC_bytes public_key, TC_bytes digest,
                                    TC_bytes signature, TC_ECDSA_workspace* workspace,
                                    TC_work_budget* work)
{
  const size_t bytes = operation_bytes(curve, TC_EC_VERIFY_MASK);
  if (!workspace || !work || !public_key.data || !digest.data || !digest.length || !signature.data)
    return TC_EC_ARGUMENT;
  const TC_bytes writes[] = {{(const uint8_t*)workspace, sizeof *workspace},
                             {(const uint8_t*)work, sizeof *work}};
  const TC_bytes inputs[] = {public_key, digest, signature};
  if (!tc_internal_writes_disjoint(writes, 2, NULL, 0))
    return TC_EC_ARGUMENT;
  for (size_t i = 0; i < 3; ++i)
    for (size_t j = 0; j < 2; ++j)
      if (!tc_internal_ranges_disjoint(inputs[i].data, inputs[i].length, writes[j].data,
                                       writes[j].length))
        return TC_EC_ARGUMENT;
  if (!bytes)
    return TC_EC_UNSUPPORTED;
  if (public_key.length != 1 + 2 * bytes || signature.length != 2 * bytes)
    return TC_EC_INVALID;
  TC_EC_result status = charge(curve, TC_EC_OPERATION_VERIFY, work);
  if (status != TC_EC_OK)
    return status;
  return verify(curve, bytes, public_key.data, digest.data, digest.length, signature.data,
                workspace);
}

#endif

#if TC_EC_SIGN_MASK
#if defined(TC_TEST_ECDSA_FAULT)
/* Test seam: corrupts a signature between signing and self-verification. */
void (*tc_test_ecdsa_fault)(uint8_t* signature, size_t length);
#endif

#if TC_EC_SIGN_RFC6979_SUPPORTED && TC_HMAC_CORE_ENABLED
/* RFC 6979 section 3.2 HMAC_DRBG state: K and V, one digest each. */
typedef struct {
  const tc_hash_algorithm_info* hash;
  size_t digest_length;
  TC_HMAC_context hmac;
  uint8_t key[TC_HASH_CORE_MAX_DIGEST];
  uint8_t value[TC_HASH_CORE_MAX_DIGEST];
  uint8_t generated;
} tc_rfc6979;

/* Write HMAC_K(parts) into output, which may alias K or V. */
static TC_status tc_rfc6979_hmac(tc_rfc6979* state, const TC_bytes* parts, size_t count,
                                 uint8_t* output)
{
  return tc_hmac_core_parts(state->hash, &state->hmac, state->key, state->digest_length, parts,
                            count, output);
}

/* V = HMAC_K(V). */
static TC_status tc_rfc6979_next(tc_rfc6979* state)
{
  return tc_rfc6979_hmac(state, &(TC_bytes){state->value, state->digest_length}, 1, state->value);
}

/* Steps d through g of RFC 6979 section 3.2, or the retry update in step h.3
 * when private_key is empty: K = HMAC_K(V || separator || x || h1), then
 * V = HMAC_K(V). */
static TC_status tc_rfc6979_reseed(tc_rfc6979* state, uint8_t separator, TC_bytes private_key,
                                   TC_bytes reduced_digest)
{
  const TC_bytes parts[] = {
      {state->value, state->digest_length}, {&separator, 1}, private_key, reduced_digest};
  TC_status status = tc_rfc6979_hmac(state, parts, private_key.data ? 4 : 2, state->key);
  if (status == TC_OK)
    status = tc_rfc6979_next(state);
  return status;
}

static TC_status tc_rfc6979_fill(void* context, uint8_t* output, size_t length)
{
  tc_rfc6979* state = (tc_rfc6979*)context;
  if (state->generated &&
      tc_rfc6979_reseed(state, 0, (TC_bytes){NULL, 0}, (TC_bytes){NULL, 0}) != TC_OK)
    return TC_ERROR;
  for (size_t written = 0; written < length;) {
    if (tc_rfc6979_next(state) != TC_OK)
      return TC_ERROR;
    const size_t take =
        length - written < state->digest_length ? length - written : state->digest_length;
    memcpy(output + written, state->value, take);
    written += take;
  }
#if TC_EC_SIGN_RFC6979_SUPPORTED & TC_EC_CURVE_P521_BIT
  if (length == P521_BYTES) {
    /* bits2int keeps the leading 521 bits of the generated stream. */
    uint8_t carry = 0;
    for (size_t i = 0; i < length; ++i) {
      const uint8_t octet = output[i];
      output[i] = (uint8_t)((octet >> 7) | carry);
      carry = (uint8_t)(octet << 1);
    }
  }
#endif
  state->generated = 1;
  return TC_OK;
}

/* RFC 6979 section 2.3.4 bits2octets(h1): the FIPS 186-5 digest scalar from
 * digest_scalar, written big-endian into all TC_EC_MAX_BYTES of output so
 * the octets are its last bytes. workspace is scratch and is wiped. */
static void tc_rfc6979_digest_octets(TC_EC_curve curve, TC_bytes digest,
                                     uint8_t output[TC_EC_MAX_BYTES], TC_ECDSA_workspace* workspace)
{
  ec_state s;
  initialize(&s, &workspace->ec, curve);
  memset(workspace->scalars[1], 0, sizeof workspace->scalars[1]);
  digest_scalar(&s, workspace->scalars[1], digest.data, digest.length);
  tc_mp_to_be(output, workspace->scalars[1], TC_EC_MAX_BYTES);
  TC_secure_zero(workspace, sizeof *workspace);
}

/* Steps b through g of RFC 6979 section 3.2. The caller checked that hash
 * produces digest.length bytes. */
static TC_status tc_rfc6979_init(tc_rfc6979* state, const tc_hash_algorithm_info* hash,
                                 TC_EC_curve curve, TC_bytes private_key, TC_bytes digest,
                                 size_t bytes, TC_ECDSA_workspace* workspace)
{
  memset(state, 0, sizeof *state);
  state->hash = hash;
  state->digest_length = digest.length;
  memset(state->value, 1, state->digest_length);
  uint8_t reduced[TC_EC_MAX_BYTES];
  if (bytes > sizeof reduced)
    return TC_ERROR;
  tc_rfc6979_digest_octets(curve, digest, reduced, workspace);
  const TC_bytes octets = {reduced + sizeof reduced - bytes, bytes};
  TC_status status = tc_rfc6979_reseed(state, 0, private_key, octets);
  if (status == TC_OK)
    status = tc_rfc6979_reseed(state, 1, private_key, octets);
  TC_secure_zero(reduced, sizeof reduced);
  return status;
}
#endif

/* Storage rules shared by both signing entry points: every span present,
 * and the inputs, signature, workspace and caller control/work state disjoint. */
static int sign_storage_valid(TC_bytes private_key, TC_bytes public_key, TC_bytes digest,
                              TC_buffer signature, const TC_ECDSA_workspace* workspace,
                              TC_bytes extra_write, TC_bytes extra_input)
{
  const TC_bytes spans[] = {private_key,
                            digest,
                            {signature.data, signature.capacity},
                            {(const uint8_t*)workspace, sizeof *workspace},
                            extra_write};
  const TC_bytes inputs[] = {public_key, extra_input};
  return workspace && private_key.data && public_key.data && digest.data && digest.length &&
         signature.data && tc_internal_writes_disjoint(spans, 5, inputs, 2);
}

/* Size, key length and first-attempt budget checks shared by both signing
 * entry points. They run before any workspace write, so a rejected call
 * leaves the caller's storage unchanged. */
static TC_EC_result sign_preflight(TC_EC_curve curve, size_t bytes, TC_bytes private_key,
                                   TC_bytes public_key, TC_buffer signature, size_t attempts,
                                   uint32_t work_remaining)
{
  /* Reject unsupported sizes before using fixed-size temporary buffers. */
  if (!bytes || bytes > TC_EC_MAX_BYTES)
    return TC_EC_UNSUPPORTED;
  if (private_key.length != bytes || public_key.length != 1 + 2 * bytes)
    return TC_EC_INVALID;
  if (signature.capacity < 2 * bytes || !attempts ||
      work_remaining < TC_EC_operation_work(curve, TC_EC_OPERATION_SIGN))
    return TC_EC_LIMIT;
  return TC_EC_OK;
}

static TC_EC_result sign_with_entropy(TC_EC_curve curve, unsigned mask, TC_bytes private_key,
                                      TC_bytes public_key, TC_bytes digest, TC_buffer signature,
                                      TC_ECDSA_workspace* workspace, TC_EC_execution* execution);

#if TC_EC_SIGN_RFC6979_SUPPORTED && TC_HMAC_CORE_ENABLED
static int rfc6979_hash_allowed(TC_EC_curve curve, TC_hash_algorithm hash)
{
  const ec_curve_info* info = curve_info(curve);
  if (!info)
    return 0;
  const unsigned bit = info->bit;
  switch (hash) {
#if TC_ENABLE_SHA1
  case TC_HASH_SHA1:
    return (bit & TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA1_CURVES)) != 0;
#endif
#if TC_ENABLE_SHA224
  case TC_HASH_SHA224:
    return (bit & TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA224_CURVES)) != 0;
#endif
#if TC_ENABLE_SHA256
  case TC_HASH_SHA256:
    return (bit & TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA256_CURVES)) != 0;
#endif
#if TC_ENABLE_SHA384
  case TC_HASH_SHA384:
    return (bit & TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA384_CURVES)) != 0;
#endif
#if TC_ENABLE_SHA512
  case TC_HASH_SHA512:
    return (bit & TC_EC_CURVE_SELECTION(TC_EC_RFC6979_SHA512_CURVES)) != 0;
#endif
  default:
    return 0;
  }
}
#endif

#if TC_EC_SIGN_RFC6979_MASK
TC_EC_result TC_ECDSA_sign_digest(TC_EC_curve curve, const TC_ECDSA_sign_options* options,
                                  TC_bytes private_key, TC_bytes public_key, TC_bytes digest,
                                  TC_buffer signature, TC_ECDSA_workspace* workspace,
                                  TC_work_budget* work)
{
  /* Check storage before RFC 6979 reads the key and digest. */
  if (!options || !work ||
      !sign_storage_valid(private_key, public_key, digest, signature, workspace,
                          (TC_bytes){(const uint8_t*)work, sizeof *work},
                          (TC_bytes){(const uint8_t*)options, sizeof *options}))
    return TC_EC_ARGUMENT;
  const size_t bytes = operation_bytes(curve, TC_EC_SIGN_RFC6979_SUPPORTED);
  if (!bytes)
    return TC_EC_UNSUPPORTED;
#if TC_HMAC_CORE_ENABLED
  if (!rfc6979_hash_allowed(curve, options->hash))
    return TC_EC_UNSUPPORTED;
  const tc_hash_algorithm_info* hash = tc_hash_core_lookup(options->hash);
  if (!hash)
    return TC_EC_UNSUPPORTED;
  if (tc_hash_core_digest_bytes(hash) != digest.length)
    return TC_EC_ARGUMENT;
  const TC_EC_result preflight = sign_preflight(curve, bytes, private_key, public_key, signature,
                                                options->candidate_attempts, work->remaining);
  if (preflight != TC_EC_OK)
    return preflight;
  tc_rfc6979 state;
  if (tc_rfc6979_init(&state, hash, curve, private_key, digest, bytes, workspace) != TC_OK) {
    TC_secure_zero(&state, sizeof state);
    return TC_EC_ERROR;
  }
  TC_EC_execution execution = {{tc_rfc6979_fill, &state}, options->candidate_attempts, *work};
  const TC_EC_result result =
      sign_with_entropy(curve, TC_EC_SIGN_RFC6979_MASK, private_key, public_key, digest, signature,
                        workspace, &execution);
  *work = execution.work;
  TC_secure_zero(&state, sizeof state);
  return result;
#else
  (void)private_key;
  (void)public_key;
  (void)digest;
  (void)signature;
  (void)workspace;
  return TC_EC_UNSUPPORTED;
#endif
}

#endif

static TC_EC_result sign_with_entropy(TC_EC_curve curve, unsigned mask, TC_bytes private_key,
                                      TC_bytes public_key, TC_bytes digest, TC_buffer signature,
                                      TC_ECDSA_workspace* workspace, TC_EC_execution* execution)
{
  ec_state s;
  const size_t bytes = operation_bytes(curve, mask);
  uint8_t nonce[TC_EC_MAX_BYTES];
  uint8_t candidate[2 * TC_EC_MAX_BYTES];
  if (!execution || !execution->random.fill ||
      !sign_storage_valid(private_key, public_key, digest, signature, workspace,
                          (TC_bytes){(const uint8_t*)execution, sizeof *execution},
                          (TC_bytes){NULL, 0}))
    return TC_EC_ARGUMENT;
  TC_EC_result status = sign_preflight(curve, bytes, private_key, public_key, signature,
                                       execution->random_attempts, execution->work.remaining);
  if (status != TC_EC_OK)
    return status;
  status = TC_EC_LIMIT;
  initialize(&s, &workspace->ec, curve);
  import_value(&s, workspace->scalars[0], private_key.data);
  int private_key_is_valid = scalar_valid(&s, workspace->scalars[0]);
  TC_TEST_DECLASSIFY(private_key_is_valid);
  if (!private_key_is_valid) {
    status = TC_EC_INVALID;
    goto done;
  }
  digest_scalar(&s, workspace->scalars[1], digest.data, digest.length);

  for (size_t attempt = 0; attempt < execution->random_attempts; ++attempt) {
    status = charge(curve, TC_EC_OPERATION_SIGN, &execution->work);
    if (status != TC_EC_OK)
      goto done;
    status = TC_EC_LIMIT;
    initialize(&s, &workspace->ec, curve);
    if (execution->random.fill(execution->random.context, nonce, bytes) != TC_OK) {
      status = TC_EC_ERROR;
      goto done;
    }
#if TC_EC_SIGN_MASK & TC_EC_CURVE_P521_BIT
    mask_random_scalar(curve, nonce);
#endif
    import_value(&s, F(&s, EC_SCALAR), nonce);
    /* The work budget reports the number of attempts. Keep the candidate
     * private while allowing the harness to observe retry and fault verdicts. */
    int candidate_is_valid = scalar_valid(&s, F(&s, EC_SCALAR));
    TC_TEST_DECLASSIFY(candidate_is_valid);
    if (!candidate_is_valid)
      continue;
    copy(&s, workspace->point[2], F(&s, EC_SCALAR));
    prepare_generator(&s);
    multiply_point(&s);
    word point_at_infinity = tc_mp_zero_mask(F(&s, 2), s.words);
    TC_TEST_DECLASSIFY(point_at_infinity);
    if (point_at_infinity)
      continue;
    point_to_affine(&s);
    memset(F(&s, 3), 0, s.storage_bytes);
    F(&s, 3)[0] = 1;
    mul(&s, F(&s, 0), F(&s, 0), F(&s, 3));
    tc_mp_reduce(workspace->point[0], F(&s, 0), 0, F(&s, EC_N), s.words, s.w->reduced);
    word r_is_zero = tc_mp_zero_mask(workspace->point[0], s.words);
    TC_TEST_DECLASSIFY(r_is_zero);
    if (r_is_zero)
      continue;

    initialize(&s, &workspace->ec, curve);
    copy(&s, F(&s, 0), F(&s, EC_SCALAR));
    memset(F(&s, 1), 0, s.storage_bytes);
    F(&s, 1)[0] = 1;
    order_mul(&s, F(&s, 2), F(&s, 1), F(&s, 0));
    order_mul(&s, F(&s, 3), workspace->point[0], F(&s, 0));
    order_mul(&s, F(&s, 4), workspace->scalars[0], F(&s, 0));
    order_mul(&s, F(&s, 5), F(&s, 3), F(&s, 4));
    order_mul(&s, F(&s, 6), workspace->scalars[1], F(&s, 0));
    tc_mp_add_mod(F(&s, 7), F(&s, 5), F(&s, 6), F(&s, EC_N), s.words, s.w->reduced);
    order_mul(&s, F(&s, 8), workspace->point[2], F(&s, 0));
    invert_prime(&s, F(&s, 9), F(&s, 8), F(&s, 2), F(&s, EC_N), s.order_factor);
    order_mul(&s, F(&s, 10), F(&s, 7), F(&s, 9));
    order_mul(&s, F(&s, 11), F(&s, 10), F(&s, 1));
    word s_is_zero = tc_mp_zero_mask(F(&s, 11), s.words);
    TC_TEST_DECLASSIFY(s_is_zero);
    if (s_is_zero)
      continue;
    tc_mp_to_be(candidate, workspace->point[0], bytes);
    tc_mp_to_be(candidate + bytes, F(&s, 11), bytes);
#if defined(TC_TEST_ECDSA_FAULT)
    if (tc_test_ecdsa_fault)
      tc_test_ecdsa_fault(candidate, 2 * bytes);
#endif
#if TC_ECDSA_SIGN_VERIFY
    /* Verification may use public-data arithmetic on the signature. */
    TC_TEST_DECLASSIFY(candidate);
    /* Release only a signature that verifies under the caller's public key. */
    if (verify(curve, bytes, public_key.data, digest.data, digest.length, candidate, workspace) !=
        TC_EC_OK) {
      status = TC_EC_ERROR;
      goto done;
    }
#endif
    memcpy(signature.data, candidate, 2 * bytes);
    status = TC_EC_OK;
    break;
  }
done:
  TC_secure_zero(nonce, sizeof nonce);
  TC_secure_zero(candidate, sizeof candidate);
  TC_secure_zero(workspace, sizeof *workspace);
  return status;
}
#if TC_EC_SIGN_RANDOM_MASK
TC_EC_result TC_ECDSA_sign_digest_external_random(TC_EC_curve curve, TC_bytes private_key,
                                                  TC_bytes public_key, TC_bytes digest,
                                                  TC_buffer signature,
                                                  TC_ECDSA_workspace* workspace,
                                                  TC_EC_execution* execution)
{
  return sign_with_entropy(curve, TC_EC_SIGN_RANDOM_MASK, private_key, public_key, digest,
                           signature, workspace, execution);
}
#endif
#endif
#endif
