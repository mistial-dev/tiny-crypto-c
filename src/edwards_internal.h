/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* The EdDSA verification shared by ed25519.c and ed448.c. Each curve supplies
 * a descriptor of its constants and a function that computes the hash. The
 * accepted signatures are those listed in eddsa_internal.h. */
#ifndef TC_EDWARDS_INTERNAL_H_
#define TC_EDWARDS_INTERNAL_H_

#include "eddsa_internal.h"

#if TC_ENABLE_ED25519 || TC_ENABLE_ED448

#if defined(__AVR__) && TC_AVR_PROGMEM
#include <avr/pgmspace.h>
#define TC_EDWARDS_STORAGE PROGMEM
#else
#define TC_EDWARDS_STORAGE
#endif

/* a x^2 + y^2 = 1 + d x^2 y^2 (FIPS 186-5 section 7, SP 800-186 section 3).
 * The byte constants are little-endian and live in TC_EDWARDS_STORAGE. */
typedef struct {
  const uint8_t* order;       /* L, field_bytes */
  const uint8_t* d;           /* |d|, d_bytes */
  const uint8_t* base;        /* encoding of B, encoded_bytes */
  const uint8_t* sqrt_m1;     /* sqrt(-1), field_bytes. NULL when p = 3 mod 4 */
  void (*prime)(void* limbs); /* write p as limbs of TC_EC_WORD_BITS */
  uint16_t work;              /* units charged per verification */
  uint8_t field_bytes;        /* bytes of a field element: 32 or 56 */
  uint8_t encoded_bytes;      /* bytes of a point or scalar: 32 or 57 */
  uint8_t d_bytes;
  uint8_t d_negative;  /* d is -|d| mod p */
  uint8_t a_minus_one; /* a is -1, otherwise 1 */
  uint8_t cofactor_doublings;
} tc_edwards_curve;

/* Borrowed inputs of one verification. context is empty for Ed25519. */
typedef struct {
  TC_bytes public_key;
  const TC_bytes* message;
  size_t message_parts;
  TC_bytes signature;
  TC_bytes context;
} tc_edwards_input;

/* Hash the curve's prefix, R, the public key and the message into the
 * 2 * encoded_bytes bytes of workspace->bytes (RFC 8032 sections 5.1.7 and
 * 5.2.7 step 2). Lengths are already checked. */
typedef TC_result (*tc_edwards_hash)(const tc_edwards_input* input, TC_EdDSA_workspace* workspace);

/* The body of tc_ed25519_verify and tc_ed448_verify, with their contract. */
TC_result tc_edwards_verify(const tc_edwards_curve* curve, tc_edwards_hash hash,
                            const tc_edwards_input* input, TC_EdDSA_workspace* workspace,
                            TC_work_budget* work);

#endif
#endif
