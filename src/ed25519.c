/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Ed25519 verification (RFC 8032 section 5.1, FIPS 186-5 section 7).
 * Contracts: eddsa_internal.h. */
#include "edwards_internal.h"

#if TC_ENABLE_ED25519
#include "hash_core_internal.h"
#include "curve25519_internal.h"

/* L = 2^252 + 27742317777372353535851937790883648493 (RFC 8032 section 5.1). */
static const uint8_t ed25519_order[32] TC_EDWARDS_STORAGE = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};
/* d = -121665/121666 mod p (RFC 8032 section 5.1). */
static const uint8_t ed25519_d[32] TC_EDWARDS_STORAGE = {
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52};
/* 2^((p-1)/4), a square root of -1 (RFC 8032 section 5.1.3 step 3). */
static const uint8_t ed25519_sqrt_m1[32] TC_EDWARDS_STORAGE = {
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b};
/* B has y = 4/5 and an even x (RFC 8032 section 5.1). */
static const uint8_t ed25519_base[32] TC_EDWARDS_STORAGE = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66};

/* The tc_edwards_curve prime writer. */
static void ed25519_prime(void* limbs)
{
  tc_curve25519_prime(limbs);
}

static const tc_edwards_curve ed25519_curve = {.order = ed25519_order,
                                               .d = ed25519_d,
                                               .base = ed25519_base,
                                               .sqrt_m1 = ed25519_sqrt_m1,
                                               .prime = ed25519_prime,
                                               .work = TC_ED25519_VERIFY_WORK,
                                               .field_bytes = 32,
                                               .encoded_bytes = 32,
                                               .d_bytes = 32,
                                               .d_negative = 0,
                                               .a_minus_one = 1,
                                               .cofactor_doublings = 3};

/* SHA-512(R || A || M) (RFC 8032 section 5.1.7 step 2). */
static TC_result ed25519_hash(const tc_edwards_input* input, TC_EdDSA_workspace* workspace)
{
  struct TC_SHA512_ctx* hash = &workspace->hash.sha512;
  const TC_bytes prefix[] = {{input->signature.data, 32}, input->public_key};
  TC_status status = tc_hash_core_init(&tc_sha512_info, hash);
  if (status == TC_OK)
    status = tc_hash_core_update_parts(&tc_sha512_info, hash, prefix, 2);
  if (status == TC_OK)
    status = tc_hash_core_update_parts(&tc_sha512_info, hash, input->message, input->message_parts);
  if (status == TC_OK)
    status = tc_hash_core_final(&tc_sha512_info, hash, workspace->bytes);
  return status == TC_OK ? TC_RESULT_OK : TC_RESULT_ERROR;
}

TC_result tc_ed25519_verify(TC_bytes public_key, const TC_bytes* message, size_t message_parts,
                            TC_bytes signature, TC_EdDSA_workspace* workspace, TC_work_budget* work)
{
  const tc_edwards_input input = {public_key, message, message_parts, signature, {NULL, 0}};
  return tc_edwards_verify(&ed25519_curve, ed25519_hash, &input, workspace, work);
}

#endif
