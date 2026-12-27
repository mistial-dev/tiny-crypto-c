/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Ed448 verification (RFC 8032 section 5.2, FIPS 186-5 section 7).
 * Contracts: eddsa_internal.h. */
#include "edwards_internal.h"

#if TC_ENABLE_ED448
#include "field_internal.h"

/* L = 2^446 - 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d
 * (RFC 8032 section 5.2). */
static const uint8_t ed448_order[56] TC_EDWARDS_STORAGE = {
    0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2,
    0x6c, 0x21, 0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f};
/* |d| for d = -39081 (RFC 8032 section 5.2). */
static const uint8_t ed448_d[2] TC_EDWARDS_STORAGE = {0xa9, 0x98};
/* The RFC 8032 section 5.2 base point in the section 5.2.2 encoding. */
static const uint8_t ed448_base[57] TC_EDWARDS_STORAGE = {
    0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd,
    0xfd, 0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a, 0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c,
    0x78, 0x87, 0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37,
    0x20, 0x76, 0x88, 0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69, 0x00};

/* p = 2^448 - 2^224 - 1 (RFC 7748 section 4.2): all ones except bit 224. */
static void ed448_prime(void* limbs)
{
  tc_mp_word* p = limbs;
  memset(p, 0xff, 56);
  p[224 / TC_MP_WORD_BITS] ^= (tc_mp_word)((tc_mp_word)1u << (224 % TC_MP_WORD_BITS));
}

static const tc_edwards_curve ed448_curve = {.order = ed448_order,
                                             .d = ed448_d,
                                             .base = ed448_base,
                                             .sqrt_m1 = NULL,
                                             .prime = ed448_prime,
                                             .work = TC_ED448_VERIFY_WORK,
                                             .field_bytes = 56,
                                             .encoded_bytes = 57,
                                             .d_bytes = 2,
                                             .d_negative = 1,
                                             .a_minus_one = 0,
                                             .cofactor_doublings = 2};

/* SHAKE256(dom4(0, context) || R || A || M, 114) (RFC 8032 sections 2 and
 * 5.2.7 step 2). */
static TC_result ed448_hash(const tc_edwards_input* input, TC_EdDSA_workspace* workspace)
{
  tc_keccak* hash = &workspace->hash.shake;
  const uint8_t prefix[10] = {'S', 'i', 'g', 'E', 'd',
                              '4', '4', '8', 0,   (uint8_t)input->context.length};
  tc_keccak_init(hash, TC_KECCAK_SHAKE256_RATE);
  tc_keccak_absorb(hash, prefix, sizeof prefix);
  tc_keccak_absorb(hash, input->context.data, input->context.length);
  tc_keccak_absorb(hash, input->signature.data, TC_ED448_SIGNATURE_BYTES / 2); /* R */
  tc_keccak_absorb(hash, input->public_key.data, input->public_key.length);
  for (size_t i = 0; i < input->message_parts; ++i)
    tc_keccak_absorb(hash, input->message[i].data, input->message[i].length);
  tc_keccak_finish(hash, TC_KECCAK_DOMAIN_SHAKE);
  tc_keccak_squeeze(hash, workspace->bytes, TC_EDDSA_DIGEST_BYTES);
  return TC_RESULT_OK;
}

TC_result tc_ed448_verify(TC_bytes public_key, const TC_bytes* message, size_t message_parts,
                          TC_bytes signature, TC_bytes context, TC_EdDSA_workspace* workspace,
                          TC_work_budget* work)
{
  if (context.length > TC_ED448_CONTEXT_BYTES)
    return TC_RESULT_ARGUMENT;
  const tc_edwards_input input = {public_key, message, message_parts, signature, context};
  return tc_edwards_verify(&ed448_curve, ed448_hash, &input, workspace, work);
}

#endif
