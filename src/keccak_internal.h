/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Keccak-f[1600] and the byte-oriented sponge over it (FIPS 202 sections 3
 * to 6). KMAC256, SHAKE, SHA-3, ML-DSA and Ed448 share this module.
 * Configuration: TC_NEEDS_KECCAK builds it. TC_KMAC_KECCAK_MODE selects the
 * round constant and rotation storage for every user of the permutation. */
#ifndef TC_KECCAK_INTERNAL_H_
#define TC_KECCAK_INTERNAL_H_

#include <tiny_crypto/common.h>

/* Nonzero when an enabled algorithm needs the permutation. Undefined feature
 * macros count as disabled. */
#ifndef TC_NEEDS_KECCAK
#if (defined(TC_ENABLE_KMAC256) && TC_ENABLE_KMAC256) ||                                           \
    (defined(TC_ENABLE_ML_DSA) && TC_ENABLE_ML_DSA) ||                                             \
    (defined(TC_ENABLE_ED448) && TC_ENABLE_ED448)
#define TC_NEEDS_KECCAK 1
#else
#define TC_NEEDS_KECCAK 0
#endif
#endif

#if TC_NEEDS_KECCAK
/* Sponge rates in bytes, 200 minus the capacity (FIPS 202 sections 6.1 and
 * 6.2). */
#define TC_KECCAK_SHAKE128_RATE 168u
#define TC_KECCAK_SHAKE256_RATE 136u
#define TC_KECCAK_SHA3_256_RATE 136u
#define TC_KECCAK_SHA3_512_RATE 72u

/* First padding byte: the domain suffix bits followed by the leading 1 of
 * pad10*1 (FIPS 202 section B.2). */
#define TC_KECCAK_DOMAIN_SHAKE 0x1fu
#define TC_KECCAK_DOMAIN_SHA3 0x06u

/* Sponge state. state is the lane array of FIPS 202 section 3.1.2, lane
 * (x, y) at index x + 5y, little-endian bytes within a lane. rate is the
 * block size in bytes. position is the next byte within the block, below
 * rate while absorbing and at most rate while squeezing. */
typedef struct {
  uint64_t state[25];
  uint8_t rate;
  uint8_t position;
} tc_keccak;

/* Apply Keccak-f[1600] (FIPS 202 section 3.3 with 24 rounds) to the 25 lanes
 * at state. */
void tc_keccak_permute(uint64_t* state);

/* The sponge steps over caller-held lanes and byte position, for contexts
 * with their own layout such as TC_KMAC256_ctx. rate and position follow the
 * rules of tc_keccak, which wraps these. */
/* XOR length bytes into the block, permuting each full one. */
void tc_keccak_state_absorb(uint64_t* state, uint8_t rate, uint8_t* position, const uint8_t* data,
                            size_t length);
/* Add the domain byte and pad10*1, permute and set *position to 0. */
void tc_keccak_state_finish(uint64_t* state, uint8_t rate, uint8_t* position, uint8_t domain);
/* Write the next length output bytes, permuting before each new block. */
void tc_keccak_state_squeeze(uint64_t* state, uint8_t rate, uint8_t* position, uint8_t* out,
                             size_t length);
/* Start an empty sponge. rate_bytes is one of the TC_KECCAK_*_RATE values,
 * 1..199. */
void tc_keccak_init(tc_keccak* ctx, uint8_t rate_bytes);
/* Absorb length bytes. Call only between init and finish. data may be NULL
 * when length is 0 and must not overlap ctx. */
void tc_keccak_absorb(tc_keccak* ctx, const uint8_t* data, size_t length);
/* Pad with domain and pad10*1 (FIPS 202 section 5.1) and permute. Call once,
 * then squeeze. */
void tc_keccak_finish(tc_keccak* ctx, uint8_t domain);
/* Write the next length output bytes (FIPS 202 section 4). Repeatable after
 * finish: consecutive calls continue one output stream. SHA-3 callers take
 * the digest length. out must not overlap ctx.
 * The sponge holds whatever was absorbed: callers that absorb secrets wipe
 * ctx with TC_secure_zero. */
void tc_keccak_squeeze(tc_keccak* ctx, uint8_t* out, size_t length);
#endif
#endif
