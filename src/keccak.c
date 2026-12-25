/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Keccak-f[1600] and its sponge (FIPS 202). Contracts: keccak_internal.h. */
#include "keccak_internal.h"

#if TC_NEEDS_KECCAK
#include <string.h>

#if TC_KMAC_KECCAK_MODE == TC_KMAC_KECCAK_MODE_TABLE
#if defined(__AVR__) && TC_AVR_PROGMEM
#include <avr/pgmspace.h>
#define TC_KECCAK_STORAGE PROGMEM
#define TC_KECCAK_BYTE(p) pgm_read_byte(p)
#define TC_KECCAK_LANE(out, p) memcpy_P(&(out), (p), sizeof(out))
#else
#define TC_KECCAK_STORAGE
#define TC_KECCAK_BYTE(p) (*(p))
#define TC_KECCAK_LANE(out, p) memcpy(&(out), (p), sizeof(out))
#endif

/* Round constants, then the rotation offset and the destination lane of each
 * step in the rho and pi walk from lane 1. */
static const uint64_t tc_keccak_round_constants[24] TC_KECCAK_STORAGE = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082), UINT64_C(0x800000000000808a),
    UINT64_C(0x8000000080008000), UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009), UINT64_C(0x000000000000008a),
    UINT64_C(0x0000000000000088), UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
    UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b), UINT64_C(0x8000000000008089),
    UINT64_C(0x8000000000008003), UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
    UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a), UINT64_C(0x8000000080008081),
    UINT64_C(0x8000000000008080), UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)};
static const uint8_t tc_keccak_rho[24] TC_KECCAK_STORAGE = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const uint8_t tc_keccak_pi[24] TC_KECCAK_STORAGE = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
#endif

static uint64_t tc_keccak_rotate(uint64_t value, unsigned shift)
{
  return shift ? (value << shift) | (value >> (64u - shift)) : value;
}

/* FIPS 202 section 3.2 step mappings, Algorithms 1 to 6. Rearrange lanes in place to save 200 bytes of stack. The compact mode
 * generates the round constants with an LFSR and the rho and pi offsets from
 * their recurrences, so AVR builds need no table in RAM. The table mode
 * reads all three from read-only storage. */
void tc_keccak_permute(uint64_t* a)
{
  uint64_t c[5], t, d;
  unsigned round, x, y, i, j;
#if TC_KMAC_KECCAK_MODE == TC_KMAC_KECCAK_MODE_COMPACT
  uint8_t lfsr = 1;
#endif
  for (round = 0; round < 24; ++round) {
    for (x = 0; x < 5; ++x)
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (x = 0; x < 5; ++x) {
      d = c[(x + 4) % 5] ^ tc_keccak_rotate(c[(x + 1) % 5], 1);
      for (y = 0; y < 25; y += 5)
        a[y + x] ^= d;
    }
    t = a[1];
#if TC_KMAC_KECCAK_MODE == TC_KMAC_KECCAK_MODE_TABLE
    for (i = 0; i < 24; ++i) {
      j = TC_KECCAK_BYTE(tc_keccak_pi + i);
      d = a[j];
      a[j] = tc_keccak_rotate(t, TC_KECCAK_BYTE(tc_keccak_rho + i));
      t = d;
    }
#else
    x = 1;
    y = 0;
    {
      unsigned rot = 0;
      for (i = 0; i < 24; ++i) {
        j = y;
        y = (2 * x + 3 * y) % 5;
        x = j;
        rot = (rot + i + 1) & 63u;
        d = a[x + 5 * y];
        a[x + 5 * y] = tc_keccak_rotate(t, rot);
        t = d;
      }
    }
#endif
    for (y = 0; y < 25; y += 5) {
      for (x = 0; x < 5; ++x)
        c[x] = a[y + x];
      for (x = 0; x < 5; ++x)
        a[y + x] = c[x] ^ ((~c[(x + 1) % 5]) & c[(x + 2) % 5]);
    }
#if TC_KMAC_KECCAK_MODE == TC_KMAC_KECCAK_MODE_TABLE
    TC_KECCAK_LANE(d, tc_keccak_round_constants + round);
    a[0] ^= d;
#else
    for (j = 0; j < 7; ++j) {
      if (lfsr & 1u)
        a[0] ^= UINT64_C(1) << ((1u << j) - 1u);
      lfsr = (uint8_t)(((unsigned)lfsr << 1) ^ ((lfsr & 0x80u) ? 0x71u : 0u));
    }
#endif
  }
  TC_secure_zero(c, sizeof(c));
}

void tc_keccak_init(tc_keccak* ctx, uint8_t rate_bytes)
{
  memset(ctx, 0, sizeof(*ctx));
  ctx->rate = rate_bytes;
}

/* FIPS 202 Algorithm 8 step 6, one byte at a time. */
void tc_keccak_state_absorb(uint64_t* state, uint8_t rate, uint8_t* position, const uint8_t* data,
                            size_t length)
{
  while (length--) {
    const unsigned p = *position;
    state[p / 8] ^= (uint64_t)*data++ << (8 * (p % 8));
    if (++*position == rate) {
      tc_keccak_permute(state);
      *position = 0;
    }
  }
}

/* FIPS 202 sections 5.1 and B.2: the last block byte takes the final 1 of
 * pad10*1, which may share a byte with the domain byte. */
void tc_keccak_state_finish(uint64_t* state, uint8_t rate, uint8_t* position, uint8_t domain)
{
  state[*position / 8] ^= (uint64_t)domain << (8 * (*position % 8));
  state[(rate - 1) / 8] ^= UINT64_C(0x80) << (8 * ((rate - 1) % 8));
  tc_keccak_permute(state);
  *position = 0;
}

/* FIPS 202 Algorithm 8 steps 7 to 10. */
void tc_keccak_state_squeeze(uint64_t* state, uint8_t rate, uint8_t* position, uint8_t* out,
                             size_t length)
{
  while (length--) {
    if (*position == rate) {
      tc_keccak_permute(state);
      *position = 0;
    }
    *out++ = (uint8_t)(state[*position / 8] >> (8 * (*position % 8)));
    ++*position;
  }
}

void tc_keccak_absorb(tc_keccak* ctx, const uint8_t* data, size_t length)
{
  tc_keccak_state_absorb(ctx->state, ctx->rate, &ctx->position, data, length);
}

void tc_keccak_finish(tc_keccak* ctx, uint8_t domain)
{
  tc_keccak_state_finish(ctx->state, ctx->rate, &ctx->position, domain);
}

void tc_keccak_squeeze(tc_keccak* ctx, uint8_t* out, size_t length)
{
  tc_keccak_state_squeeze(ctx->state, ctx->rate, &ctx->position, out, length);
}
#endif
