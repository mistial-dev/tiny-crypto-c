/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/kmac.h>

#if TC_ENABLE_KMAC256
#include "keccak_internal.h"
#include "kmac_internal.h"
#include <string.h>

#define TC_KMAC_RATE TC_KECCAK_SHAKE256_RATE

static void tc_kmac_absorb(struct TC_KMAC256_ctx* ctx, const uint8_t* data, size_t len)
{
  tc_keccak_state_absorb(ctx->state, TC_KMAC_RATE, &ctx->position, data, len);
}

static void tc_kmac_byte(struct TC_KMAC256_ctx* ctx, uint8_t byte)
{
  tc_kmac_absorb(ctx, &byte, 1);
}

static void tc_kmac_encode(struct TC_KMAC256_ctx* ctx, uint64_t value, int right)
{
  uint64_t v = value;
  unsigned n = 1, i;
  while ((v >>= 8) != 0)
    ++n;
  if (!right)
    tc_kmac_byte(ctx, (uint8_t)n);
  for (i = n; i != 0; --i)
    tc_kmac_byte(ctx, (uint8_t)(value >> (8 * (i - 1))));
  if (right)
    tc_kmac_byte(ctx, (uint8_t)n);
}

static void tc_kmac_pad(struct TC_KMAC256_ctx* ctx)
{
  if (ctx->position) {
    tc_keccak_permute(ctx->state);
    ctx->position = 0;
  }
}

static void tc_kmac_clear(struct TC_KMAC256_ctx* ctx)
{
  if (ctx)
    TC_secure_zero(ctx, sizeof(*ctx));
}

static TC_status tc_kmac_init(struct TC_KMAC256_ctx* ctx, TC_bytes key, TC_bytes custom)
{
  if (!ctx || tc_internal_init_input_inside(ctx, sizeof(*ctx), key.data, key.length) ||
      tc_internal_init_input_inside(ctx, sizeof(*ctx), custom.data, custom.length))
    return TC_ERROR;
  if (!tc_kmac_span(key.data, key.length) || !tc_kmac_span(custom.data, custom.length)) {
    tc_kmac_clear(ctx);
    return TC_ERROR;
  }
  memset(ctx, 0, sizeof(*ctx));
  /* SP 800-185 section 4.3: newX = bytepad(encode_string(K), 136) || X,
   * absorbed by cSHAKE256 with N = "KMAC" and S = custom. The cSHAKE prefix
   * is bytepad(encode_string(N) || encode_string(S), 136) (section 3.3). */
  tc_kmac_encode(ctx, TC_KMAC_RATE, 0);
  tc_kmac_encode(ctx, 32, 0);
  tc_kmac_byte(ctx, 'K');
  tc_kmac_byte(ctx, 'M');
  tc_kmac_byte(ctx, 'A');
  tc_kmac_byte(ctx, 'C');
  tc_kmac_encode(ctx, (uint64_t)custom.length * 8, 0);
  tc_kmac_absorb(ctx, custom.data, custom.length);
  tc_kmac_pad(ctx);
  tc_kmac_encode(ctx, TC_KMAC_RATE, 0);
  tc_kmac_encode(ctx, (uint64_t)key.length * 8, 0);
  tc_kmac_absorb(ctx, key.data, key.length);
  tc_kmac_pad(ctx);
  ctx->active = 1;
  return TC_OK;
}

#if TC_KMAC256_CAN_GENERATE
/* One-shot generation reuses these routines. Give them file scope when
 * streaming is disabled. */
#if TC_KMAC256_CAN_GENERATE_STREAM
#define TC_KMAC_STREAM_SCOPE
#else
#define TC_KMAC_STREAM_SCOPE static
#endif
TC_KMAC_STREAM_SCOPE TC_status TC_KMAC256_init(struct TC_KMAC256_ctx* ctx, TC_bytes key,
                                               TC_bytes custom)
{
  return tc_kmac_init(ctx, key, custom);
}

static int tc_kmac_live(const struct TC_KMAC256_ctx* ctx)
{
  return ctx->active == 1 && ctx->position < TC_KMAC_RATE;
}
#endif

/* Absorb X || right_encode(L) with the cSHAKE domain suffix and pad10*1
 * (SP 800-185 section 4.3), then permute. position becomes the squeeze
 * offset. */
static void tc_kmac_finish_absorb(struct TC_KMAC256_ctx* ctx, size_t output_length)
{
  tc_kmac_encode(ctx, (uint64_t)output_length * 8, 1);
  tc_keccak_state_finish(ctx->state, TC_KMAC_RATE, &ctx->position, 0x04);
}

/* Squeeze the next length output bytes after tc_kmac_finish_absorb. */
static void tc_kmac_squeeze(struct TC_KMAC256_ctx* ctx, uint8_t* out, size_t length)
{
  tc_keccak_state_squeeze(ctx->state, TC_KMAC_RATE, &ctx->position, out, length);
}

#if TC_KMAC256_CAN_GENERATE
TC_KMAC_STREAM_SCOPE TC_status TC_KMAC256_update(struct TC_KMAC256_ctx* ctx, TC_bytes data)
{
  if (!ctx || !tc_kmac_live(ctx) || !tc_internal_span_valid(data.data, data.length) ||
      !tc_internal_ranges_disjoint(ctx, sizeof(*ctx), data.data, data.length))
    return TC_ERROR;
  tc_kmac_absorb(ctx, data.data, data.length);
  return TC_OK;
}

static int tc_kmac_output(TC_buffer out)
{
  return out.data != NULL && out.capacity != 0 && tc_kmac_length(out.capacity);
}

static TC_status tc_kmac_final(struct TC_KMAC256_ctx* ctx, TC_buffer out, int short_tag)
{
  if (!ctx || !tc_kmac_output(out) || !tc_kmac_tag_length_allowed(out.capacity, short_tag) ||
      !tc_kmac_live(ctx) || !tc_internal_ranges_disjoint(ctx, sizeof(*ctx), out.data, out.capacity))
    return TC_ERROR;
  tc_kmac_finish_absorb(ctx, out.capacity);
  tc_kmac_squeeze(ctx, out.data, out.capacity);
  tc_kmac_clear(ctx);
  return TC_OK;
}

#if TC_KMAC256_CAN_GENERATE_STREAM
TC_status TC_KMAC256_final(struct TC_KMAC256_ctx* ctx, TC_buffer out)
{
  return tc_kmac_final(ctx, out, 0);
}

TC_status TC_KMAC256_final_short_tag(struct TC_KMAC256_ctx* ctx, TC_buffer out)
{
  return tc_kmac_final(ctx, out, 1);
}

#endif

TC_KMAC_STREAM_SCOPE void TC_KMAC256_ctx_clear(struct TC_KMAC256_ctx* ctx)
{
  tc_kmac_clear(ctx);
}
#undef TC_KMAC_STREAM_SCOPE

#if TC_KMAC256_CAN_GENERATE_ONESHOT
static TC_status tc_kmac_digest(TC_bytes key, TC_bytes data, TC_bytes custom, TC_buffer out,
                                int short_tag)
{
  struct TC_KMAC256_ctx ctx;
  TC_status status;
  if (!tc_kmac_span(key.data, key.length) || !tc_internal_span_valid(data.data, data.length) ||
      !tc_kmac_span(custom.data, custom.length) || !tc_kmac_output(out) ||
      !tc_kmac_tag_length_allowed(out.capacity, short_tag))
    return TC_ERROR;
  /* The local context holds the keyed sponge. It is wiped on every path. */
  status = TC_KMAC256_init(&ctx, key, custom);
  if (status == TC_OK)
    status = TC_KMAC256_update(&ctx, data);
  if (status == TC_OK)
    status = tc_kmac_final(&ctx, out, short_tag);
  TC_KMAC256_ctx_clear(&ctx);
  return status;
}

TC_status TC_KMAC256_digest(TC_bytes key, TC_bytes data, TC_bytes custom, TC_buffer out)
{
  return tc_kmac_digest(key, data, custom, out, 0);
}

TC_status TC_KMAC256_digest_short_tag(TC_bytes key, TC_bytes data, TC_bytes custom, TC_buffer out)
{
  return tc_kmac_digest(key, data, custom, out, 1);
}
#endif
#endif /* TC_KMAC256_CAN_GENERATE */

#if TC_KMAC256_CAN_VERIFY
static TC_status tc_kmac_verify(TC_bytes key, TC_bytes data, TC_bytes custom, TC_bytes tag,
                                int short_tag)
{
  struct TC_KMAC256_ctx ctx;
  uint8_t chunk[32];
  size_t offset, length;
  TC_status status;
  volatile unsigned different = 0;

  if (!tc_kmac_span(tag.data, tag.length) || !tc_kmac_tag_length_allowed(tag.length, short_tag) ||
      !tc_internal_span_valid(data.data, data.length))
    return TC_ERROR;
  status = tc_kmac_init(&ctx, key, custom);
  if (status != TC_OK) {
    tc_kmac_clear(&ctx);
    return status;
  }
  tc_kmac_absorb(&ctx, data.data, data.length);
  /* Tags may be longer than any stack buffer. Squeeze in fixed chunks and
   * compare every chunk with TC_ct_equal. The scan length depends only on the
   * public tag length. */
  tc_kmac_finish_absorb(&ctx, tag.length);
  for (offset = 0; offset < tag.length; offset += length) {
    length = tag.length - offset < sizeof chunk ? tag.length - offset : sizeof chunk;
    tc_kmac_squeeze(&ctx, chunk, length);
    different |= (unsigned)(TC_ct_equal((TC_bytes){chunk, length},
                                        (TC_bytes){tag.data + offset, length}) != TC_OK);
  }
  TC_secure_zero(chunk, sizeof chunk);
  tc_kmac_clear(&ctx);
  return different == 0 ? TC_OK : TC_MISMATCH;
}

TC_status TC_KMAC256_verify(TC_bytes key, TC_bytes data, TC_bytes custom, TC_bytes tag)
{
  return tc_kmac_verify(key, data, custom, tag, 0);
}

TC_status TC_KMAC256_verify_short_tag(TC_bytes key, TC_bytes data, TC_bytes custom, TC_bytes tag)
{
  return tc_kmac_verify(key, data, custom, tag, 1);
}
#endif
#endif
