/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "support.h"
#include <string.h>

#if TC_ENABLE_AES
static const uint8_t key[TC_AES_KEYLEN] = {0};
static TC_status setup(size_t unused)
{
  struct TC_AES_key_ctx ctx;
  TC_status status = TC_AES_key_init(&ctx, (TC_bytes){key, TC_AES_KEYLEN});
  (void)unused;
  if (status == TC_OK)
    tc_benchmark_consume(ctx.round_key);
  TC_AES_key_ctx_clear(&ctx);
  return status;
}
#if TC_AES_ENABLE_CTR
static TC_status ctr(size_t length)
{
  static uint8_t buffer[16384];
  static const uint8_t iv[16] = {0};
  struct TC_AES_ctx ctx;
  TC_status status = TC_AES_init(&ctx, (TC_bytes){key, TC_AES_KEYLEN});
  if (status == TC_OK)
    status = TC_AES_set_iv(&ctx, (TC_bytes){iv, TC_AES_BLOCKLEN});
  if (status == TC_OK)
    status = TC_AES_CTR_crypt(&ctx, (TC_buffer){buffer, length});
  tc_benchmark_consume(buffer);
  TC_AES_ctx_clear(&ctx);
  return status;
}
#endif
#if TC_AES_GCM_SEAL_ONESHOT_MASK & TC_AES_FIXED_WIDTH_MASK
static uint8_t plain[16384], sealed[16384], tag[16];
static const uint8_t iv_gcm[12] = {0}, aad[16] = {0};
static TC_status seal(const uint8_t* input, size_t length)
{
  TC_status status = TC_AES_GCM_encrypt(
      (TC_bytes){key, sizeof key}, (TC_bytes){iv_gcm, sizeof iv_gcm}, (TC_bytes){aad, sizeof aad},
      (TC_bytes){input, length}, (TC_buffer){sealed, length}, (TC_buffer){tag, sizeof tag});
  if (status == TC_OK)
    tc_benchmark_consume(tag);
  return status;
}

static TC_status gcm(size_t length)
{
  return seal(sealed, length);
}

static TC_status gcm_separate(size_t length)
{
  return seal(plain, length);
}

#if TC_AES_GCM_OPEN_MASK & TC_AES_FIXED_WIDTH_MASK
static uint8_t opened[sizeof plain];
static TC_status gcm_open(size_t length)
{
  TC_status status = TC_AES_GCM_decrypt(
      (TC_bytes){key, sizeof key}, (TC_bytes){iv_gcm, sizeof iv_gcm}, (TC_bytes){aad, sizeof aad},
      (TC_bytes){sealed, length}, (TC_bytes){tag, sizeof tag}, (TC_buffer){opened, length});
  if (status == TC_OK)
    tc_benchmark_consume(opened);
  return status;
}
#endif
#endif
#endif
int main(void)
{
  tc_benchmark_profile();
#if TC_ENABLE_AES
  if (tc_benchmark_run("AES key setup+clear", 0, setup))
    return 1;
#if TC_AES_ENABLE_CTR
  if (tc_benchmark_sizes("AES-CTR setup+encrypt+clear", ctr))
    return 1;
#endif
#if TC_AES_GCM_SEAL_ONESHOT_MASK & TC_AES_FIXED_WIDTH_MASK
  if (tc_benchmark_sizes("AES-GCM encrypt", gcm) ||
      tc_benchmark_sizes("AES-GCM separate seal", gcm_separate))
    return 1;
#if TC_AES_GCM_OPEN_MASK & TC_AES_FIXED_WIDTH_MASK
  for (size_t length = 32; length <= sizeof plain; length *= 512) {
    if (gcm_separate(length) != TC_OK || gcm_open(length) != TC_OK ||
        memcmp(plain, opened, length) ||
        tc_benchmark_run("AES-GCM separate open", length, gcm_open))
      return 1;
  }
#endif
#endif
#else
  puts("AES disabled");
#endif
  return 0;
}
