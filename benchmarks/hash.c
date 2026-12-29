/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "support.h"
#include "hash_dispatch_internal.h"
#include "keccak_internal.h"
#include <string.h>

/* The extended run uses an unaligned message and compares outputs before timing. */
typedef TC_status (*operation)(size_t);
static union {
  uint64_t align;
  uint8_t bytes[16385];
} message;
static uint8_t output[169];
static const uint8_t* input;
static size_t chunk, key_length;
static uint8_t key[129];
#if TC_HASH_DISPATCH_ENABLED
static TC_hash_algorithm algorithm;
#endif

static int run_boundaries(const char* label, operation perform, size_t block, size_t padding,
                          operation reference, size_t digest_bytes)
{
  const size_t lengths[] = {
      0, 1, block - padding - 1, block - padding, block - 1, block, block + 1, 1024, 16384};
  for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
    if (!padding && (i == 2 || i == 3))
      continue;
    if (reference) {
      uint8_t expected[64];
      if (reference(lengths[i]) != TC_OK)
        return 1;
      memcpy(expected, output, digest_bytes);
      memset(output, 0xa5, digest_bytes);
      if (perform(lengths[i]) != TC_OK || memcmp(output, expected, digest_bytes))
        return 1;
    }
    if (tc_benchmark_run(label, lengths[i], perform))
      return 1;
  }
  return 0;
}

#if TC_HASH_DISPATCH_ENABLED
static TC_status multipart(size_t length)
{
  TC_hash_context ctx;
  const size_t half = length / 2;
  const TC_bytes segments[] = {{input, half}, {NULL, 0}, {input + half, length - half}};
  TC_status status = tc_hash_digest_parts(algorithm, segments, 3, output, &ctx);
  if (status == TC_OK)
    tc_benchmark_consume(output);
  return status;
}
#endif

#define DEFINE_HASH(NAME)                                                                          \
  static TC_status NAME##_digest(size_t length)                                                    \
  {                                                                                                \
    TC_status status = TC_##NAME##_digest((TC_bytes){input, length}, output);                      \
    if (status == TC_OK)                                                                           \
      tc_benchmark_consume(output);                                                                \
    return status;                                                                                 \
  }

#define DEFINE_STREAM(NAME)                                                                        \
  static TC_status NAME##_init(size_t unused)                                                      \
  {                                                                                                \
    struct TC_##NAME##_ctx ctx;                                                                    \
    (void)unused;                                                                                  \
    TC_status status = TC_##NAME##_init(&ctx);                                                     \
    if (status == TC_OK)                                                                           \
      tc_benchmark_consume(&ctx);                                                                  \
    TC_##NAME##_ctx_clear(&ctx);                                                                   \
    return status;                                                                                 \
  }                                                                                                \
  static TC_status NAME##_stream(size_t length)                                                    \
  {                                                                                                \
    struct TC_##NAME##_ctx ctx;                                                                    \
    TC_status status = TC_##NAME##_init(&ctx);                                                     \
    for (size_t offset = 0; status == TC_OK && offset < length; offset += chunk) {                 \
      size_t take = length - offset < chunk ? length - offset : chunk;                             \
      status = TC_##NAME##_update(&ctx, (TC_bytes){input + offset, take});                         \
    }                                                                                              \
    if (status == TC_OK)                                                                           \
      status = TC_##NAME##_final(&ctx, output);                                                    \
    if (status == TC_OK)                                                                           \
      tc_benchmark_consume(output);                                                                \
    else                                                                                           \
      TC_##NAME##_ctx_clear(&ctx);                                                                 \
    return status;                                                                                 \
  }

#define DEFINE_HMAC(NAME)                                                                          \
  static TC_status NAME##_hmac(size_t length)                                                      \
  {                                                                                                \
    TC_status status =                                                                             \
        TC_HMAC_##NAME##_digest((TC_bytes){key, key_length}, (TC_bytes){input, length},            \
                                (TC_buffer){output, TC_##NAME##_DIGESTLEN});                       \
    if (status == TC_OK)                                                                           \
      tc_benchmark_consume(output);                                                                \
    return status;                                                                                 \
  }

#define DEFINE_HMAC_INIT(NAME)                                                                     \
  static TC_status NAME##_hmac_init(size_t unused)                                                 \
  {                                                                                                \
    struct TC_HMAC_##NAME##_ctx ctx;                                                               \
    (void)unused;                                                                                  \
    TC_status status = TC_HMAC_##NAME##_init(&ctx, (TC_bytes){key, key_length});                   \
    if (status == TC_OK)                                                                           \
      tc_benchmark_consume(&ctx);                                                                  \
    TC_HMAC_##NAME##_ctx_clear(&ctx);                                                              \
    return status;                                                                                 \
  }
#if TC_SHA1_PUBLIC_ONESHOT
DEFINE_HASH(SHA1)
#else
#define SHA1_digest NULL
#endif
#if TC_SHA1_PUBLIC_STREAM
DEFINE_STREAM(SHA1)
#else
#define SHA1_init NULL
#define SHA1_stream NULL
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA1)
DEFINE_HMAC(SHA1)
#else
#define SHA1_hmac NULL
#endif
#if TC_HMAC_CAN_GENERATE_STREAM(SHA1)
DEFINE_HMAC_INIT(SHA1)
#else
#define SHA1_hmac_init NULL
#endif

#if TC_SHA224_PUBLIC_ONESHOT
DEFINE_HASH(SHA224)
#else
#define SHA224_digest NULL
#endif
#if TC_SHA224_PUBLIC_STREAM
DEFINE_STREAM(SHA224)
#else
#define SHA224_init NULL
#define SHA224_stream NULL
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA224)
DEFINE_HMAC(SHA224)
#else
#define SHA224_hmac NULL
#endif
#if TC_HMAC_CAN_GENERATE_STREAM(SHA224)
DEFINE_HMAC_INIT(SHA224)
#else
#define SHA224_hmac_init NULL
#endif

#if TC_SHA256_PUBLIC_ONESHOT
DEFINE_HASH(SHA256)
#else
#define SHA256_digest NULL
#endif
#if TC_SHA256_PUBLIC_STREAM
DEFINE_STREAM(SHA256)
#else
#define SHA256_init NULL
#define SHA256_stream NULL
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA256)
DEFINE_HMAC(SHA256)
#else
#define SHA256_hmac NULL
#endif
#if TC_HMAC_CAN_GENERATE_STREAM(SHA256)
DEFINE_HMAC_INIT(SHA256)
#else
#define SHA256_hmac_init NULL
#endif

#if TC_SHA384_PUBLIC_ONESHOT
DEFINE_HASH(SHA384)
#else
#define SHA384_digest NULL
#endif
#if TC_SHA384_PUBLIC_STREAM
DEFINE_STREAM(SHA384)
#else
#define SHA384_init NULL
#define SHA384_stream NULL
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA384)
DEFINE_HMAC(SHA384)
#else
#define SHA384_hmac NULL
#endif
#if TC_HMAC_CAN_GENERATE_STREAM(SHA384)
DEFINE_HMAC_INIT(SHA384)
#else
#define SHA384_hmac_init NULL
#endif

#if TC_SHA512_PUBLIC_ONESHOT
DEFINE_HASH(SHA512)
#else
#define SHA512_digest NULL
#endif
#if TC_SHA512_PUBLIC_STREAM
DEFINE_STREAM(SHA512)
#else
#define SHA512_init NULL
#define SHA512_stream NULL
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA512)
DEFINE_HMAC(SHA512)
#else
#define SHA512_hmac NULL
#endif
#if TC_HMAC_CAN_GENERATE_STREAM(SHA512)
DEFINE_HMAC_INIT(SHA512)
#else
#define SHA512_hmac_init NULL
#endif

#if TC_MD5_PUBLIC_ONESHOT
DEFINE_HASH(MD5)
#else
#define MD5_digest NULL
#endif
#if TC_MD5_PUBLIC_STREAM
DEFINE_STREAM(MD5)
#else
#define MD5_init NULL
#define MD5_stream NULL
#endif

typedef struct {
  const char* name;
  TC_hash_algorithm id;
  size_t block, digest_bytes;
  operation digest, init, stream, hmac, hmac_init;
} family;

static const family hashes[] = {
    {"SHA-1", TC_HASH_SHA1, 64, 20, SHA1_digest, SHA1_init, SHA1_stream, SHA1_hmac, SHA1_hmac_init},
    {"SHA-224", TC_HASH_SHA224, 64, 28, SHA224_digest, SHA224_init, SHA224_stream, SHA224_hmac,
     SHA224_hmac_init},
    {"SHA-256", TC_HASH_SHA256, 64, 32, SHA256_digest, SHA256_init, SHA256_stream, SHA256_hmac,
     SHA256_hmac_init},
    {"SHA-384", TC_HASH_SHA384, 128, 48, SHA384_digest, SHA384_init, SHA384_stream, SHA384_hmac,
     SHA384_hmac_init},
    {"SHA-512", TC_HASH_SHA512, 128, 64, SHA512_digest, SHA512_init, SHA512_stream, SHA512_hmac,
     SHA512_hmac_init},
    {"MD5", TC_HASH_UNKNOWN, 64, 16, MD5_digest, MD5_init, MD5_stream, NULL, NULL},
};

static int run_family(const family* hash, int extended)
{
  char label[96];
  key_length = 32;
  if (!extended) {
    snprintf(label, sizeof label, "%s setup+clear", hash->name);
    if (hash->init && tc_benchmark_run(label, 0, hash->init))
      return 1;
    snprintf(label, sizeof label, "%s digest", hash->name);
    if (hash->digest && tc_benchmark_sizes(label, hash->digest))
      return 1;
    snprintf(label, sizeof label, "HMAC-%s setup+clear", hash->name);
    if (hash->hmac_init && tc_benchmark_run(label, 0, hash->hmac_init))
      return 1;
    snprintf(label, sizeof label, "HMAC-%s digest", hash->name);
    return hash->hmac && tc_benchmark_sizes(label, hash->hmac);
  }

  const size_t block = hash->block;
  const size_t padding = block / 8;
  if (hash->digest) {
    snprintf(label, sizeof label, "%s digest", hash->name);
    if (run_boundaries(label, hash->digest, block, padding, NULL, 0))
      return 1;
  }
#if TC_HASH_DISPATCH_ENABLED
  if (hash->id != TC_HASH_UNKNOWN && (hash->digest || hash->stream)) {
    algorithm = hash->id;
    snprintf(label, sizeof label, "%s multipart", hash->name);
    if (run_boundaries(label, multipart, block, padding, hash->digest, hash->digest_bytes))
      return 1;
  }
#endif
  if (hash->stream) {
    chunk = block;
    snprintf(label, sizeof label, "%s stream chunk=%lu", hash->name, (unsigned long)chunk);
    if (run_boundaries(label, hash->stream, block, padding, hash->digest, hash->digest_bytes))
      return 1;
    chunk = 1;
    snprintf(label, sizeof label, "%s stream chunk=1", hash->name);
    if (tc_benchmark_run(label, 1024, hash->stream))
      return 1;
  }
  if (hash->hmac) {
    for (key_length = block - 1; key_length <= block + 1; ++key_length) {
      snprintf(label, sizeof label, "HMAC-%s key=%lu", hash->name, (unsigned long)key_length);
      if (tc_benchmark_run(label, 32, hash->hmac))
        return 1;
    }
  }
  return 0;
}

#if TC_ENABLE_BLAKE2
#define DEFINE_BLAKE(NAME)                                                                         \
  static TC_status NAME(size_t length)                                                             \
  {                                                                                                \
    struct TC_##NAME##_ctx ctx;                                                                    \
    TC_status status = TC_##NAME##_init(&ctx, TC_##NAME##_MAX_DIGESTLEN, (TC_bytes){NULL, 0});     \
    if (status == TC_OK)                                                                           \
      status = TC_##NAME##_update(&ctx, (TC_bytes){input, length});                                \
    if (status == TC_OK)                                                                           \
      status = TC_##NAME##_final(&ctx, (TC_buffer){output, TC_##NAME##_MAX_DIGESTLEN});            \
    if (status == TC_OK)                                                                           \
      tc_benchmark_consume(output);                                                                \
    else                                                                                           \
      TC_##NAME##_ctx_clear(&ctx);                                                                 \
    return status;                                                                                 \
  }
DEFINE_BLAKE(BLAKE2B)
DEFINE_BLAKE(BLAKE2S)
#endif

#if TC_KMAC256_CAN_GENERATE_ONESHOT
static TC_status kmac(size_t length)
{
  TC_status status = TC_KMAC256_digest((TC_bytes){key, 32}, (TC_bytes){input, length},
                                       (TC_bytes){NULL, 0}, (TC_buffer){output, 32});
  if (status == TC_OK)
    tc_benchmark_consume(output);
  return status;
}
#endif

#if TC_KMAC256_CAN_GENERATE_STREAM
static TC_status kmac_stream(size_t length)
{
  struct TC_KMAC256_ctx ctx;
  TC_status status = TC_KMAC256_init(&ctx, (TC_bytes){key, 32}, (TC_bytes){NULL, 0});
  if (status == TC_OK)
    status = TC_KMAC256_update(&ctx, (TC_bytes){input, length});
  if (status == TC_OK)
    status = TC_KMAC256_final(&ctx, (TC_buffer){output, 32});
  if (status == TC_OK)
    tc_benchmark_consume(output);
  else
    TC_KMAC256_ctx_clear(&ctx);
  return status;
}
#endif

#if TC_NEEDS_KECCAK
static const struct {
  const char* name;
  uint8_t rate, domain, bytes;
} sponges[] = {
    {"SHA3-256", TC_KECCAK_SHA3_256_RATE, TC_KECCAK_DOMAIN_SHA3, 32},
    {"SHA3-512", TC_KECCAK_SHA3_512_RATE, TC_KECCAK_DOMAIN_SHA3, 64},
    {"SHAKE128", TC_KECCAK_SHAKE128_RATE, TC_KECCAK_DOMAIN_SHAKE, TC_KECCAK_SHAKE128_RATE + 1},
    {"SHAKE256", TC_KECCAK_SHAKE256_RATE, TC_KECCAK_DOMAIN_SHAKE, TC_KECCAK_SHAKE256_RATE + 1},
};
static size_t sponge_index;
static int split;
static TC_status sponge(size_t length)
{
  tc_keccak ctx;
  const size_t bytes = sponges[sponge_index].bytes;
  tc_keccak_init(&ctx, sponges[sponge_index].rate);
  tc_keccak_absorb(&ctx, input, length);
  tc_keccak_finish(&ctx, sponges[sponge_index].domain);
  if (split) {
    tc_keccak_squeeze(&ctx, output, bytes - 1);
    tc_keccak_squeeze(&ctx, output + bytes - 1, 1);
  } else {
    tc_keccak_squeeze(&ctx, output, bytes);
  }
  TC_secure_zero(&ctx, sizeof ctx);
  tc_benchmark_consume(output);
  return TC_OK;
}
#endif

int main(int argc, char** argv)
{
  int extended = argc == 2 && strcmp(argv[1], "--boundaries") == 0;
  if (argc != 1 && !extended)
    return 1;
  tc_benchmark_profile();
  input = message.bytes;
  if (extended) {
    ++input;
    for (size_t i = 0; i < sizeof key; ++i)
      key[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof message.bytes; ++i)
      message.bytes[i] = (uint8_t)i;
  }
  for (size_t i = 0; i < sizeof hashes / sizeof hashes[0]; ++i)
    if (run_family(&hashes[i], extended))
      return 1;
  if (!extended)
    return 0;
#if TC_ENABLE_BLAKE2
  if (run_boundaries("BLAKE2b", BLAKE2B, TC_BLAKE2B_BLOCKLEN, 0, NULL, 0) ||
      run_boundaries("BLAKE2s", BLAKE2S, TC_BLAKE2S_BLOCKLEN, 0, NULL, 0))
    return 1;
#endif
#if TC_KMAC256_CAN_GENERATE_ONESHOT
  if (run_boundaries("KMAC256", kmac, TC_KECCAK_SHAKE256_RATE, 0, NULL, 0))
    return 1;
#endif
#if TC_KMAC256_CAN_GENERATE_STREAM
#if TC_KMAC256_CAN_GENERATE_ONESHOT
  operation kmac_reference = kmac;
#else
  operation kmac_reference = NULL;
#endif
  if (run_boundaries("KMAC256 stream", kmac_stream, TC_KECCAK_SHAKE256_RATE, 0, kmac_reference, 32))
    return 1;
#endif
#if TC_NEEDS_KECCAK
  for (sponge_index = 0; sponge_index < sizeof sponges / sizeof sponges[0]; ++sponge_index) {
    size_t rate = sponges[sponge_index].rate;
    split = 0;
    if (run_boundaries(sponges[sponge_index].name, sponge, rate, 0, NULL, 0))
      return 1;
    if (sponges[sponge_index].domain == TC_KECCAK_DOMAIN_SHAKE) {
      char label[64];
      uint8_t reference[sizeof output];
      sponge(rate);
      memcpy(reference, output, rate + 1);
      split = 1;
      sponge(rate);
      if (memcmp(reference, output, rate + 1))
        return 1;
      snprintf(label, sizeof label, "%s split squeeze", sponges[sponge_index].name);
      if (tc_benchmark_run(label, rate, sponge))
        return 1;
    }
  }
#endif
  return 0;
}
