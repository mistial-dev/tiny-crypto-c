/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "support.h"
#include <tiny_crypto/kdf.h>
#include <string.h>

#if TC_ENABLE_KDF
static const uint8_t key[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                                17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
static const uint8_t fixed[34] = {0};
static const struct TC_KBKDF_params params = {32, 1, 0};
typedef struct {
  const char* label;
  size_t key_len;
  TC_status (*pair)(TC_bytes, const struct TC_KBKDF_params*, TC_bytes, TC_bytes, TC_buffer);
  TC_status (*pipeline)(TC_bytes, const struct TC_KBKDF_params*, TC_bytes, TC_buffer);
} kbkdf_case;

/* Each mode may select a different set of provider widths. */
#define AES_BYTES(mask)                                                                            \
  (TC_AES_WIDTH_ALLOWED(mask, TC_AES_KEYLEN) ? TC_AES_KEYLEN                                       \
   : ((mask) & 4)                            ? 32                                                  \
   : ((mask) & 2)                            ? 24                                                  \
                                             : 16)
#define DES_BYTES(mask) (((mask) & 4) ? 24 : ((mask) & 2) ? 16 : 8)

static const kbkdf_case cases[] = {
#if TC_KBKDF_HMAC_MODE(SHA1, COUNTER)
    {"KBKDF HMAC_SHA1 counter", sizeof key, TC_KBKDF_HMAC_SHA1_counter, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA1, FEEDBACK)
    {"KBKDF HMAC_SHA1 feedback", sizeof key, TC_KBKDF_HMAC_SHA1_feedback, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA1, PIPELINE)
    {"KBKDF HMAC_SHA1 pipeline", sizeof key, NULL, TC_KBKDF_HMAC_SHA1_pipeline},
#endif
#if TC_KBKDF_HMAC_MODE(SHA224, COUNTER)
    {"KBKDF HMAC_SHA224 counter", sizeof key, TC_KBKDF_HMAC_SHA224_counter, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA224, FEEDBACK)
    {"KBKDF HMAC_SHA224 feedback", sizeof key, TC_KBKDF_HMAC_SHA224_feedback, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA224, PIPELINE)
    {"KBKDF HMAC_SHA224 pipeline", sizeof key, NULL, TC_KBKDF_HMAC_SHA224_pipeline},
#endif
#if TC_KBKDF_HMAC_MODE(SHA256, COUNTER)
    {"KBKDF HMAC_SHA256 counter", sizeof key, TC_KBKDF_HMAC_SHA256_counter, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA256, FEEDBACK)
    {"KBKDF HMAC_SHA256 feedback", sizeof key, TC_KBKDF_HMAC_SHA256_feedback, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA256, PIPELINE)
    {"KBKDF HMAC_SHA256 pipeline", sizeof key, NULL, TC_KBKDF_HMAC_SHA256_pipeline},
#endif
#if TC_KBKDF_HMAC_MODE(SHA384, COUNTER)
    {"KBKDF HMAC_SHA384 counter", sizeof key, TC_KBKDF_HMAC_SHA384_counter, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA384, FEEDBACK)
    {"KBKDF HMAC_SHA384 feedback", sizeof key, TC_KBKDF_HMAC_SHA384_feedback, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA384, PIPELINE)
    {"KBKDF HMAC_SHA384 pipeline", sizeof key, NULL, TC_KBKDF_HMAC_SHA384_pipeline},
#endif
#if TC_KBKDF_HMAC_MODE(SHA512, COUNTER)
    {"KBKDF HMAC_SHA512 counter", sizeof key, TC_KBKDF_HMAC_SHA512_counter, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA512, FEEDBACK)
    {"KBKDF HMAC_SHA512 feedback", sizeof key, TC_KBKDF_HMAC_SHA512_feedback, NULL},
#endif
#if TC_KBKDF_HMAC_MODE(SHA512, PIPELINE)
    {"KBKDF HMAC_SHA512 pipeline", sizeof key, NULL, TC_KBKDF_HMAC_SHA512_pipeline},
#endif
#if TC_AES_CMAC_KDF_MODE_MASK(COUNTER)
    {"KBKDF AES_CMAC counter", AES_BYTES(TC_AES_CMAC_KDF_MODE_MASK(COUNTER)),
     TC_KBKDF_AES_CMAC_counter, NULL},
#endif
#if TC_AES_CMAC_KDF_MODE_MASK(FEEDBACK)
    {"KBKDF AES_CMAC feedback", AES_BYTES(TC_AES_CMAC_KDF_MODE_MASK(FEEDBACK)),
     TC_KBKDF_AES_CMAC_feedback, NULL},
#endif
#if TC_AES_CMAC_KDF_MODE_MASK(PIPELINE)
    {"KBKDF AES_CMAC pipeline", AES_BYTES(TC_AES_CMAC_KDF_MODE_MASK(PIPELINE)), NULL,
     TC_KBKDF_AES_CMAC_pipeline},
#endif
#if TC_DES_CMAC_KDF_MODE_MASK(COUNTER)
    {"KBKDF DES_CMAC counter", DES_BYTES(TC_DES_CMAC_KDF_MODE_MASK(COUNTER)),
     TC_KBKDF_DES_CMAC_counter, NULL},
#endif
#if TC_DES_CMAC_KDF_MODE_MASK(FEEDBACK)
    {"KBKDF DES_CMAC feedback", DES_BYTES(TC_DES_CMAC_KDF_MODE_MASK(FEEDBACK)),
     TC_KBKDF_DES_CMAC_feedback, NULL},
#endif
#if TC_DES_CMAC_KDF_MODE_MASK(PIPELINE)
    {"KBKDF DES_CMAC pipeline", DES_BYTES(TC_DES_CMAC_KDF_MODE_MASK(PIPELINE)), NULL,
     TC_KBKDF_DES_CMAC_pipeline},
#endif
};
static const kbkdf_case* selected;
static TC_status kbkdf(size_t length)
{
  uint8_t output[1024];
  const TC_bytes secret = {key, selected->key_len};
  const TC_bytes data = {fixed, sizeof fixed};
  const TC_buffer destination = {output, length};
  TC_status status = selected->pair
                         ? selected->pair(secret, &params, (TC_bytes){NULL, 0}, data, destination)
                         : selected->pipeline(secret, &params, data, destination);
  if (status == TC_OK)
    tc_benchmark_consume(output);
  return status;
}
#endif

#if TC_ENABLE_PBKDF2 && (TC_ENABLE_SHA256 || TC_ENABLE_SHA512)
typedef TC_status (*pbkdf2_fn)(TC_bytes, TC_bytes, uint32_t, uint32_t, TC_buffer);
static pbkdf2_fn derive;
static uint32_t iterations;
static uint8_t derived[64];

static TC_status pbkdf2(size_t length)
{
  const TC_bytes password = {(const uint8_t*)"password", 8}, salt = {(const uint8_t*)"salt", 4};
  TC_status status = derive(password, salt, iterations, iterations, (TC_buffer){derived, length});
  if (status == TC_OK)
    tc_benchmark_consume(derived);
  return status;
}

static int run_pbkdf2(pbkdf2_fn function, const char* label, size_t length, uint32_t rounds,
                      const uint8_t* expected)
{
  derive = function;
  iterations = rounds;
  const TC_bytes password = {(const uint8_t*)"password", 8}, salt = {(const uint8_t*)"salt", 4};
  if (pbkdf2(length) != TC_OK || memcmp(derived, expected, length))
    return 1;
  memset(derived, 0xa5, length);
  if (derive(password, salt, rounds, rounds - 1, (TC_buffer){derived, length}) != TC_RESULT_LIMIT)
    return 1;
  for (size_t i = 0; i < length; ++i)
    if (derived[i] != 0xa5)
      return 1;
  return tc_benchmark_run(label, length, pbkdf2);
}
#endif

#if TC_HKDF_CAN_EXPAND(SHA256)
static TC_status hkdf_expand(size_t length)
{
  static const uint8_t prk[32] = {0};
  uint8_t output[1024];
  TC_status status = TC_HKDF_SHA256_expand((TC_bytes){prk, sizeof prk}, (TC_bytes){NULL, 0},
                                           (TC_buffer){output, length});
  if (status == TC_OK)
    tc_benchmark_consume(output);
  return status;
}
#endif

#if TC_DRBG_HMAC_FOR(SHA256)
/* Reproducible benchmark input only. */
static TC_status fixture_entropy(void* user, uint8_t* output, size_t length)
{
  (void)user;
  for (size_t i = 0; i < length; ++i)
    output[i] = (uint8_t)i;
  return TC_OK;
}

static TC_status hmac_drbg(size_t length)
{
  TC_DRBG drbg;
  const TC_DRBG_config config = {.mechanism = TC_DRBG_HMAC, .hash = TC_HASH_SHA256};
  const TC_bytes empty = {NULL, 0};
  uint8_t output[1024];
  TC_status status =
      TC_DRBG_instantiate(&drbg, &config, (TC_random_source){fixture_entropy, NULL}, empty, empty);
  if (status == TC_OK)
    status = TC_DRBG_generate(&drbg, (TC_buffer){output, length}, 0, empty);
  if (status == TC_OK)
    tc_benchmark_consume(output);
  TC_DRBG_uninstantiate(&drbg);
  return status;
}
#endif

static int run_hmac_derivations(void)
{
#if TC_ENABLE_PBKDF2 && TC_ENABLE_SHA256
  /* Independent hashlib.pbkdf2_hmac reference outputs. */
  static const uint8_t expected256_1[] = {0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c,
                                          0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8, 0x37,
                                          0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48,
                                          0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b};
  if (run_pbkdf2(TC_PBKDF2_HMAC_SHA256_derive_bounded, "PBKDF2 HMAC-SHA-256 rounds=1",
                 sizeof expected256_1, 1, expected256_1))
    return 1;
  static const uint8_t expected256_1000[] = {0x63, 0x2c, 0x28, 0x12, 0xe4, 0x6d, 0x46, 0x04,
                                             0x10, 0x2b, 0xa7, 0x61, 0x8e, 0x9d, 0x6d, 0x7d,
                                             0x2f, 0x81, 0x28, 0xf6, 0x26, 0x6b, 0x4a, 0x03,
                                             0x26, 0x4d, 0x2a, 0x04, 0x60, 0xb7, 0xdc, 0xb3};
  if (run_pbkdf2(TC_PBKDF2_HMAC_SHA256_derive_bounded, "PBKDF2 HMAC-SHA-256 rounds=1000",
                 sizeof expected256_1000, 1000, expected256_1000))
    return 1;
#endif
#if TC_ENABLE_PBKDF2 && TC_ENABLE_SHA512
  /* Independent hashlib.pbkdf2_hmac reference outputs. */
  static const uint8_t expected512_1[] = {
      0x86, 0x7f, 0x70, 0xcf, 0x1a, 0xde, 0x02, 0xcf, 0xf3, 0x75, 0x25, 0x99, 0xa3,
      0xa5, 0x3d, 0xc4, 0xaf, 0x34, 0xc7, 0xa6, 0x69, 0x81, 0x5a, 0xe5, 0xd5, 0x13,
      0x55, 0x4e, 0x1c, 0x8c, 0xf2, 0x52, 0xc0, 0x2d, 0x47, 0x0a, 0x28, 0x5a, 0x05,
      0x01, 0xba, 0xd9, 0x99, 0xbf, 0xe9, 0x43, 0xc0, 0x8f, 0x05, 0x02, 0x35, 0xd7,
      0xd6, 0x8b, 0x1d, 0xa5, 0x5e, 0x63, 0xf7, 0x3b, 0x60, 0xa5, 0x7f, 0xce};
  if (run_pbkdf2(TC_PBKDF2_HMAC_SHA512_derive_bounded, "PBKDF2 HMAC-SHA-512 rounds=1",
                 sizeof expected512_1, 1, expected512_1))
    return 1;
  static const uint8_t expected512_1000[] = {
      0xaf, 0xe6, 0xc5, 0x53, 0x07, 0x85, 0xb6, 0xcc, 0x6b, 0x1c, 0x64, 0x53, 0x38,
      0x47, 0x31, 0xbd, 0x5e, 0xe4, 0x32, 0xee, 0x54, 0x9f, 0xd4, 0x2f, 0xb6, 0x69,
      0x57, 0x79, 0xad, 0x8a, 0x1c, 0x5b, 0xf5, 0x9d, 0xe6, 0x9c, 0x48, 0xf7, 0x74,
      0xef, 0xc4, 0x00, 0x7d, 0x52, 0x98, 0xf9, 0x03, 0x3c, 0x02, 0x41, 0xd5, 0xab,
      0x69, 0x30, 0x5e, 0x7b, 0x64, 0xec, 0xee, 0xb8, 0xd8, 0x34, 0xcf, 0xec};
  if (run_pbkdf2(TC_PBKDF2_HMAC_SHA512_derive_bounded, "PBKDF2 HMAC-SHA-512 rounds=1000",
                 sizeof expected512_1000, 1000, expected512_1000))
    return 1;
#endif
#if TC_HKDF_CAN_EXPAND(SHA256)
  if (tc_benchmark_run("HKDF SHA-256 expand", 32, hkdf_expand) ||
      tc_benchmark_run("HKDF SHA-256 expand", 1024, hkdf_expand))
    return 1;
#endif
#if TC_DRBG_HMAC_FOR(SHA256)
  if (tc_benchmark_run("HMAC DRBG SHA-256 setup+generate+clear", 32, hmac_drbg) ||
      tc_benchmark_run("HMAC DRBG SHA-256 setup+generate+clear", 1024, hmac_drbg))
    return 1;
#endif
  return 0;
}

int main(int argc, char** argv)
{
  tc_benchmark_profile();
  if (argc == 2 && strcmp(argv[1], "--hmac-derivations") == 0)
    return run_hmac_derivations();
  if (argc != 1)
    return 1;
#if TC_ENABLE_KDF
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
    selected = &cases[i];
    if (tc_benchmark_run(selected->label, 32, kbkdf) ||
        tc_benchmark_run(selected->label, 1024, kbkdf))
      return 1;
  }
#endif
  return run_hmac_derivations();
}
