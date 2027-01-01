/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * SP 800-90A DRBG envelope behavior: lifecycle, argument checks, request and
 * input limits, entropy failures, reseed scheduling, sticky errors, state
 * wiping and the TC_random_fn adapter. Known answers are in cavp.c. */
#include "munit.h"
#include "test_util.h"
#include <tiny_crypto/drbg.h>
#include <string.h>

/* Deterministic entropy: byte i of call n is (n * 31 + i) mod 256. fail_at
 * makes that call (1-based) fail. */
typedef struct {
  unsigned calls, fail_at;
  size_t last_length;
} counter_source;

static TC_status counter_fill(void* user, uint8_t* output, size_t length)
{
  counter_source* source = (counter_source*)user;
  size_t i;
  ++source->calls;
  source->last_length = length;
  if (source->calls == source->fail_at)
    return TC_ERROR;
  for (i = 0; i < length; ++i)
    output[i] = (uint8_t)(source->calls * 31u + i);
  return TC_OK;
}

static const TC_bytes empty = {NULL, 0};

static TC_DRBG_config config_for(TC_DRBG_mechanism mechanism)
{
  TC_DRBG_config config;
  memset(&config, 0, sizeof config);
  config.mechanism = mechanism;
  config.hash = TC_HASH_SHA256;
  config.aes_key_bytes = 32;
  config.derivation_function = 1;
  return config;
}

static const TC_DRBG_mechanism mechanisms[] = {TC_DRBG_HASH, TC_DRBG_HMAC, TC_DRBG_CTR};

TC_TEST(test_lifecycle)
{
  static TC_DRBG drbg;
  uint8_t out[64], again[64];
  size_t m;
  for (m = 0; m < sizeof mechanisms / sizeof mechanisms[0]; ++m) {
    counter_source source = {0, 0, 0};
    TC_random_source entropy = {counter_fill, &source};
    const TC_DRBG_config config = config_for(mechanisms[m]);

    /* Use before instantiation is an argument error that leaves the output
     * unchanged. */
    memset(out, 0xa5, sizeof out);
    memset(&drbg, 0, sizeof drbg);
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==,
                     TC_DRBG_ARGUMENT);
    munit_assert_true(tc_test_all_value(out, sizeof out, 0xa5));
    munit_assert_int(TC_DRBG_generate(NULL, (TC_buffer){out, sizeof out}, 0, empty), ==,
                     TC_DRBG_ARGUMENT);
    munit_assert_true(tc_test_all_value(out, sizeof out, 0xa5));
    munit_assert_int(TC_DRBG_reseed(&drbg, empty), ==, TC_DRBG_ARGUMENT);

    /* Deterministic replay: the same entropy gives the same output. */
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==,
                     TC_DRBG_OK);
    source.calls = 0;
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){again, sizeof again}, 0, empty), ==,
                     TC_DRBG_OK);
    munit_assert_memory_equal(sizeof out, out, again);
    /* A drawn nonce makes one entropy request: 32 entropy + 16 nonce bytes. */
    munit_assert_uint(source.calls, ==, 1);
    munit_assert_size(source.last_length, ==, 48);

    /* Successive outputs differ, and uninstantiate wipes the context. */
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){again, sizeof again}, 0, empty), ==,
                     TC_DRBG_OK);
    munit_assert_memory_not_equal(sizeof out, out, again);
    TC_DRBG_uninstantiate(&drbg);
    munit_assert_true(tc_test_all_zero(&drbg, sizeof drbg));
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==,
                     TC_DRBG_ARGUMENT);
  }
  TC_DRBG_uninstantiate(NULL);
  return MUNIT_OK;
}

TC_TEST(test_arguments)
{
  static TC_DRBG drbg;
  static uint8_t big[TC_DRBG_MAX_REQUEST_BYTES + 1];
  counter_source source = {0, 0, 0};
  TC_random_source entropy = {counter_fill, &source};
  TC_random_source missing = {NULL, NULL};
  TC_DRBG_config config = config_for(TC_DRBG_HMAC);
  uint8_t nonce[16] = {1}, out[16];
  const TC_bytes short_nonce = {nonce, 15}, good_nonce = {nonce, 16};

  munit_assert_int(TC_DRBG_instantiate(NULL, &config, entropy, empty, empty), ==, TC_DRBG_ARGUMENT);
  munit_assert_int(TC_DRBG_instantiate(&drbg, NULL, entropy, empty, empty), ==, TC_DRBG_ARGUMENT);
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, missing, empty, empty), ==,
                   TC_DRBG_ARGUMENT);
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, short_nonce, empty), ==,
                   TC_DRBG_ARGUMENT);
  config.entropy_bytes = 31; /* below the 256-bit strength */
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                   TC_DRBG_ARGUMENT);
  config.entropy_bytes = TC_DRBG_MAX_ENTROPY_BYTES + 1;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                   TC_DRBG_ARGUMENT);
  config.entropy_bytes = 0;
  config.reseed_interval = TC_DRBG_MAX_RESEED_INTERVAL + 1;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                   TC_DRBG_ARGUMENT);
  config.reseed_interval = 0;
  config.hash = TC_HASH_UNKNOWN;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                   TC_DRBG_ARGUMENT);
  config.hash = TC_HASH_SHA256;
  config.mechanism = (TC_DRBG_mechanism)9;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                   TC_DRBG_ARGUMENT);
  munit_assert_true(tc_test_all_zero(&drbg, sizeof drbg));

  /* A nonce that overlaps the context is rejected. */
  config.mechanism = TC_DRBG_HMAC;
  {
    const TC_bytes inside = {(const uint8_t*)&drbg, 16};
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, inside, empty), ==,
                     TC_DRBG_ARGUMENT);
  }

  /* A failed re-instantiate wipes a live DRBG, whichever argument is bad. */
  {
    const TC_bytes bad_span = {NULL, 16}, huge_span = {NULL, SIZE_MAX};
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                     TC_DRBG_OK);
    munit_assert_int(TC_DRBG_instantiate(&drbg, NULL, entropy, empty, empty), ==, TC_DRBG_ARGUMENT);
    munit_assert_true(tc_test_all_zero(&drbg, sizeof drbg));
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                     TC_DRBG_OK);
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, bad_span, empty), ==,
                     TC_DRBG_ARGUMENT);
    munit_assert_true(tc_test_all_zero(&drbg, sizeof drbg));
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                     TC_DRBG_OK);
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, bad_span), ==,
                     TC_DRBG_ARGUMENT);
    munit_assert_true(tc_test_all_zero(&drbg, sizeof drbg));
    /* A NULL span that reaches past the context is invalid, not an overlap. */
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                     TC_DRBG_OK);
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, huge_span, empty), ==,
                     TC_DRBG_ARGUMENT);
    munit_assert_true(tc_test_all_zero(&drbg, sizeof drbg));
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==,
                     TC_DRBG_OK);
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, huge_span), ==,
                     TC_DRBG_ARGUMENT);
    munit_assert_true(tc_test_all_zero(&drbg, sizeof drbg));
  }

  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, good_nonce, empty), ==, TC_DRBG_OK);
  /* 65536 bytes is the SP 800-90A maximum per request. */
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){big, TC_DRBG_MAX_REQUEST_BYTES}, 0, empty),
                   ==, TC_DRBG_OK);
  /* The request-size preflight returns LIMIT before any work, so the
   * output is unchanged. */
  memset(big, 0xa5, sizeof big);
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){big, sizeof big}, 0, empty), ==,
                   TC_DRBG_LIMIT);
  munit_assert_true(tc_test_all_value(big, sizeof big, 0xa5));
  /* An argument error takes precedence over the request size. */
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){big, sizeof big}, 1, empty), ==,
                   TC_DRBG_ARGUMENT);
  munit_assert_true(tc_test_all_value(big, sizeof big, 0xa5));
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){NULL, 1}, 0, empty), ==, TC_DRBG_ARGUMENT);
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){(uint8_t*)&drbg, 16}, 0, empty), ==,
                   TC_DRBG_ARGUMENT);
  {
    const TC_bytes overlap = {out + 8, 8};
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, overlap), ==,
                     TC_DRBG_ARGUMENT);
  }
  /* Prediction resistance needs an instantiation that allows it. The
   * rejected request leaves a disjoint output unchanged. */
  memset(out, 0xa5, sizeof out);
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 1, empty), ==,
                   TC_DRBG_ARGUMENT);
  munit_assert_true(tc_test_all_value(out, sizeof out, 0xa5));
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, 0}, 0, empty), ==, TC_DRBG_OK);
  TC_DRBG_uninstantiate(&drbg);
  return MUNIT_OK;
}

TC_TEST(test_ctr_without_df)
{
  static TC_DRBG drbg;
  counter_source source = {0, 0, 0};
  TC_random_source entropy = {counter_fill, &source};
  TC_DRBG_config config = config_for(TC_DRBG_CTR);
  uint8_t input[49] = {0}, out[16];
  const TC_bytes seedlen = {input, 48}, too_long = {input, 49}, nonce = {input, 16};

  config.derivation_function = 0;
  /* No nonce, inputs at most seedlen, entropy exactly seedlen. */
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, nonce, empty), ==,
                   TC_DRBG_ARGUMENT);
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, too_long), ==,
                   TC_DRBG_ARGUMENT);
  config.entropy_bytes = 49;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==,
                   TC_DRBG_ARGUMENT);
  config.entropy_bytes = 0;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, seedlen), ==, TC_DRBG_OK);
  munit_assert_size(source.last_length, ==, 48);
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, too_long), ==,
                   TC_DRBG_ARGUMENT);
  munit_assert_int(TC_DRBG_reseed(&drbg, too_long), ==, TC_DRBG_ARGUMENT);
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, seedlen), ==,
                   TC_DRBG_OK);
  config.aes_key_bytes = 20;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==,
                   TC_DRBG_ARGUMENT);
  return MUNIT_OK;
}

TC_TEST(test_entropy_failures)
{
  static TC_DRBG drbg, saved;
  size_t m;
  for (m = 0; m < sizeof mechanisms / sizeof mechanisms[0]; ++m) {
    counter_source source = {0, 1, 0};
    TC_random_source entropy = {counter_fill, &source};
    TC_DRBG_config config = config_for(mechanisms[m]);
    uint8_t out[32];

    /* Instantiate: a failed source leaves the context wiped. */
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==,
                     TC_DRBG_ENTROPY);
    munit_assert_true(tc_test_all_zero(&drbg, sizeof drbg));

    /* Reseed and prediction-resistant generate: the state is unchanged and
     * the output is wiped. */
    config.prediction_resistance = 1;
    source.calls = 0;
    source.fail_at = 2;
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
    saved = drbg;
    munit_assert_int(TC_DRBG_reseed(&drbg, empty), ==, TC_DRBG_ENTROPY);
    munit_assert_memory_equal(sizeof drbg, &drbg, &saved);
    source.fail_at = 3;
    memset(out, 0xa5, sizeof out);
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 1, empty), ==,
                     TC_DRBG_ENTROPY);
    munit_assert_true(tc_test_all_zero(out, sizeof out));
    munit_assert_memory_equal(sizeof drbg, &drbg, &saved);
    source.fail_at = 0;
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 1, empty), ==,
                     TC_DRBG_OK);
    munit_assert_uint(source.calls, ==, 4);
    TC_DRBG_uninstantiate(&drbg);
  }
  return MUNIT_OK;
}

TC_TEST(test_reseed_interval)
{
  static TC_DRBG drbg;
  counter_source source = {0, 0, 0};
  TC_random_source entropy = {counter_fill, &source};
  TC_DRBG_config config = config_for(TC_DRBG_HASH);
  uint8_t out[16];
  int i;

  config.reseed_interval = 2;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
  for (i = 0; i < 2; ++i)
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==,
                     TC_DRBG_OK);
  munit_assert_uint(source.calls, ==, 1);
  /* The third request exceeds the interval and reseeds from the source. */
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==, TC_DRBG_OK);
  munit_assert_uint(source.calls, ==, 2);
  munit_assert_size(source.last_length, ==, 32);
  /* When that reseed fails, generation stops with TC_DRBG_ENTROPY. */
  for (i = 0; i < 1; ++i)
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==,
                     TC_DRBG_OK);
  source.fail_at = 3;
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==,
                   TC_DRBG_ENTROPY);
  source.fail_at = 0;
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==, TC_DRBG_OK);
  TC_DRBG_uninstantiate(&drbg);
  return MUNIT_OK;
}

TC_TEST(test_random_source)
{
  static TC_DRBG drbg;
  static uint8_t large[200000], reference[200000];
  counter_source source = {0, 0, 0};
  TC_random_source entropy = {counter_fill, &source};
  const TC_DRBG_config config = config_for(TC_DRBG_CTR);
  TC_random_source random;
  size_t offset;

  /* The adapter splits a 200000-byte request into maximum-size calls. */
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
  random = TC_DRBG_random_source(&drbg);
  munit_assert_int(random.fill(random.context, large, sizeof large), ==, TC_OK);
  source.calls = 0;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
  for (offset = 0; offset < sizeof reference; offset += TC_DRBG_MAX_REQUEST_BYTES) {
    const size_t chunk = sizeof reference - offset < TC_DRBG_MAX_REQUEST_BYTES
                             ? sizeof reference - offset
                             : TC_DRBG_MAX_REQUEST_BYTES;
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){reference + offset, chunk}, 0, empty), ==,
                     TC_DRBG_OK);
  }
  munit_assert_memory_equal(sizeof large, large, reference);
  /* A NULL or uninstantiated DRBG is an argument error: TC_ERROR with the
   * output unchanged. */
  TC_DRBG_uninstantiate(&drbg);
  memset(large, 0xa5, 16);
  munit_assert_int(random.fill(random.context, large, 16), ==, TC_ERROR);
  munit_assert_true(tc_test_all_value(large, 16, 0xa5));
  munit_assert_int(TC_DRBG_random(NULL, large, 16), ==, TC_ERROR);
  munit_assert_true(tc_test_all_value(large, 16, 0xa5));
  return MUNIT_OK;
}

/* SP 800-90A Table 2 and Table 3 bound personalization, nonce and
 * additional input at 2^35 bits. An oversized input is a caller error: it is
 * rejected before any entropy is drawn and the DRBG stays usable. */
TC_TEST(test_input_limits)
{
#if SIZE_MAX > UINT32_MAX
  static TC_DRBG drbg[2];
  /* The span starts after the DRBG, so only its length can reject it. It is
   * never read: the length check comes first. */
  const TC_bytes oversized = {(const uint8_t*)&drbg[1], (size_t)TC_DRBG_MAX_INPUT_BYTES + 1u};
  uint8_t out[16];
  size_t m;
  for (m = 0; m < sizeof mechanisms / sizeof mechanisms[0]; ++m) {
    counter_source source = {0, 0, 0};
    TC_random_source entropy = {counter_fill, &source};
    TC_DRBG_config config = config_for(mechanisms[m]);
    config.prediction_resistance = 1;
    munit_assert_int(TC_DRBG_instantiate(&drbg[0], &config, entropy, empty, oversized), ==,
                     TC_DRBG_ARGUMENT);
    munit_assert_uint(source.calls, ==, 0);
    munit_assert_int(TC_DRBG_instantiate(&drbg[0], &config, entropy, empty, empty), ==, TC_DRBG_OK);
    source.calls = 0;
    munit_assert_int(TC_DRBG_reseed(&drbg[0], oversized), ==, TC_DRBG_ARGUMENT);
    munit_assert_int(TC_DRBG_generate(&drbg[0], (TC_buffer){out, sizeof out}, 1, oversized), ==,
                     TC_DRBG_ARGUMENT);
    munit_assert_int(TC_DRBG_generate(&drbg[0], (TC_buffer){out, sizeof out}, 0, oversized), ==,
                     TC_DRBG_ARGUMENT);
    munit_assert_uint(source.calls, ==, 0);
    munit_assert_int(TC_DRBG_generate(&drbg[0], (TC_buffer){out, sizeof out}, 0, empty), ==,
                     TC_DRBG_OK);
    TC_DRBG_uninstantiate(&drbg[0]);
  }
  return MUNIT_OK;
#else
  return MUNIT_SKIP;
#endif
}

/* An argument error for output that overlaps the additional input returns
 * before any write, so the caller's additional input survives. */
TC_TEST(test_overlap_preserves_input)
{
  static TC_DRBG drbg;
  counter_source source = {0, 0, 0};
  TC_random_source entropy = {counter_fill, &source};
  const TC_DRBG_config config = config_for(TC_DRBG_HMAC);
  uint8_t out[32], expected[32];
  size_t i;
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
  for (i = 0; i < sizeof out; ++i)
    out[i] = (uint8_t)(0x40u + i);
  memcpy(expected, out, sizeof out);
  {
    const TC_bytes additional = {out + 8, 8};
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, additional), ==,
                     TC_DRBG_ARGUMENT);
  }
  munit_assert_memory_equal(sizeof out, out, expected);
  /* The same request with disjoint additional input succeeds. */
  {
    const TC_bytes additional = {expected, 8};
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, additional), ==,
                     TC_DRBG_OK);
  }
  /* Overlapping instantiate rejects before wiping the caller's input. */
  {
    TC_DRBG saved;
    memcpy(&saved, &drbg, sizeof saved);
    munit_assert_int(
        TC_DRBG_instantiate(&drbg, &config, entropy, empty, (TC_bytes){(const uint8_t*)&drbg, 8}),
        ==, TC_DRBG_ARGUMENT);
    munit_assert_memory_equal(sizeof drbg, &drbg, &saved);
  }
  TC_DRBG_uninstantiate(&drbg);
  return MUNIT_OK;
}

/* TC_DRBG_random rejects output inside the DRBG without wiping the state,
 * so the generator stays usable. */
TC_TEST(test_random_overlap_keeps_state)
{
  static TC_DRBG drbg;
  counter_source source = {0, 0, 0};
  TC_random_source entropy = {counter_fill, &source};
  const TC_DRBG_config config = config_for(TC_DRBG_HASH);
  uint8_t out[16];
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
  munit_assert_int(TC_DRBG_random(&drbg, (uint8_t*)&drbg, 16), ==, TC_ERROR);
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==, TC_DRBG_OK);
  TC_DRBG_uninstantiate(&drbg);
  return MUNIT_OK;
}

/* A multi-call TC_DRBG_random request whose later chunk reaches into the
 * DRBG is rejected before the first chunk runs. The output stays unchanged
 * and the generator state does not advance. */
TC_TEST(test_random_late_overlap)
{
#if SIZE_MAX > TC_DRBG_MAX_REQUEST_BYTES
  static struct {
    uint8_t lead[TC_DRBG_MAX_REQUEST_BYTES];
    TC_DRBG drbg;
  } layout;
  static TC_DRBG reference;
  counter_source source = {0, 0, 0}, reference_source = {0, 0, 0};
  TC_random_source entropy = {counter_fill, &source};
  TC_random_source reference_entropy = {counter_fill, &reference_source};
  const TC_DRBG_config config = config_for(TC_DRBG_HMAC);
  uint8_t out[16], expected[16];
  size_t i;
  munit_assert_int(TC_DRBG_instantiate(&layout.drbg, &config, entropy, empty, empty), ==,
                   TC_DRBG_OK);
  munit_assert_int(TC_DRBG_instantiate(&reference, &config, reference_entropy, empty, empty), ==,
                   TC_DRBG_OK);
  memset(layout.lead, 0xa5, sizeof layout.lead);
  munit_assert_int(TC_DRBG_random(&layout.drbg, layout.lead, sizeof layout.lead + 16), ==,
                   TC_ERROR);
  for (i = 0; i < sizeof layout.lead; ++i)
    munit_assert_uint8(layout.lead[i], ==, 0xa5);
  munit_assert_int(TC_DRBG_generate(&layout.drbg, (TC_buffer){out, sizeof out}, 0, empty), ==,
                   TC_DRBG_OK);
  munit_assert_int(TC_DRBG_generate(&reference, (TC_buffer){expected, sizeof expected}, 0, empty),
                   ==, TC_DRBG_OK);
  munit_assert_memory_equal(sizeof out, out, expected);
  TC_DRBG_uninstantiate(&layout.drbg);
  TC_DRBG_uninstantiate(&reference);
#else
#endif
  return MUNIT_OK;
}

TC_TEST(test_sticky_primitive_error)
{
#if TC_DRBG_HAVE_CTR
  static TC_DRBG drbg;
  counter_source source = {0, 0, 0};
  TC_random_source entropy = {counter_fill, &source};
  const TC_DRBG_config config = config_for(TC_DRBG_CTR);
  uint8_t out[16];

  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
  /* Corrupt the private mechanism dispatch to model an internal primitive
   * failure without adding a production-only test hook. */
  drbg.mechanism = 0;
  memset(out, 0xa5, sizeof out);
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==,
                   TC_DRBG_ERROR);
  munit_assert_true(tc_test_all_zero(out, sizeof out));
  munit_assert_uint8(drbg.failed, ==, 1);
  memset(out, 0xa5, sizeof out);
  munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){out, sizeof out}, 0, empty), ==,
                   TC_DRBG_ARGUMENT);
  munit_assert_int(TC_DRBG_reseed(&drbg, empty), ==, TC_DRBG_ARGUMENT);
  munit_assert_true(tc_test_all_value(out, sizeof out, 0xa5));
  TC_DRBG_uninstantiate(&drbg);
  munit_assert_true(tc_test_all_zero(&drbg, sizeof drbg));
  munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
  TC_DRBG_uninstantiate(&drbg);
#endif
  return MUNIT_OK;
}

TC_TEST(test_ctr_key_widths)
{
  static const uint8_t key_widths[] = {16, 24, 32};
  static TC_DRBG drbg;
  uint8_t first[32], replay[32];
  for (size_t width_idx = 0; width_idx < sizeof key_widths / sizeof key_widths[0]; ++width_idx) {
    counter_source source = {0, 0, 0};
    TC_random_source entropy = {counter_fill, &source};
    TC_DRBG_config config = config_for(TC_DRBG_CTR);
    config.aes_key_bytes = key_widths[width_idx];
    const TC_DRBG_result status = TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty);
    if (status == TC_DRBG_UNSUPPORTED)
      continue;
    munit_assert_int(status, ==, TC_DRBG_OK);
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){first, sizeof first}, 0, empty), ==,
                     TC_DRBG_OK);
    source.calls = 0;
    munit_assert_int(TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty), ==, TC_DRBG_OK);
    munit_assert_int(TC_DRBG_generate(&drbg, (TC_buffer){replay, sizeof replay}, 0, empty), ==,
                     TC_DRBG_OK);
    munit_assert_memory_equal(sizeof first, first, replay);
    TC_DRBG_uninstantiate(&drbg);
  }
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/input-limits", test_input_limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/lifecycle", test_lifecycle, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/arguments", test_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ctr-without-df", test_ctr_without_df, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ctr-key-widths", test_ctr_key_widths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/entropy-failures", test_entropy_failures, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/reseed-interval", test_reseed_interval, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/random-source", test_random_source, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/random-overlap-keeps-state", test_random_overlap_keeps_state, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {"/random-late-overlap", test_random_late_overlap, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/sticky-primitive-error", test_sticky_primitive_error, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/overlap-preserves-input", test_overlap_preserves_input, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

static const MunitSuite suite = {"/drbg", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char** argv)
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
