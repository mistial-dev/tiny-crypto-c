/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "support.h"

#define TC_BENCHMARK_CRL                                                                           \
  TC_ENABLE_X509_REVOCATION && TC_ENABLE_X509_CRL_PREPARE_SOURCE && TC_ENABLE_SHA256 &&            \
      ((TC_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS & 4) ||                                         \
       TC_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS == TC_CRL_PREPARE_ALL_ENABLED)

#if TC_BENCHMARK_CRL
#include <tiny_crypto/x509_crl_source.h>
#include "../src/source_internal.h"
#include "../src/x509_crl_internal.h"
#include "crl_fixtures.h"

/* Measure lookup independently of signature and trust checks. */
static TC_bytes encoded;
static TC_X509_crl_target target;
static TC_X509_certificate query;
static TC_X509_crl_record indexed, prepared;
static TC_X509_crl_job* job;
static TC_X509_crl_match match;
static TC_X509_crl_storage state[256];
static uint8_t window[128], metadata[512], entry[256], issuer[64], matched[8];
static TC_TLV_frame frames[16];
static TC_bytes oids[8];
static uint32_t left[32], right[32];
static const TC_X509_crl_prepare_workspace workspace = {{(uint8_t*)state, sizeof state},
                                                        {window, sizeof window},
                                                        {metadata, sizeof metadata},
                                                        {entry, sizeof entry},
                                                        {issuer, sizeof issuer},
                                                        {{frames, 16}, oids, 8},
                                                        {left, right, 32, matched, 8},
                                                        &match,
                                                        1};
static const TC_X509_crl_prepare_options limits = {{8192, 8192, 2048, 16}, 8192, 65536, 8192, 256};
static const TC_X509_crl_record* active;
static int expect_hit;

static TC_status prepare(void)
{
  const TC_source source = {tc_source_memory_read, &encoded, encoded.length};
  size_t work = 1000000;
  job = NULL;
  if (TC_X509_crl_prepare_begin(&source, &target, 1, &limits, &workspace, &work, &job) != TC_TLV_OK)
    return TC_ERROR;
  int complete = 0;
  while (!complete)
    if (TC_X509_crl_prepare_step(job, 16, 512, &work, &complete) != TC_TLV_OK)
      return TC_ERROR;
  if (TC_X509_crl_prepare_finish(job, &prepared) != TC_TLV_OK || prepared.policy != TC_TLV_OK ||
      match.found != expect_hit)
    return TC_ERROR;
  return TC_OK;
}

static TC_status prepare_clear(size_t unused)
{
  (void)unused;
  TC_status status = prepare();
  TC_X509_crl_prepare_clear(job);
  return status;
}

static TC_status lookup(size_t unused)
{
  (void)unused;
  size_t work = 1000000;
  const tc_pki_tree_workspace tree = {frames, 16, &work};
  const tc_x509_crl_decode decode = {&limits.parsing, &tree, &workspace.names, oids, 8};
  TC_X509_crl_match result;
  return tc_x509_crl_find(&active->crl, &active->extensions, &query, &decode, &result) ==
                     TC_TLV_OK &&
                 result.found == expect_hit
             ? TC_OK
             : TC_ERROR;
}

static int run_cases(TC_bytes data, uint8_t entries)
{
  TC_X509_crl_index index;
  size_t work = 1000000;
  encoded = data;
  if (TC_X509_crl_index_init(&encoded, 1, &limits.parsing, &workspace.parsing, &work, &indexed, 1,
                             &index) != TC_TLV_OK ||
      indexed.policy != TC_TLV_OK)
    return 1;
  const uint8_t serials[] = {1, entries, 127};
  const char* positions[] = {"first", "last", "absent"};
  for (size_t i = 0; i < 3; ++i) {
    char label[80];
    target = (TC_X509_crl_target){{serials + i, 1}, indexed.crl.issuer};
    query.issuer = target.issuer;
    query.serial = target.serial;
    expect_hit = i != 2;
    active = &indexed;
    snprintf(label, sizeof label, "CRL %u %s scan", (unsigned)entries, positions[i]);
    if (tc_benchmark_run(label, encoded.length, lookup))
      return 1;
    snprintf(label, sizeof label, "CRL %u %s prepare+clear", (unsigned)entries, positions[i]);
    if (tc_benchmark_run(label, encoded.length, prepare_clear))
      return 1;
    active = &prepared;
    snprintf(label, sizeof label, "CRL %u %s prepared lookup", (unsigned)entries, positions[i]);
    int failed = prepare() != TC_OK || tc_benchmark_run(label, 0, lookup);
    TC_X509_crl_prepare_clear(job);
    if (failed)
      return 1;
  }
  return 0;
}
#endif

int main(void)
{
  tc_benchmark_profile();
#if TC_BENCHMARK_CRL
  return run_cases((TC_bytes){crl8, sizeof crl8}, 8) ||
         run_cases((TC_bytes){crl96, sizeof crl96}, 96);
#else
  puts("CRL preparation with SHA-256 disabled");
  return 0;
#endif
}
