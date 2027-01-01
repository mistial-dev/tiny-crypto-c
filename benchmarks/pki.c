/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "support.h"
#include <string.h>
#include "pki_fixtures.h"

#if TC_ENABLE_X509
static const uint8_t* certificate_data;
static TC_status x509(size_t length)
{
  TC_X509_certificate certificate;
  TC_TLV_frame frames[8];
  TC_bytes oids[8];
  TC_X509_workspace workspace = {{frames, 8}, oids, 8};
  const TC_TLV_limits limits = {4096, 4096, 128, 8};
  TC_TLV_result result =
      TC_X509_read((TC_bytes){certificate_data, length}, &limits, &workspace, &certificate);
  tc_benchmark_consume(&certificate);
  return result == TC_TLV_OK ? TC_OK : TC_ERROR;
}
#endif
#if TC_ENABLE_PIV_CHUID
/* The unsigned CHUID footgun needs TINY_CRYPTO_FOOTGUN_UNSIGNED_CHUID=ON. */
#if TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED
static TC_status twic_unsigned(size_t length)
{
  TC_PIV_CHUID value;
  TC_TLV_result result =
      TC_PIV_CHUID_read((TC_bytes){fixture_twic_unsigned, length}, TC_PIV_CHUID_CONTAINER,
                        TC_CHUID_PROFILE_TWIC_UNSIGNED, &value);
  tc_benchmark_consume(&value);
  return result == TC_TLV_OK ? TC_OK : TC_ERROR;
}
#endif
static TC_status chuid(size_t length)
{
  TC_PIV_CHUID value;
  TC_TLV_result result = TC_PIV_CHUID_read((TC_bytes){fixture_chuid, length},
                                           TC_PIV_CHUID_CONTAINER, TC_CHUID_PROFILE_PIV, &value);
  tc_benchmark_consume(&value);
  return result == TC_TLV_OK ? TC_OK : TC_ERROR;
}
#endif

#if TC_ENABLE_EAC_CVC
static const uint8_t* eac_data;
static int eac_inherited;
static TC_status eac(size_t length)
{
  TC_EAC_CVC value;
  TC_EAC_CVC_public_key domain;
  TC_TLV_frame frames[8];
  TC_EAC_CVC_workspace workspace = {{frames, 8}};
  const TC_TLV_limits limits = {4096, 4096, 128, 8};
  if (TC_EAC_CVC_read((TC_bytes){eac_data, length}, &limits, &workspace, &value) != TC_TLV_OK)
    return TC_ERROR;
  if (eac_inherited) {
    if (TC_EAC_CVC_public_key_read((TC_bytes){fixture_eac_domain, sizeof fixture_eac_domain},
                                   &limits, &domain) != TC_TLV_OK ||
        TC_EAC_CVC_check_encoding(&value, &domain, &domain) != TC_TLV_OK)
      return TC_ERROR;
  }
  tc_benchmark_consume(&value);
  return TC_OK;
}
#endif
#if TC_ENABLE_PIV_CVC
static TC_status cvc(size_t length)
{
  TC_PIV_CVC value;
  TC_TLV_result result = TC_PIV_CVC_read((TC_bytes){fixture_cvc, length}, &value);
  tc_benchmark_consume(&value);
  return result == TC_TLV_OK ? TC_OK : TC_ERROR;
}
#endif

#if TC_ENABLE_X509_PATH
#include <tiny_crypto/x509_path.h>

/* Isolate issuer search from public-key arithmetic. Every signature is rejected. */
static TC_X509_signature_result reject_signature(void* context, const TC_bytes* message,
                                                 size_t count, const TC_DER_algorithm* algorithm,
                                                 TC_bytes signature, const TC_X509_public_key* key,
                                                 size_t* work)
{
  (void)message;
  (void)count;
  (void)algorithm;
  (void)signature;
  (void)key;
  (void)work;
  ++*(size_t*)context;
  return TC_X509_SIGNATURE_INVALID;
}

static TC_X509_store_source source;
static size_t checks, expected_checks;
static TC_status issuer_search(size_t length)
{
  static TC_TLV_frame frames[16];
  static TC_bytes oids[16], policies[8], path[2];
  static uint32_t left[32], right[32];
  static uint8_t matched[8];
  static TC_X509_policy_node nodes[8];
  static TC_X509_policy_edge edges[8];
  static TC_X509_policy_expected expected[8];
  static TC_X509_policy_mapping mappings[8];
  static TC_X509_certificate certificates[2];
  static TC_X509_extension_summary summaries[2];
  static TC_X509_search_frame stack[2];
  const TC_X509_path_workspace validation =
      TC_X509_PATH_WORKSPACE_INIT(frames, oids, left, right, matched, nodes, edges, expected,
                                  mappings, policies, certificates, summaries);
  const TC_X509_search_workspace search = {path, stack, 2};
  TC_X509_path_options options = {0};
  TC_X509_search_report report;
  options.at = (TC_X509_time){2026, 1, 1, 0, 0, 0};
  options.parsing = (TC_TLV_limits){4096, 4096, 128, 16};
  options.max_certificates = 2;
  options.max_input = 4096;
  options.max_work = 1000000;
  options.signatures = (TC_X509_signature_provider){reject_signature, &checks, NULL};
  checks = 0;
  TC_X509_path_status status = TC_X509_path_build((TC_bytes){fixture_ec, length}, &source, &options,
                                                  &validation, &search, &report);
  return status == TC_X509_PATH_INVALID && checks == expected_checks ? TC_OK : TC_ERROR;
}

static int bench_search(void)
{
  TC_bytes candidates[16];
  TC_X509_store_anchor anchor = {0};
  anchor.trust.name = (TC_bytes){fixture_other_name, sizeof fixture_other_name};
  TC_X509_store_array records = {candidates, 16, &anchor, 1};
  if (TC_X509_store_array_source(&records, &source) != TC_TLV_OK)
    return 1;
  for (size_t i = 0; i < 16; ++i)
    candidates[i] = (TC_bytes){fixture_unrelated, sizeof fixture_unrelated};
  expected_checks = 0;
  if (tc_benchmark_run("X.509 search 16 unrelated", sizeof fixture_ec, issuer_search))
    return 1;
  for (size_t i = 0; i < 16; ++i)
    candidates[i] = (TC_bytes){fixture_rsa, sizeof fixture_rsa};
  expected_checks = 16;
  return tc_benchmark_run("X.509 search 16 same-name rejects", sizeof fixture_ec, issuer_search);
}
#endif

#if TC_ENABLE_CMS && TC_SHA256_PUBLIC_ONESHOT
#include <tiny_crypto/cms.h>

static TC_bytes content;
static uint8_t content_digest[32];

static TC_status cms_digest(size_t length)
{
  TC_TLV_frame frames[8];
  const TC_TLV_limits limits = {65535, 65535, 1024, 8};
  size_t work = 100000;
  (void)length;
  return TC_CMS_content_digest(content, TC_HASH_SHA256, &limits, (TC_TLV_frames){frames, 8}, &work,
                               (TC_buffer){content_digest, sizeof content_digest}) == TC_TLV_OK
             ? TC_OK
             : TC_ERROR;
}

#if TC_SHA512_PUBLIC_ONESHOT
/* Parse two SignerInfos and check their content bindings. The fixture signatures
 * are placeholders. This measures neither signature verification nor trust. */
typedef struct {
  TC_bytes encoded;
  int attached, distinct;
} cms_case;

static const cms_case* selected_cms;
static int reuse_digest;

static TC_status cms_signers(size_t length)
{
  const TC_CMS_verification_policy policy = {0};
  const TC_TLV_limits limits = {8192, 8192, 256, 16};
  TC_TLV_frame storage[16];
  const TC_TLV_frames frames = {storage, 16};
  TC_CMS_signed_data data;
  TC_TLV_reader reader;
  TC_CMS_signer_info signer;
  TC_hash_algorithm previous = TC_HASH_UNKNOWN;
  uint8_t digest[TC_SHA512_DIGESTLEN];
  size_t work = 100000;
  if (length != sizeof fixture_cms_payload ||
      TC_CMS_signed_data_read(selected_cms->encoded, &policy, &limits, frames, &work, &data) !=
          TC_TLV_OK ||
      data.has_content != selected_cms->attached ||
      TC_CMS_signers_init(data.signers, &policy, &limits, frames, &work, &reader) != TC_TLV_OK)
    return TC_ERROR;
  for (unsigned i = 0; i < 2; ++i) {
    TC_CMS_signed_attributes attributes;
    TC_hash_algorithm hash;
    int matched = 0;
    if (TC_CMS_signer_next(&reader, frames, &work, &signer) != TC_TLV_OK ||
        TC_CMS_digest_algorithms_check(&data, &signer.digest_algorithm, &limits, frames, &work,
                                       &hash) != TC_TLV_OK ||
        (hash != TC_HASH_SHA256 && hash != TC_HASH_SHA512) ||
        (i && (previous != hash) != selected_cms->distinct) ||
        TC_CMS_signed_attributes_read(signer.signed_attributes, &policy, &limits, frames, &work,
                                      &attributes) != TC_TLV_OK)
      return TC_ERROR;
    if (!reuse_digest || hash != previous) {
      if (data.has_content) {
        if (TC_CMS_content_digest(data.content, hash, &limits, frames, &work,
                                  (TC_buffer){digest, sizeof digest}) != TC_TLV_OK)
          return TC_ERROR;
      } else {
        const TC_bytes input = {fixture_cms_payload, length};
        if ((hash == TC_HASH_SHA256 ? TC_SHA256_digest(input, digest)
                                    : TC_SHA512_digest(input, digest)) != TC_OK)
          return TC_ERROR;
      }
      previous = hash;
    }
    const TC_bytes actual = {digest,
                             hash == TC_HASH_SHA256 ? TC_SHA256_DIGESTLEN : TC_SHA512_DIGESTLEN};
    if (TC_CMS_content_digest_check(&attributes, data.content_type, hash, actual, &work,
                                    &matched) != TC_TLV_OK ||
        !matched)
      return TC_ERROR;
  }
  return TC_CMS_signer_next(&reader, frames, &work, &signer) == TC_TLV_END ? TC_OK : TC_ERROR;
}

static int bench_cms_signers(void)
{
  static const cms_case cases[] = {
      {{fixture_cms_attached_shared, sizeof fixture_cms_attached_shared}, 1, 0},
      {{fixture_cms_attached_distinct, sizeof fixture_cms_attached_distinct}, 1, 1},
      {{fixture_cms_detached_shared, sizeof fixture_cms_detached_shared}, 0, 0},
      {{fixture_cms_detached_distinct, sizeof fixture_cms_detached_distinct}, 0, 1}};
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
    selected_cms = &cases[i];
    for (reuse_digest = 0; reuse_digest <= 1; ++reuse_digest) {
      char label[80];
      snprintf(label, sizeof label, "CMS two signers %s %s %s",
               selected_cms->attached ? "attached" : "detached",
               selected_cms->distinct ? "distinct" : "shared",
               reuse_digest ? "reuse" : "recompute");
      if (tc_benchmark_run(label, sizeof fixture_cms_payload, cms_signers))
        return 1;
    }
  }
  return 0;
}
#endif

static int bench_content(void)
{
  static const uint8_t primitive[] = {4, 3, 'a', 'b', 'c'};
  static const uint8_t fragmented[] = {0x24, 9, 4, 1, 'a', 4, 1, 'b', 4, 1, 'c'};
  uint8_t reference[32];
  if (TC_SHA256_digest((TC_bytes){primitive + 2, 3}, reference) != TC_OK)
    return 1;
  content = (TC_bytes){primitive, sizeof primitive};
  if (cms_digest(3) != TC_OK || memcmp(reference, content_digest, sizeof reference) ||
      tc_benchmark_run("CMS SHA-256 primitive", 3, cms_digest))
    return 1;
  content = (TC_bytes){fragmented, sizeof fragmented};
  return cms_digest(3) != TC_OK || memcmp(reference, content_digest, sizeof reference) ||
         tc_benchmark_run("CMS SHA-256 fragmented", 3, cms_digest);
}
#endif

#if TC_X509_NEEDS_CRL_READ && TC_SHA256_PUBLIC_ONESHOT
#include "../src/source_hash_internal.h"

/* The physical window and the logical step are independent caller limits. */
static size_t window_bytes, step_bytes;
static uint8_t source_digest[32];
static const uint8_t payload[4097] = {1, 2, 3};
static TC_status source_sha256(size_t length)
{
  TC_bytes input = {payload, length};
  TC_source memory = {tc_source_memory_read, &input, length};
  uint8_t window[512];
  tc_source_reader reader;
  tc_source_hash state;
  const size_t reads = (length + window_bytes - 1) / window_bytes;
  if (tc_source_reader_init(&reader, &memory, (TC_buffer){window, window_bytes}, length, reads) !=
          TC_RESULT_OK ||
      tc_source_hash_init(&state, &reader, TC_HASH_SHA256, 0, length) != TC_RESULT_OK)
    return TC_ERROR;
  int complete = 0;
  while (!complete)
    if (tc_source_hash_step(&state, step_bytes, &complete) != TC_RESULT_OK)
      return TC_ERROR;
  if (tc_source_hash_final(&state, (TC_buffer){source_digest, sizeof source_digest}) !=
          TC_RESULT_OK ||
      reader.reads_remaining || reader.bytes_remaining)
    return TC_ERROR;
  return TC_OK;
}

static int bench_source(void)
{
  static const size_t windows[] = {16, 64, 512};
  static const size_t steps[] = {31, 512};
  uint8_t reference[32];
  if (TC_SHA256_digest((TC_bytes){payload, sizeof payload}, reference) != TC_OK)
    return 1;
  for (size_t i = 0; i < sizeof windows / sizeof windows[0]; ++i)
    for (size_t j = 0; j < sizeof steps / sizeof steps[0]; ++j) {
      char label[80];
      window_bytes = windows[i];
      step_bytes = steps[j];
      snprintf(label, sizeof label, "Source SHA-256 window=%zu step=%zu reads=%zu", window_bytes,
               step_bytes, (sizeof payload + window_bytes - 1) / window_bytes);
      if (source_sha256(sizeof payload) != TC_OK ||
          memcmp(source_digest, reference, sizeof reference) ||
          tc_benchmark_run(label, sizeof payload, source_sha256))
        return 1;
    }
  return 0;
}
#endif

int main(void)
{
  tc_benchmark_profile();
#if TC_X509_NEEDS_CRL_READ && TC_SHA256_PUBLIC_ONESHOT
  if (bench_source())
    return 1;
#endif
#if TC_ENABLE_CMS && TC_SHA256_PUBLIC_ONESHOT
  if (bench_content())
    return 1;
#if TC_SHA512_PUBLIC_ONESHOT
  if (bench_cms_signers())
    return 1;
#endif
#endif
#if TC_ENABLE_X509_PATH
  if (bench_search())
    return 1;
#endif
#if TC_ENABLE_X509
  certificate_data = fixture_rsa;
  if (tc_benchmark_run("X.509 RSA-2048", sizeof fixture_rsa, x509))
    return 1;
  certificate_data = fixture_ec;
  if (tc_benchmark_run("X.509 EC P-256", sizeof fixture_ec, x509))
    return 1;
#endif
#if TC_ENABLE_PIV_CHUID
  if (tc_benchmark_run("PIV CHUID", sizeof fixture_chuid, chuid))
    return 1;
#if TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED
  if (tc_benchmark_run("TWIC unsigned CHUID", sizeof fixture_twic_unsigned, twic_unsigned))
    return 1;
#endif
#endif
#if TC_ENABLE_PIV_CVC
  if (tc_benchmark_run("PIV CVC", sizeof fixture_cvc, cvc))
    return 1;
#endif
#if TC_ENABLE_EAC_CVC
  eac_data = fixture_eac_rsa;
  eac_inherited = 0;
  if (tc_benchmark_run("EAC RSA-2048", sizeof fixture_eac_rsa, eac))
    return 1;
  eac_data = fixture_eac_ec;
  if (tc_benchmark_run("EAC explicit EC-256", sizeof fixture_eac_ec, eac))
    return 1;
  eac_data = fixture_eac_inherited;
  eac_inherited = 1;
  if (tc_benchmark_run("EAC inherited EC with encoding checks", sizeof fixture_eac_inherited, eac))
    return 1;
#endif
#if !TC_ENABLE_X509 && !TC_ENABLE_PIV_CHUID && !TC_ENABLE_PIV_CVC && !TC_ENABLE_EAC_CVC
  puts("X.509 and PIV parsing disabled");
#endif
  return 0;
}
