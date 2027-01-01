/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef EXAMPLE_CRL_PREPARE_H_
#define EXAMPLE_CRL_PREPARE_H_
#include <tiny_crypto/x509_crl_source.h>

/* Work, entry and byte bounds of each preparation step. */
typedef struct {
  size_t work, entries, bytes;
} ExampleCRLStep;

/* Scan one CRL source for targets into record. The whole CRL is read in
 * window_bytes pieces: every byte at most a few times, and at most one entry
 * per two bytes. *job stays valid for TC_X509_crl_prepare_clear. */
static inline TC_TLV_result
example_crl_prepare(const TC_source* source, const TC_X509_crl_target* targets, size_t target_count,
                    const TC_TLV_limits* limits, const TC_X509_crl_prepare_workspace* workspace,
                    size_t window_bytes, size_t metadata_bytes, const ExampleCRLStep* step,
                    TC_X509_crl_job** job, TC_X509_crl_record* record)
{
  const uint64_t length = source->length;
  const TC_X509_crl_prepare_options options = {*limits, length, length * 3 + window_bytes,
                                               length + metadata_bytes, length / 2 + 1};
  size_t work = step->work;
  TC_TLV_result status =
      TC_X509_crl_prepare_begin(source, targets, target_count, &options, workspace, &work, job);
  int complete = 0;
  while (status == TC_TLV_OK && !complete) {
    work = step->work;
    status = TC_X509_crl_prepare_step(*job, step->entries, step->bytes, &work, &complete);
  }
  return status == TC_TLV_OK ? TC_X509_crl_prepare_finish(*job, record) : status;
}
#endif
