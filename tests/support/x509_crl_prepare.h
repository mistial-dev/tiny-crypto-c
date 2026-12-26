/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Source-backed CRL preparation shared by the revocation tests. */
#ifndef TC_TEST_SUPPORT_X509_CRL_PREPARE_H_
#define TC_TEST_SUPPORT_X509_CRL_PREPARE_H_
#include <tiny_crypto/x509_crl_source.h>
#include "../../src/source_internal.h"
#include "munit.h"

/* Prepare one in-memory CRL through the source path. The returned job owns
 * the record's digest and matches until TC_X509_crl_prepare_clear. */
static inline TC_X509_crl_job* prepare_crl_record(const TC_bytes* encoded,
                                                  const TC_X509_crl_target* targets, size_t count,
                                                  const TC_X509_crl_prepare_options* options,
                                                  const TC_X509_crl_prepare_workspace* workspace,
                                                  TC_X509_crl_record* out)
{
  TC_bytes bytes = *encoded;
  const TC_source source = {tc_source_memory_read, &bytes, bytes.length};
  TC_X509_crl_job* job = NULL;
  size_t work = 60000;
  munit_assert_int(
      TC_X509_crl_prepare_begin(&source, targets, count, options, workspace, &work, &job), ==,
      TC_TLV_OK);
  int complete = 0;
  while (!complete) {
    work = 60000;
    munit_assert_int(TC_X509_crl_prepare_step(job, 4, 128, &work, &complete), ==, TC_TLV_OK);
  }
  munit_assert_int(TC_X509_crl_prepare_finish(job, out), ==, TC_TLV_OK);
  return job;
}

#endif
