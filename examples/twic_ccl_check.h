/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef EXAMPLE_TWIC_CCL_CHECK_H_
#define EXAMPLE_TWIC_CCL_CHECK_H_
#include <tiny_crypto/twic_ccl.h>

/* Check one held CCL snapshot for freshness, then look up the FASC-N. listed
 * is meaningful only on OK. */
static inline TC_TWIC_CCL_result example_twic_ccl_lookup(const TC_TWIC_CCL_snapshot* snapshot,
                                                         const TC_TWIC_CCL_freshness_policy* policy,
                                                         TC_bytes fascn, size_t max_reads,
                                                         int* listed)
{
  TC_TWIC_CCL_result status = TC_TWIC_CCL_check_freshness(&snapshot->metadata, policy);
  if (status == TC_TWIC_CCL_OK)
    status = TC_TWIC_CCL_snapshot_contains(snapshot, fascn, max_reads, listed);
  return status;
}

#endif
