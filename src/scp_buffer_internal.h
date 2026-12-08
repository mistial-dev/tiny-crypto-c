/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_SCP_BUFFER_INTERNAL_H_
#define TC_SCP_BUFFER_INTERNAL_H_

#include <tiny_crypto/scp.h>
#include "internal.h"

/* A valid empty span has zero capacity. Reject malformed spans before
 * reporting capacity so callers can distinguish retryable short storage. */
static inline TC_SCP_result tc_scp_output_check(TC_buffer output, size_t required)
{
  if (!tc_internal_span_valid(output.data, output.capacity))
    return TC_SCP_ARGUMENT;
  return output.capacity < required ? TC_SCP_LIMIT : TC_SCP_OK;
}

#endif
