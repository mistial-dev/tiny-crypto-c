/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_MAC_INTERNAL_H_
#define TC_FFI_MAC_INTERNAL_H_
#include <tiny_crypto/ffi.h>
#include "kmac_internal.h"

/* A short-tag request in a build without the footgun switch. */
static inline int ffi_short_tag_closed(uint32_t policy)
{
#if TC_FOOTGUN_SHORT_TAGS
  (void)policy;
  return 0;
#else
  return policy == TC_FFI_MAC_SHORT;
#endif
}

static inline int ffi_kmac_tag_valid(uint32_t policy, const uint8_t* tag, size_t length)
{
  return policy <= TC_FFI_MAC_SHORT && tc_kmac_span(tag, length) &&
         tc_kmac_tag_length_allowed(length, policy == TC_FFI_MAC_SHORT);
}
#endif
