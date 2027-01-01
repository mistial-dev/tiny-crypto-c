/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_X509_INTERNAL_H_
#define TC_FFI_X509_INTERNAL_H_
#include "parse_internal.h"
#include "pki_budget_internal.h"
#include <tiny_crypto/x509.h>
#include <tiny_crypto/x509_store.h>
#include <tiny_crypto/x509_trust_anchor.h>

enum { FFI_CERTIFICATE_MAX_OIDS = 128 };

static inline int32_t ffi_x509_reader_storage(TC_FFI_bytes encoded, size_t* work, size_t* layout,
                                              size_t capacity, size_t required)
{
  const int32_t status = ffi_check_layout(encoded, layout, capacity, required);
  if (status != TC_FFI_OK)
    return status;
  if (!work || !tc_internal_ranges_disjoint(layout, capacity * sizeof *layout, work, sizeof *work))
    return TC_FFI_ARGUMENT;
  /* The native reader checks work against encoded before charging the budget. */
  return TC_FFI_OK;
}

static inline TC_bytes ffi_time_fields(const uint32_t* fields)
{
  return (TC_bytes){(const uint8_t*)fields, TC_FFI_X509_TIME_FIELDS * sizeof *fields};
}

static inline void ffi_write_time(size_t* layout, const TC_X509_time* value)
{
  layout[0] = value->year;
  layout[1] = value->month;
  layout[2] = value->day;
  layout[3] = value->hour;
  layout[4] = value->minute;
  layout[5] = value->second;
}

/* Reject truncation before the native calendar checks. */
static inline int ffi_time_fits(uint32_t year, uint32_t month, uint32_t day, uint32_t hour,
                                uint32_t minute, uint32_t second)
{
  return year <= 9999 && month <= 12 && day <= 31 && hour <= 23 && minute <= 59 && second <= 59;
}

static inline int ffi_decode_time(const uint32_t* fields, TC_X509_time* value)
{
  if (!ffi_time_fits(fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]))
    return 0;
  *value = (TC_X509_time){fields[0],          (uint8_t)fields[1], (uint8_t)fields[2],
                          (uint8_t)fields[3], (uint8_t)fields[4], (uint8_t)fields[5]};
  return 1;
}

/* The evaluation time of a trust record whose fields passed ffi_time_fits. */
static inline TC_X509_time ffi_trust_time(const TC_FFI_trust* trust)
{
  return (TC_X509_time){trust->year,          (uint8_t)trust->month,  (uint8_t)trust->day,
                        (uint8_t)trust->hour, (uint8_t)trust->minute, (uint8_t)trust->second};
}

#if TC_X509_EXPOSE_CERTIFICATE_READ && (TC_ENABLE_X509_PATH || TC_ENABLE_CMS_VALIDATION)
/* Load trust->anchors into at most TC_FFI_VALIDATION_MAX_ANCHORS records.
 * Each value is a DER certificate, or a DER TrustAnchorList (RFC 5914) under
 * TC_FFI_TRUST_ANCHOR_LISTS. Each value is charged to work by its length.
 * count changes only on OK. */
static inline TC_result ffi_trust_anchors(const TC_FFI_trust* trust, const TC_TLV_limits* bounds,
                                          const TC_X509_workspace* parser, size_t* work,
                                          TC_X509_store_anchor* anchors, size_t* count)
{
  size_t used = 0;
  for (size_t i = 0; i < trust->anchor_count; ++i) {
    const TC_bytes der = ffi_bytes(trust->anchors[i]);
    if (tc_pki_work_charge(work, der.length) != TC_TLV_OK)
      return TC_RESULT_LIMIT;
    if (trust->path_flags & TC_FFI_TRUST_ANCHOR_LISTS) {
#if TC_ENABLE_TRUST_ANCHOR_FORMAT
      TC_X509_trust_anchor_reader reader;
      TC_X509_store_anchor record;
      TC_TLV_result next = TC_X509_trust_anchor_list_init(&reader, der, bounds, parser);
      while (next == TC_TLV_OK &&
             (next = TC_X509_trust_anchor_next(&reader, &record)) == TC_TLV_OK) {
        if (used == TC_FFI_VALIDATION_MAX_ANCHORS)
          return TC_RESULT_LIMIT;
        anchors[used++] = record;
      }
      if (next != TC_TLV_END)
        return (TC_result)next;
#else
      return TC_RESULT_UNSUPPORTED;
#endif
    } else {
      TC_X509_certificate view;
      TC_result status = TC_X509_read(der, bounds, parser, &view);
      if (status != TC_RESULT_OK)
        return status;
      if (used == TC_FFI_VALIDATION_MAX_ANCHORS)
        return TC_RESULT_LIMIT;
      status = TC_X509_store_anchor_from_certificate(&view, bounds, parser, &anchors[used]);
      if (status != TC_RESULT_OK)
        return status;
      ++used;
    }
  }
  *count = used;
  return TC_RESULT_OK;
}
#endif

#if TC_X509_EXPOSE_CERTIFICATE_READ
/* Parsed fields borrow only the DER, so verification can reuse parsing scratch. */
static inline TC_result ffi_read_certificate(TC_bytes der, const TC_TLV_limits* bounds,
                                             size_t* work, TC_X509_certificate* view)
{
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_bytes oids[FFI_CERTIFICATE_MAX_OIDS];
  const TC_X509_workspace parser = {{frames, TC_FFI_FRAME_COUNT}, oids, FFI_CERTIFICATE_MAX_OIDS};
  if (tc_pki_work_charge(work, der.length) != TC_TLV_OK)
    return TC_RESULT_LIMIT;
  return TC_X509_read(der, bounds, &parser, view);
}
#endif

#endif
