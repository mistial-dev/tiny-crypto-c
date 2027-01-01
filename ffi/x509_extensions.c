/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "parse_internal.h"
#include <tiny_crypto/x509.h>

#if TC_X509_EXT_SELECTED(BASIC_CONSTRAINTS) || TC_X509_EXT_SELECTED(KEY_USAGE) ||                  \
    TC_X509_EXT_SELECTED(SUBJECT_KEY_ID) || TC_X509_EXT_SELECTED(AUTHORITY_KEY_ID) ||              \
    TC_X509_EXT_SELECTED(POLICY_CONSTRAINTS) || TC_X509_EXT_SELECTED(NAME_CONSTRAINTS)
/* Read one extension value and publish its layout on success. */
static int32_t read_extension(TC_FFI_bytes encoded, TC_FFI_limits limits, size_t* layout,
                              size_t capacity, size_t entries,
                              TC_result (*read)(TC_bytes, const TC_TLV_limits*, size_t*))
{
  const int32_t status = ffi_check_layout(encoded, layout, capacity, entries);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  return ffi_result(read(ffi_bytes(encoded), &bounds, layout));
}
#endif

#if TC_X509_EXT_SELECTED(BASIC_CONSTRAINTS)
static TC_result basic_constraints_fields(TC_bytes input, const TC_TLV_limits* bounds,
                                          size_t* layout)
{
  TC_X509_basic_constraints value = {0};
  const TC_result result = (TC_result)TC_X509_basic_constraints_read(input, bounds, &value);
  if (result != TC_RESULT_OK)
    return result;
  layout[0] = (size_t)value.ca;
  layout[1] = (size_t)value.has_path_length;
  layout[2] = value.path_length;
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_basic_constraints_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                       size_t* layout, size_t capacity)
{
#if TC_X509_EXT_SELECTED(BASIC_CONSTRAINTS)
  return read_extension(encoded, limits, layout, capacity, TC_FFI_X509_BASIC_ENTRIES,
                        basic_constraints_fields);
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_X509_EXT_SELECTED(KEY_USAGE)
static TC_result key_usage_fields(TC_bytes input, const TC_TLV_limits* bounds, size_t* layout)
{
  uint16_t value = 0;
  const TC_result result = (TC_result)TC_X509_key_usage_read(input, bounds, &value);
  if (result != TC_RESULT_OK)
    return result;
  layout[0] = value;
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_key_usage_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                               size_t* layout, size_t capacity)
{
#if TC_X509_EXT_SELECTED(KEY_USAGE)
  return read_extension(encoded, limits, layout, capacity, TC_FFI_X509_USAGE_ENTRIES,
                        key_usage_fields);
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_X509_EXT_SELECTED(SUBJECT_KEY_ID)
static TC_result subject_key_identifier_fields(TC_bytes input, const TC_TLV_limits* bounds,
                                               size_t* layout)
{
  TC_bytes value = {0};
  const TC_result result = (TC_result)TC_X509_subject_key_identifier_read(input, bounds, &value);
  if (result != TC_RESULT_OK)
    return result;
  ffi_fields(input.data, &value, 1, layout);
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_subject_key_identifier_read(TC_FFI_bytes encoded,
                                                            TC_FFI_limits limits, size_t* layout,
                                                            size_t capacity)
{
#if TC_X509_EXT_SELECTED(SUBJECT_KEY_ID)
  return read_extension(encoded, limits, layout, capacity, TC_FFI_X509_SKI_ENTRIES,
                        subject_key_identifier_fields);
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_X509_EXT_SELECTED(AUTHORITY_KEY_ID)
static TC_result authority_key_identifier_fields(TC_bytes input, const TC_TLV_limits* bounds,
                                                 size_t* layout)
{
  TC_X509_authority_key_identifier value = {0};
  const TC_result result = (TC_result)TC_X509_authority_key_identifier_read(input, bounds, &value);
  if (result != TC_RESULT_OK)
    return result;
  const TC_bytes fields[] = {value.key_identifier, value.issuer, value.serial};
  ffi_fields(input.data, fields, 3, layout);
  layout[6] = (size_t)value.has_key_identifier;
  layout[7] = (size_t)value.serial_negative;
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_authority_key_identifier_read(TC_FFI_bytes encoded,
                                                              TC_FFI_limits limits, size_t* layout,
                                                              size_t capacity)
{
#if TC_X509_EXT_SELECTED(AUTHORITY_KEY_ID)
  return read_extension(encoded, limits, layout, capacity, TC_FFI_X509_AKI_ENTRIES,
                        authority_key_identifier_fields);
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_X509_EXT_SELECTED(POLICY_CONSTRAINTS)
static TC_result policy_constraints_fields(TC_bytes input, const TC_TLV_limits* bounds,
                                           size_t* layout)
{
  TC_X509_policy_constraints value = {0};
  const TC_result result = (TC_result)TC_X509_policy_constraints_read(input, bounds, &value);
  if (result != TC_RESULT_OK)
    return result;
  layout[0] = (size_t)value.has_require_explicit_policy;
  layout[1] = value.require_explicit_policy;
  layout[2] = (size_t)value.has_inhibit_policy_mapping;
  layout[3] = value.inhibit_policy_mapping;
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_policy_constraints_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                        size_t* layout, size_t capacity)
{
#if TC_X509_EXT_SELECTED(POLICY_CONSTRAINTS)
  return read_extension(encoded, limits, layout, capacity, TC_FFI_X509_POLICY_ENTRIES,
                        policy_constraints_fields);
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_X509_EXT_SELECTED(NAME_CONSTRAINTS)
static TC_result name_constraints_fields(TC_bytes input, const TC_TLV_limits* bounds,
                                         size_t* layout)
{
  TC_X509_name_constraints value = {0};
  const TC_result result = (TC_result)TC_X509_name_constraints_read(input, bounds, &value);
  if (result != TC_RESULT_OK)
    return result;
  const TC_bytes fields[] = {value.permitted, value.excluded};
  ffi_fields(input.data, fields, 2, layout);
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_name_constraints_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                      size_t* layout, size_t capacity)
{
#if TC_X509_EXT_SELECTED(NAME_CONSTRAINTS)
  return read_extension(encoded, limits, layout, capacity, TC_FFI_X509_NAMES_ENTRIES,
                        name_constraints_fields);
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
