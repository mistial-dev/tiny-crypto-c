/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_INTERNAL_FFI_H_
#define TC_INTERNAL_FFI_H_
#include <tiny_crypto/common.h>
#include <tiny_crypto/ffi.h>

static inline int32_t ffi_result(TC_result result)
{
  switch (result) {
  case TC_RESULT_OK:
    return TC_FFI_OK;
  case TC_RESULT_INVALID:
    return TC_FFI_INVALID;
  case TC_RESULT_ARGUMENT:
    return TC_FFI_ARGUMENT;
  case TC_RESULT_UNSUPPORTED:
    return TC_FFI_UNSUPPORTED;
  case TC_RESULT_LIMIT:
    return TC_FFI_LIMIT;
  default:
    return TC_FFI_ERROR;
  }
}
#endif
