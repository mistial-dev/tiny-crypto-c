/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_PIV_REPORT_INTERNAL_H_
#define TC_FFI_PIV_REPORT_INTERNAL_H_
#include <tiny_crypto/validation.h>
#include <tiny_crypto/ffi.h>
#include "internal_ffi.h"

/* others names further writable storage that the trust inputs and the
 * validation workspace stay clear of. Either entry can be NULL. */
int32_t ffi_piv_report_context(TC_FFI_bytes input, const TC_FFI_trust* trust,
                               const TC_FFI_workspace* validation,
                               TC_bytes writes[FFI_VALIDATION_WRITES],
                               const TC_FFI_workspace* const others[2],
                               uint32_t signing_certificate, size_t* work,
                               const TC_validation_context** context);
#endif
