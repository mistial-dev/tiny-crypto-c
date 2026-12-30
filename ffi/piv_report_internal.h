/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_PIV_REPORT_INTERNAL_H_
#define TC_FFI_PIV_REPORT_INTERNAL_H_
#include <tiny_crypto/validation.h>
#include <tiny_crypto/ffi.h>
#include "internal_ffi.h"

/* Check one trust context of a card check without writing anything or charging
 * work: the validation workspace, the trust inputs and their separation from
 * writes and others. others names further writable storage that the trust inputs
 * and the validation workspace stay clear of. Either entry can be NULL. */
int32_t ffi_piv_report_inputs(TC_FFI_bytes input, const TC_FFI_trust* trust,
                              const TC_FFI_workspace* validation,
                              const TC_bytes writes[FFI_VALIDATION_WRITES],
                              const TC_FFI_workspace* const others[2]);

/* Prepare a context that ffi_piv_report_inputs accepted. A failure clears the
 * validation workspace. */
int32_t ffi_piv_report_context(const TC_FFI_trust* trust, const TC_FFI_workspace* validation,
                               uint32_t signing_certificate, size_t* work,
                               const TC_validation_context** context);
#endif
