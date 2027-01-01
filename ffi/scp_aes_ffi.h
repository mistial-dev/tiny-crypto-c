/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_SCP_AES_INTERNAL_H_
#define TC_FFI_SCP_AES_INTERNAL_H_
#include "internal_ffi.h"
#include "scp_aes_message_internal.h"

#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
/* OK when the workspace holds a session of protocol. minimum is the size of the
 * smallest session of that protocol. */
static inline int32_t ffi_scp_session_status(const TC_FFI_workspace* workspace, uint32_t protocol,
                                             size_t alignment, size_t minimum)
{
  if (ffi_workspace_valid(workspace, alignment) &&
      tc_scp_aes_session_get(ffi_buffer(*workspace), protocol))
    return TC_FFI_OK;
  return ffi_no_object(workspace, alignment, minimum);
}
#endif
#endif
