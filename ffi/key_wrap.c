/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes_kw.h>
#include "internal.h"
#include "internal_ffi.h"
#if TC_AES_ENABLE_KW
#include "aes_kw_size_internal.h"
#endif

size_t TC_FFI_CALL TC_FFI_key_wrap_size(uint32_t mode, size_t length)
{
#if TC_AES_ENABLE_KW
  if (mode == TC_FFI_AES_KW || mode == TC_FFI_AES_KWP)
    return tc_aes_kw_wrap_size(length, mode == TC_FFI_AES_KWP);
#else
  (void)mode;
  (void)length;
#endif
  return 0;
}

size_t TC_FFI_CALL TC_FFI_key_unwrap_size(uint32_t mode, size_t length)
{
#if TC_AES_ENABLE_KW
  if (mode == TC_FFI_AES_KW || mode == TC_FFI_AES_KWP)
    return tc_aes_kw_unwrap_size(length, mode == TC_FFI_AES_KWP);
#else
  (void)mode;
  (void)length;
#endif
  return 0;
}

static uint32_t key_width_allowed(uint32_t mode, size_t length, unsigned kw, unsigned kwp)
{
  const unsigned widths = mode == TC_FFI_AES_KW ? kw : mode == TC_FFI_AES_KWP ? kwp : 0;
  return TC_AES_WIDTH_ALLOWED(widths, length) ? 1u : 0u;
}

uint32_t TC_FFI_CALL TC_FFI_key_can_wrap(uint32_t mode, size_t kek_length)
{
  return key_width_allowed(mode, kek_length, TC_AES_KW_WRAP_MASK, TC_AES_KWP_WRAP_MASK);
}

uint32_t TC_FFI_CALL TC_FFI_key_can_unwrap(uint32_t mode, size_t kek_length)
{
  return key_width_allowed(mode, kek_length, TC_AES_KW_UNWRAP_MASK, TC_AES_KWP_UNWRAP_MASK);
}

int32_t TC_FFI_CALL TC_FFI_key_wrap(uint32_t mode, TC_FFI_bytes kek, TC_FFI_bytes data,
                                    TC_FFI_buffer output)
{
  if (!TC_FFI_key_can_wrap(mode, kek.length))
    return TC_FFI_UNSUPPORTED;
  const size_t required = TC_FFI_key_wrap_size(mode, data.length);
  if (!required || !kek.data || !data.data || !output.data)
    return TC_FFI_ARGUMENT;
  if (output.capacity < required)
    return TC_FFI_LIMIT;
#if TC_AES_KW_WRAP_MASK
  if (mode == TC_FFI_AES_KW)
    return ffi_result(TC_AES_KW_wrap(ffi_bytes(kek), ffi_bytes(data), ffi_output(output)));
#endif
#if TC_AES_KWP_WRAP_MASK
  if (mode == TC_FFI_AES_KWP)
    return ffi_result(TC_AES_KWP_wrap(ffi_bytes(kek), ffi_bytes(data), ffi_output(output)));
#endif
  return TC_FFI_UNSUPPORTED;
}

int32_t TC_FFI_CALL TC_FFI_key_unwrap(uint32_t mode, TC_FFI_bytes kek, TC_FFI_bytes data,
                                      TC_FFI_buffer output, size_t* written)
{
  if (!TC_FFI_key_can_unwrap(mode, kek.length))
    return TC_FFI_UNSUPPORTED;
  const size_t required = TC_FFI_key_unwrap_size(mode, data.length);
  const TC_bytes count = {(const uint8_t*)written, sizeof *written};
  const TC_bytes inputs[] = {ffi_bytes(kek), ffi_bytes(data), {output.data, output.capacity}};
  if (!required || !output.data || !tc_internal_writes_disjoint(&count, 1, inputs, 3))
    return TC_FFI_ARGUMENT;
  if (output.capacity < required)
    return TC_FFI_LIMIT;
#if TC_AES_KW_UNWRAP_MASK
  if (mode == TC_FFI_AES_KW) {
    const TC_status status = TC_AES_KW_unwrap(inputs[0], inputs[1], ffi_output(output));
    if (status == TC_OK)
      *written = required;
    return ffi_result(status);
  }
#endif
#if TC_AES_KWP_UNWRAP_MASK
  if (mode == TC_FFI_AES_KWP)
    return ffi_result(TC_AES_KWP_unwrap(inputs[0], inputs[1], ffi_output(output), written));
#endif
  return TC_FFI_UNSUPPORTED;
}
