/* SPDX-FileCopyrightText: Mistial Dev */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/lrp.h>
#include "internal_ffi.h"

#if TC_ENABLE_LRP
static TC_result prepare(struct TC_LRP_ctx* ctx, TC_FFI_bytes key, uint32_t index,
                         const uint8_t* output, size_t length)
{
  if (!tc_internal_ranges_disjoint(key.data, key.length, output, length))
    return TC_RESULT_ARGUMENT;
  return TC_LRP_init(ctx, (TC_bytes){key.data, key.length}, (unsigned)index);
}
#endif

int32_t TC_FFI_CALL TC_FFI_lrp_eval(TC_FFI_bytes key, uint32_t index, TC_FFI_bytes input,
                                    size_t nibbles, uint32_t finalize, TC_FFI_buffer output)
{
#if TC_ENABLE_LRP
  if (finalize > 1)
    return TC_FFI_ARGUMENT;
  struct TC_LRP_ctx ctx;
  TC_result result = prepare(&ctx, key, index, output.data, output.capacity);
  if (result == TC_OK)
    result = TC_LRP_eval(&ctx, (TC_bytes){input.data, input.length}, nibbles, (int)finalize,
                         ffi_output(output));
  TC_LRP_clear(&ctx);
  return ffi_result(result);
#else
  (void)key;
  (void)index;
  (void)input;
  (void)nibbles;
  (void)finalize;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_lrp_crypt(TC_FFI_bytes key, uint32_t index, uint32_t counter,
                                     uint32_t direction, TC_FFI_buffer data)
{
#if TC_ENABLE_LRP
  if (direction != TC_FFI_ENCRYPT && direction != TC_FFI_DECRYPT)
    return TC_FFI_ARGUMENT;
  struct TC_LRP_ctx ctx;
  TC_result result = prepare(&ctx, key, index, data.data, data.capacity);
  if (result == TC_OK)
    result = TC_LRP_LRICB_crypt(&ctx, counter, direction == TC_FFI_DECRYPT, ffi_output(data));
  TC_LRP_clear(&ctx);
  return ffi_result(result);
#else
  (void)key;
  (void)index;
  (void)counter;
  (void)direction;
  (void)data;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_lrp_cmac(TC_FFI_bytes key, uint32_t index, TC_FFI_bytes message,
                                    TC_FFI_buffer output)
{
#if TC_ENABLE_LRP
  struct TC_LRP_ctx ctx;
  TC_result result = prepare(&ctx, key, index, output.data, output.capacity);
  if (result == TC_OK)
    result = TC_LRP_CMAC(&ctx, (TC_bytes){message.data, message.length}, ffi_output(output));
  TC_LRP_clear(&ctx);
  return ffi_result(result);
#else
  (void)key;
  (void)index;
  (void)message;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}
