/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "crc_internal.h"
#include "internal.h"
#include <tiny_crypto/crc.h>

#if TC_ENABLE_GZIP || TC_ENABLE_CRC
/* Bit-serial form: one shift per input bit and no table, so the code stays
 * small on flash-limited targets. The branch-free mask selects the polynomial
 * when the low register bit is set. */
uint32_t tc_crc32_update(uint32_t crc, const uint8_t* data, size_t length)
{
  const uint32_t polynomial = UINT32_C(0xedb88320);
  for (size_t i = 0; i < length; ++i) {
    crc ^= data[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ (polynomial & (UINT32_C(0) - (crc & 1)));
  }
  return crc;
}
#endif

#if TC_ENABLE_CRC
static uint16_t crc16_update(uint16_t crc, const uint8_t* data, size_t length)
{
  const uint16_t polynomial = UINT16_C(0x8408);
  for (size_t i = 0; i < length; ++i) {
    crc = (uint16_t)(crc ^ data[i]);
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (uint16_t)((crc >> 1) ^ (polynomial & (UINT16_C(0) - (crc & 1))));
  }
  return crc;
}

/* The register is the only output, so it must be disjoint from the input. */
static int crc_args_valid(const void* crc, size_t crc_size, TC_bytes data)
{
  return crc != NULL && tc_internal_span_valid(data.data, data.length) &&
         tc_internal_ranges_disjoint(crc, crc_size, data.data, data.length);
}

TC_status TC_CRC32_update(uint32_t* crc, TC_bytes data)
{
  if (!crc_args_valid(crc, sizeof *crc, data))
    return TC_ERROR;
  *crc = tc_crc32_update(*crc, data.data, data.length);
  return TC_OK;
}

TC_status TC_CRC16_update(uint16_t* crc, TC_bytes data)
{
  if (!crc_args_valid(crc, sizeof *crc, data))
    return TC_ERROR;
  *crc = crc16_update(*crc, data.data, data.length);
  return TC_OK;
}
#endif
