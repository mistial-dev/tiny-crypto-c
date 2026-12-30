/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_PIV_OID_ROWS_INTERNAL_H
#define TC_PIV_OID_ROWS_INTERNAL_H
#include <tiny_crypto/piv_oid.h>
#include <string.h>
#include "progmem_internal.h"

typedef struct {
  uint8_t id;
  uint8_t length;
  uint8_t suffix[4];
} oid_row;

/* The PIV arc 2.16.840.1.101.3 and the TWIC arc 1.3.6.1.4.1.29138, as OID
 * contents. */
#define TC_OID_PIV_ROOT 0x60, 0x86, 0x48, 1, 0x65, 3
#define TC_OID_TWIC_ROOT 0x2b, 6, 1, 4, 1, 0x81, 0xe3, 0x52

/* TWIC Part 2 v5/v11 section 6. Only these suffixes are shared.
 * CITE replaces Federal policy values and leaves the TWIC arc unchanged. */
#define TC_OID_FASCN_ROW {TC_PIV_OID_FASCN, 2, {6, 6}}
#define TC_OID_CARD_AUTH_ROW {TC_PIV_OID_CARD_AUTHENTICATION, 2, {6, 8}}
#define TC_OID_SIGNING_ROW {TC_PIV_OID_CONTENT_SIGNING, 2, {6, 7}}
#define TC_OID_BACKGROUND_ROW {TC_PIV_OID_BACKGROUND_CHECK, 3, {6, 9, 1}}
#define TC_OID_PRODUCTION_POLICY(production, cite) 2, 1, 3, production
/* clang-format off */
#define TC_OID_COMMON_ROW(policy)      {TC_PIV_OID_POLICY_COMMON, 4, {policy(6, 8)}}
#define TC_OID_DEVICES_ROW(policy)     {TC_PIV_OID_POLICY_DEVICES, 4, {policy(8, 10)}}
#define TC_OID_AUTH_ROW(policy)        {TC_PIV_OID_POLICY_AUTHENTICATION, 4, {policy(13, 11)}}
#define TC_OID_CARD_POLICY_ROW(policy) {TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 4, {policy(17, 13)}}
/* clang-format on */

/* rows is a table in TC_FLASH_STORAGE. */
static inline TC_PIV_oid tc_piv_match_rows(const uint8_t* suffix, size_t suffix_len,
                                           const oid_row* rows, size_t count)
{
  for (size_t i = 0; i < count; ++i) {
    oid_row row;
    TC_FLASH_COPY(&row, &rows[i], sizeof row);
    if (suffix_len == row.length && !memcmp(suffix, row.suffix, suffix_len))
      return (TC_PIV_oid)row.id;
  }
  return TC_PIV_OID_UNKNOWN;
}

/* 1 when oid is pivFASC-N or twicFASC-N, the two type-ids of one name form
 * (TWIC Part 2 v5 section 6). For rules that must treat them alike in every
 * build, such as otherName constraints: it grants no acceptance. */
static inline int tc_piv_oid_is_fascn(const uint8_t* oid, size_t length)
{
  static const uint8_t piv_root[] = {TC_OID_PIV_ROOT}, twic_root[] = {TC_OID_TWIC_ROOT};
  static const oid_row fascn TC_FLASH_STORAGE = TC_OID_FASCN_ROW;
  if (length > sizeof piv_root && !memcmp(oid, piv_root, sizeof piv_root))
    return tc_piv_match_rows(oid + sizeof piv_root, length - sizeof piv_root, &fascn, 1) ==
           TC_PIV_OID_FASCN;
  return length > sizeof twic_root && !memcmp(oid, twic_root, sizeof twic_root) &&
         tc_piv_match_rows(oid + sizeof twic_root, length - sizeof twic_root, &fascn, 1) ==
             TC_PIV_OID_FASCN;
}

#endif
