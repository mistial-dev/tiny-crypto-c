/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * TWIC object identifiers from TWIC Part 2 v5 section 6. Each one has the
 * meaning of its PIV pair in piv_oid.c and uses the same arcs beneath the
 * TWIC root. */
#include "twic_oid_internal.h"
#if (TC_ENABLE_TWIC && TC_ENABLE_PIV_OIDS) || TC_CMS_HAS_STANDALONE_ATTRIBUTES
#include <string.h>

/* 1.3.6.1.4.1.29138 */
static const uint8_t twic_root[] = {0x2b, 6, 1, 4, 1, 0x81, 0xe3, 0x52};

static const struct {
  uint8_t id;
  uint8_t length;
  uint8_t suffix[4];
} twic_oids[] = {
    {TC_PIV_OID_POLICY_DIGITAL_SIGNATURE, 4, {2, 1, 3, 5}},
    {TC_PIV_OID_POLICY_COMMON, 4, {2, 1, 3, 6}},
    {TC_PIV_OID_POLICY_DEVICES, 4, {2, 1, 3, 8}},
    {TC_PIV_OID_POLICY_AUTHENTICATION, 4, {2, 1, 3, 13}},
    {TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 4, {2, 1, 3, 17}},
    {TC_PIV_OID_FASCN, 2, {6, 6, 0, 0}},
    {TC_PIV_OID_CONTENT_SIGNING, 2, {6, 7, 0, 0}},
    {TC_PIV_OID_CARD_AUTHENTICATION, 2, {6, 8, 0, 0}},
    {TC_PIV_OID_BACKGROUND_CHECK, 3, {6, 9, 1, 0}},
};

TC_PIV_oid tc_twic_oid_identify(TC_bytes oid)
{
  if (oid.length > sizeof twic_root && !memcmp(oid.data, twic_root, sizeof twic_root)) {
    const uint8_t* const suffix = oid.data + sizeof twic_root;
    const size_t suffix_len = oid.length - sizeof twic_root;
    for (size_t i = 0; i < sizeof twic_oids / sizeof *twic_oids; ++i)
      if (suffix_len == twic_oids[i].length && !memcmp(suffix, twic_oids[i].suffix, suffix_len))
        return (TC_PIV_oid)twic_oids[i].id;
  }
  return TC_PIV_OID_UNKNOWN;
}
#endif
