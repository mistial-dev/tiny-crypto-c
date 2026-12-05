/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * PIV object identifiers from TWIC Part 2 v5 section 6, FIPS 201-3 Tables
 * B-1 and B-2 and the Federal PKI Common Policy section 1.2. twic_oid.c holds
 * their TWIC pairs. */
#include "piv_oid_internal.h"
#include "twic_oid_internal.h"
#if TC_ENABLE_PIV_OIDS
#include <string.h>

/* 2.16.840.1.101.3 */
static const uint8_t piv_root[] = {0x60, 0x86, 0x48, 1, 0x65, 3};

/* One compact row per identifier under piv_root: zero pointers/relocations. */
static const struct {
  uint8_t id;
  uint8_t length;
  uint8_t suffix[4];
} piv_oids[] = {
    {TC_PIV_OID_POLICY_COMMON, 4, {2, 1, 3, 6}},
    {TC_PIV_OID_POLICY_DEVICES, 4, {2, 1, 3, 8}},
    {TC_PIV_OID_POLICY_AUTHENTICATION, 4, {2, 1, 3, 13}},
    {TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 4, {2, 1, 3, 17}},
    {TC_PIV_OID_POLICY_CONTENT_SIGNING, 4, {2, 1, 3, 39}},
    {TC_PIV_OID_CHUID_CONTENT, 2, {6, 1, 0, 0}},
    {TC_PIV_OID_BIOMETRIC_CONTENT, 2, {6, 2, 0, 0}},
    {TC_PIV_OID_SIGNER_NAME, 2, {6, 5, 0, 0}},
    {TC_PIV_OID_FASCN, 2, {6, 6, 0, 0}},
    {TC_PIV_OID_CONTENT_SIGNING, 2, {6, 7, 0, 0}},
    {TC_PIV_OID_CARD_AUTHENTICATION, 2, {6, 8, 0, 0}},
    {TC_PIV_OID_BACKGROUND_CHECK, 3, {6, 9, 1, 0}},
};

static const uint8_t fpki_common_content_signing[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 2, 1, 3, 39};
static const TC_bytes content_signing_policy = {fpki_common_content_signing,
                                                sizeof fpki_common_content_signing};

static int profile_known(TC_PIV_oid_profile profile)
{
#if TC_ENABLE_TWIC
  if (profile == TC_PIV_OIDS_TWIC_COMPATIBLE)
    return 1;
#endif
  return profile == TC_PIV_OIDS_ONLY;
}

TC_PIV_oid TC_PIV_oid_identify(TC_bytes oid, TC_PIV_oid_profile profile)
{
  if (!oid.data || !profile_known(profile))
    return TC_PIV_OID_UNKNOWN;
  if (oid.length > sizeof piv_root && !memcmp(oid.data, piv_root, sizeof piv_root)) {
    const uint8_t* const suffix = oid.data + sizeof piv_root;
    const size_t suffix_len = oid.length - sizeof piv_root;
    for (size_t i = 0; i < sizeof piv_oids / sizeof *piv_oids; ++i)
      if (suffix_len == piv_oids[i].length && !memcmp(suffix, piv_oids[i].suffix, suffix_len))
        return (TC_PIV_oid)piv_oids[i].id;
  }
#if TC_ENABLE_TWIC
  /* TWIC Part 2 v5 section 6: TWIC readers accept either namespace. */
  if (profile == TC_PIV_OIDS_TWIC_COMPATIBLE)
    return tc_twic_oid_identify(oid);
#endif
  return TC_PIV_OID_UNKNOWN;
}

const TC_bytes* tc_piv_content_signing_policy_oid(void)
{
  return &content_signing_policy;
}
#endif
