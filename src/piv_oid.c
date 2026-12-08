/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * PIV, PIV-I, and CIV object identifiers from FIPS 201-3 Tables B-1 and B-2,
 * Federal PKI Common Policy v2.13 section 1.2, FPKI PIV-I Certificate and CRL
 * Profiles v1.3, TWIC Part 2 v5/v11 section 6, and CertiPath Object Identifiers
 * Arc v4.0. twic_oid.c holds the TWIC pairs. */
#include "piv_oid_internal.h"
#include "twic_oid_internal.h"
#if TC_ENABLE_PIV_OIDS || TC_CMS_NEEDS_ATTRIBUTES || TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION
#include <string.h>

/* 2.16.840.1.101.3 */
static const uint8_t piv_root[] = {0x60, 0x86, 0x48, 1, 0x65, 3};

typedef struct {
  uint8_t id;
  uint8_t length;
  uint8_t suffix[4];
} oid_row;

/* SP 800-73 CMS, SAN, and CardAuth EKU OIDs shared across PIV, PIV-I, and CIV. */
static const oid_row shared_piv_oids[] = {
    {TC_PIV_OID_CHUID_CONTENT, 2, {6, 1, 0, 0}},
    {TC_PIV_OID_BIOMETRIC_CONTENT, 2, {6, 2, 0, 0}},
    {TC_PIV_OID_SIGNER_NAME, 2, {6, 5, 0, 0}},
    {TC_PIV_OID_FASCN, 2, {6, 6, 0, 0}},
    {TC_PIV_OID_CARD_AUTHENTICATION, 2, {6, 8, 0, 0}},
};

static TC_PIV_oid match_rows(const uint8_t* suffix, size_t suffix_len, const oid_row* rows,
                             size_t count)
{
  for (size_t i = 0; i < count; ++i)
    if (suffix_len == rows[i].length && !memcmp(suffix, rows[i].suffix, suffix_len))
      return (TC_PIV_oid)rows[i].id;
  return TC_PIV_OID_UNKNOWN;
}

#if TC_CMS_NEEDS_ATTRIBUTES
TC_PIV_oid tc_piv_shared_oid_identify(TC_bytes oid)
{
  if (oid.length <= sizeof piv_root || memcmp(oid.data, piv_root, sizeof piv_root))
    return TC_PIV_OID_UNKNOWN;
  return match_rows(oid.data + sizeof piv_root, oid.length - sizeof piv_root, shared_piv_oids,
                    sizeof shared_piv_oids / sizeof *shared_piv_oids);
}
#endif

#if TC_ENABLE_PIV_OIDS || TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION
/* 1.3.6.1.4.1.24019 (CertiPath, LLC) */
static const uint8_t civ_root[] = {0x2b, 6, 1, 4, 1, 0x81, 0xbb, 0x53};

/* Federal PIV policies, EKU, and NACI extension under piv_root. */
static const oid_row piv_only_oids[] = {
    {TC_PIV_OID_POLICY_COMMON, 4, {2, 1, 3, 6}},
    {TC_PIV_OID_POLICY_DEVICES, 4, {2, 1, 3, 8}},
    {TC_PIV_OID_POLICY_AUTHENTICATION, 4, {2, 1, 3, 13}},
    {TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 4, {2, 1, 3, 17}},
    {TC_PIV_OID_POLICY_CONTENT_SIGNING, 4, {2, 1, 3, 39}},
    {TC_PIV_OID_CONTENT_SIGNING, 2, {6, 7, 0, 0}},
    {TC_PIV_OID_BACKGROUND_CHECK, 3, {6, 9, 1, 0}},
};

/* PIV-I policies (FBCA .18/.19/.20 and Common Policy .45/.46/.47) and
 * id-fpki-pivi-content-signing EKU (3.8.7) under piv_root. */
static const oid_row pivi_oids[] = {
    {TC_PIV_OID_POLICY_AUTHENTICATION, 4, {2, 1, 3, 18}},
    {TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 4, {2, 1, 3, 19}},
    {TC_PIV_OID_POLICY_CONTENT_SIGNING, 4, {2, 1, 3, 20}},
    {TC_PIV_OID_POLICY_AUTHENTICATION, 4, {2, 1, 3, 45}},
    {TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 4, {2, 1, 3, 46}},
    {TC_PIV_OID_POLICY_CONTENT_SIGNING, 4, {2, 1, 3, 47}},
    {TC_PIV_OID_CONTENT_SIGNING, 2, {8, 7, 0, 0}},
};

/* CIV uses the PIV content-signing EKU from SP 800-73. */
static const oid_row civ_piv_ekus[] = {
    {TC_PIV_OID_CONTENT_SIGNING, 2, {6, 7, 0, 0}},
};

/* CertiPath CIV certificate policies under 1.3.6.1.4.1.24019.1.1.2. */
static const oid_row civ_policy_oids[] = {
    {TC_PIV_OID_POLICY_SOFTWARE, 4, {1, 1, 2, 1}},
    {TC_PIV_OID_POLICY_AUTHENTICATION, 4, {1, 1, 2, 2}},
    {TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 4, {1, 1, 2, 3}},
    {TC_PIV_OID_POLICY_CONTENT_SIGNING, 4, {1, 1, 2, 4}},
};

static const uint8_t fpki_common_content_signing[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 2, 1, 3, 39};
static const TC_bytes content_signing_policy = {fpki_common_content_signing,
                                                sizeof fpki_common_content_signing};

static const uint8_t fpki_pivi_fbca_content_signing[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 2, 1, 3, 20};
static const uint8_t fpki_pivi_common_content_signing[] = {0x60, 0x86, 0x48, 1, 0x65,
                                                           3,    2,    1,    3, 47};
static const TC_bytes pivi_content_signing_policies[2] = {
    {fpki_pivi_fbca_content_signing, sizeof fpki_pivi_fbca_content_signing},
    {fpki_pivi_common_content_signing, sizeof fpki_pivi_common_content_signing},
};

static int profile_known(TC_PIV_oid_profile profile)
{
#if TC_PIV_HAS_TWIC_SIGNER_OIDS
  if (profile == TC_PIV_OIDS_TWIC_COMPATIBLE)
    return 1;
#endif
  return profile == TC_PIV_OIDS_ONLY || profile == TC_PIV_OIDS_PIVI || profile == TC_PIV_OIDS_CIV;
}

TC_PIV_oid tc_piv_oid_identify(TC_bytes oid, TC_PIV_oid_profile profile)
{
  if (!oid.data || !profile_known(profile))
    return TC_PIV_OID_UNKNOWN;
  if (oid.length > sizeof piv_root && !memcmp(oid.data, piv_root, sizeof piv_root)) {
    const uint8_t* const suffix = oid.data + sizeof piv_root;
    const size_t suffix_len = oid.length - sizeof piv_root;
    TC_PIV_oid found = match_rows(suffix, suffix_len, shared_piv_oids,
                                  sizeof shared_piv_oids / sizeof *shared_piv_oids);
    if (found != TC_PIV_OID_UNKNOWN)
      return found;
    if (profile == TC_PIV_OIDS_ONLY || profile == TC_PIV_OIDS_TWIC_COMPATIBLE)
      return match_rows(suffix, suffix_len, piv_only_oids,
                        sizeof piv_only_oids / sizeof *piv_only_oids);
    if (profile == TC_PIV_OIDS_PIVI)
      return match_rows(suffix, suffix_len, pivi_oids, sizeof pivi_oids / sizeof *pivi_oids);
    if (profile == TC_PIV_OIDS_CIV)
      return match_rows(suffix, suffix_len, civ_piv_ekus,
                        sizeof civ_piv_ekus / sizeof *civ_piv_ekus);
  }
  if (profile == TC_PIV_OIDS_CIV && oid.length > sizeof civ_root &&
      !memcmp(oid.data, civ_root, sizeof civ_root))
    return match_rows(oid.data + sizeof civ_root, oid.length - sizeof civ_root, civ_policy_oids,
                      sizeof civ_policy_oids / sizeof *civ_policy_oids);
#if TC_PIV_HAS_TWIC_SIGNER_OIDS
  /* TWIC Part 2 v5 section 6: TWIC readers accept either namespace. */
  if (profile == TC_PIV_OIDS_TWIC_COMPATIBLE)
    return tc_twic_oid_identify(oid);
#endif
  return TC_PIV_OID_UNKNOWN;
}

#if TC_ENABLE_PIV_OIDS
TC_PIV_oid TC_PIV_oid_identify(TC_bytes oid, TC_PIV_oid_profile profile)
{
  return tc_piv_oid_identify(oid, profile);
}

TC_bytes TC_PIV_civ_content_signing_policy(void)
{
  static const uint8_t oid[] = {0x2b, 6, 1, 4, 1, 0x81, 0xbb, 0x53, 1, 1, 2, 4};
  return (TC_bytes){oid, sizeof oid};
}
#endif

const TC_bytes* tc_piv_content_signing_policy_oid(void)
{
  return &content_signing_policy;
}

const TC_bytes* tc_pivi_content_signing_policy_oids(size_t* count)
{
  if (count)
    *count = sizeof pivi_content_signing_policies / sizeof *pivi_content_signing_policies;
  return pivi_content_signing_policies;
}
#endif
#endif
