/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* The TWIC card profiles (TWIC Part 2 v5 section 4.1). */
#ifndef TC_TWIC_PROFILE_INTERNAL_H_
#define TC_TWIC_PROFILE_INTERNAL_H_
#include <tiny_crypto/piv_card.h>

/* 1 when profile names TWIC Legacy or NEXGEN, in every build. It grants no
 * acceptance. Standalone routes pair it with their own selector. */
static inline int tc_twic_profile_value(TC_PIV_card_profile profile)
{
  return profile == TC_TWIC_LEGACY_CARD || profile == TC_TWIC_NEXGEN_CARD;
}

/* 1 for the TWIC Legacy and NEXGEN card profiles. Builds without TWIC
 * accept neither, so callers fold their TWIC branches away. */
static inline int tc_twic_card_profile(TC_PIV_card_profile profile)
{
  (void)profile; /* unused where the build folds TWIC away */
  return TC_ENABLE_TWIC && tc_twic_profile_value(profile);
}

/* The digests TWIC signed objects of a TWIC profile may use (TWIC Part 2 v11
 * sections 3.3.4 and 4.3). */
static inline int tc_twic_digest_allowed(TC_PIV_card_profile profile, TC_hash_algorithm hash)
{
  return hash == TC_HASH_SHA256 || (profile == TC_TWIC_LEGACY_CARD && hash == TC_HASH_SHA1) ||
         (profile == TC_TWIC_NEXGEN_CARD && hash == TC_HASH_SHA384);
}

#if TC_ENABLE_TWIC
/* The OIDs a PIV card result accepts: the TWIC aliases under the TWIC reader
 * policy (TWIC Part 2 v5 section 6), else oids. */
static inline TC_PIV_oid_profile tc_twic_reader_oids(int twic_reader_policy,
                                                     TC_PIV_oid_profile oids)
{
  return twic_reader_policy ? TC_PIV_OIDS_TWIC_COMPATIBLE : oids;
}
#endif

/* The standalone signer routes that accept TWIC profiles. The composed
 * validators accept them only with TC_ENABLE_TWIC. CVC signer authentication
 * takes them under TC_ENABLE_TWIC_CVC_SIGNER_AUTHENTICATION, and CHUID
 * authentication under TC_ENABLE_TWIC_CERTIFICATE_IDENTITY. */
#define TC_TWIC_CVC_SIGNER_PROFILES (TC_ENABLE_TWIC || TC_ENABLE_TWIC_CVC_SIGNER_AUTHENTICATION)
#define TC_TWIC_CHUID_SIGNER_PROFILES (TC_ENABLE_TWIC || TC_ENABLE_TWIC_CERTIFICATE_IDENTITY)

/* 1 for a TWIC profile in a build where CHUID authentication accepts it. The
 * CHUID form, digest and face rules follow this, because the standalone routes
 * share them and a TWIC profile there keeps its TWIC rules without
 * TC_ENABLE_TWIC. */
static inline int tc_twic_rules_apply(TC_PIV_card_profile profile)
{
  (void)profile; /* unused when CHUID signer profiles are disabled */
  return TC_TWIC_CHUID_SIGNER_PROFILES && tc_twic_profile_value(profile);
}
#endif
