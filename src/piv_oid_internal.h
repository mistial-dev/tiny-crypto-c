/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_PIV_OID_INTERNAL_H_
#define TC_PIV_OID_INTERNAL_H_
#include <tiny_crypto/piv_oid.h>

#if TC_CMS_NEEDS_ATTRIBUTES
/* Classify a validated OID in the PIV namespace shared across profiles. */
TC_PIV_oid tc_piv_shared_oid_identify(TC_bytes oid);
#endif

TC_PIV_oid tc_piv_oid_identify(TC_bytes oid, TC_PIV_oid_profile profile);

/* Borrow the encoded id-fpki-common-piv-contentSigning OID contents,
 * excluding the ASN.1 tag and length. The span has static storage. */
const TC_bytes* tc_piv_content_signing_policy_oid(void);

/* Borrow the two encoded PIV-I content-signing policy OIDs:
 * [0] id-fpki-certpcy-pivi-contentSigning (2.16.840.1.101.3.2.1.3.20)
 * [1] id-fpki-common-pivi-contentSigning  (2.16.840.1.101.3.2.1.3.47)
 * Static storage; *count is set to 2. */
const TC_bytes* tc_pivi_content_signing_policy_oids(size_t* count);

#endif
