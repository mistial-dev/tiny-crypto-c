/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_PIV_OID_INTERNAL_H_
#define TC_PIV_OID_INTERNAL_H_
#include <tiny_crypto/piv_oid.h>

/* Borrow the encoded id-fpki-common-piv-contentSigning OID contents,
 * excluding the ASN.1 tag and length. The span has static storage. */
const TC_bytes* tc_piv_content_signing_policy_oid(void);

#endif
