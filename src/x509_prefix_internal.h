/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_X509_PREFIX_INTERNAL_H_
#define TC_X509_PREFIX_INTERNAL_H_
#include <tiny_crypto/x509.h>

/* TBSCertificate fields up to the subject key (RFC 5280 section 4.1). serial
 * holds the INTEGER contents. The other spans are encoded values. All of them
 * borrow the certificate. */
typedef struct {
  TC_bytes serial, issuer, subject, spki;
} tc_x509_prefix;

/* Read the prefix of one complete DER Certificate without a workspace or a
 * full parse. Later fields and the signature stay unread. encoded and limits
 * are non-null. Only OK writes out. LIMIT when limits are too small for the
 * prefix, INVALID when a field is missing or has another tag. */
TC_TLV_result tc_x509_prefix_read(TC_bytes encoded, const TC_TLV_limits* limits,
                                  tc_x509_prefix* out);
#endif
