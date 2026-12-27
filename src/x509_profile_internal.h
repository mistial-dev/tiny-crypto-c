/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_X509_PROFILE_INTERNAL_H
#define TC_X509_PROFILE_INTERNAL_H

#include <tiny_crypto/x509_path.h>
#include "pki_extensions_internal.h"

/* 1 for a positive serial number of at most 20 octets (RFC 5280 section
 * 4.1.2.2). A leading zero octet that only keeps the DER INTEGER positive is
 * outside the count. */
static inline int tc_x509_serial_conforms(const TC_X509_certificate* certificate)
{
  enum { MAX_SERIAL_BYTES = 20 };
  TC_bytes serial = certificate->serial;
  if (certificate->serial_negative || !serial.length)
    return 0;
  if (!serial.data[0]) {
    ++serial.data;
    --serial.length;
  }
  return serial.length && serial.length <= MAX_SERIAL_BYTES;
}

/* 1 for an AuthorityKeyIdentifier value that names a key (RFC 5280 section
 * 4.2.1.1). A malformed value names none. */
static inline int tc_x509_names_authority_key(TC_bytes value, const TC_TLV_limits* limits)
{
  TC_X509_authority_key_identifier authority;
  return tc_x509_authority_key_identifier_read(value, limits, &authority) == TC_TLV_OK &&
         authority.has_key_identifier && authority.key_identifier.length;
}

/* 1 for an extension that conforming CAs must mark non-critical: subject and
 * authority key identifiers, subjectDirectoryAttributes, freshestCRL,
 * authorityInfoAccess and subjectInfoAccess (RFC 5280 sections 4.2.1.1,
 * 4.2.1.2, 4.2.1.8, 4.2.1.15, 4.2.2.1 and 4.2.2.2), and noRevAvail (RFC 9608
 * section 2). A critical one breaks the profile, so it is INVALID where an
 * unknown critical extension is UNSUPPORTED (issue #109). */
int tc_x509_extension_never_critical(const TC_X509_extension* extension);

/* 1 when a path certificate follows the RFC 5280 section 4 rules that path
 * validation leaves unchecked (issue #99): serial number, key identifiers,
 * keyUsage presence and the criticality of constraint extensions. extensions
 * is the certificate's completed summary. issuer is nonzero when the key
 * verifies the next certificate. self_signed is nonzero when the key also
 * verifies this certificate. flags holds TC_X509_PATH_* exceptions:
 * ALLOW_PROFILE_VIOLATIONS skips every rule and
 * ALLOW_NONCRITICAL_CONSTRAINTS skips the constraint criticality. */
int tc_x509_profile_conforms(const TC_X509_certificate* certificate,
                             const TC_X509_extension_summary* extensions, int issuer,
                             int self_signed, unsigned flags);

/* Check a dNSName against the preferred name syntax (RFC 5280 section 4.2.1.6,
 * RFC 1034 section 3.5 and RFC 1123 section 2.1). A whole left-most "*" label
 * before a name is allowed (RFC 9525 section 6.3). name is borrowed. Charges
 * work for the name. Returns OK, INVALID or LIMIT. */
TC_TLV_result tc_x509_dns_name_conforms(TC_bytes name, size_t* work);

/* Apply tc_x509_dns_name_conforms to every dNSName of a subjectAltName value
 * (issue #99). san is borrowed, and frames are scratch for the call. flags
 * holds TC_X509_PATH_* exceptions, and ALLOW_PROFILE_VIOLATIONS skips the
 * check. Returns OK, INVALID for a name outside the syntax or a malformed
 * value, or LIMIT when work or a parsing bound is exhausted. */
TC_TLV_result tc_x509_profile_dns_names(TC_bytes san, const TC_TLV_limits* limits,
                                        TC_TLV_frames frames, size_t* work, unsigned flags);

/* 1 when flags leave a non-critical nameConstraints extension acceptable. The
 * Baseline Requirements profile allows one (BR 2.3.2 sections 7.1.2.5.2 and
 * 7.1.2.10.8). */
static inline int tc_x509_noncritical_names_allowed(unsigned flags)
{
  return (flags &
          (TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS | TC_X509_PATH_ALLOW_NONCRITICAL_CONSTRAINTS |
           TC_X509_PATH_BASELINE_REQUIREMENTS)) != 0;
}

/* 1 when flags leave a non-critical policyConstraints or inhibitAnyPolicy
 * extension acceptable. */
static inline int tc_x509_noncritical_constraints_allowed(unsigned flags)
{
  return (flags & (TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS |
                   TC_X509_PATH_ALLOW_NONCRITICAL_CONSTRAINTS)) != 0;
}

#endif
