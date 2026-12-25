/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * RFC 5280 section 4 certificate profile, applied to path certificates. */
#include <tiny_crypto/x509.h>
#include "der_internal.h"
#include "pki_internal.h"
#if TC_X509_NEEDS_PATH
#include "x509_path_internal.h"
#include "x509_profile_internal.h"
#include "pki_names_internal.h"

int tc_x509_extension_never_critical(const TC_X509_extension* extension)
{
  /* id-pe is 1.3.6.1.5.5.7.1 (RFC 5280 section 4.2.2). */
  static const uint8_t private_extensions[] = {0x2b, 6, 1, 5, 5, 7, 1};
  enum { AUTHORITY_INFO_ACCESS = 1, SUBJECT_INFO_ACCESS = 11 };
  const TC_bytes oid = extension->oid;
  switch (tc_pki_extension_id(extension)) {
  case TC_PKI_EXT_SUBJECT_DIRECTORY_ATTRIBUTES:
  case TC_PKI_EXT_SUBJECT_KEY_IDENTIFIER:
  case TC_PKI_EXT_AUTHORITY_KEY_IDENTIFIER:
  case TC_PKI_EXT_FRESHEST_CRL:
  case TC_PKI_EXT_NO_REV_AVAIL:
    return 1;
  default:
    return oid.length == sizeof private_extensions + 1 &&
           !memcmp(oid.data, private_extensions, sizeof private_extensions) &&
           (oid.data[sizeof private_extensions] == AUTHORITY_INFO_ACCESS ||
            oid.data[sizeof private_extensions] == SUBJECT_INFO_ACCESS);
  }
}

/* 1 when an extension is absent or critical. */
static int critical_when_present(const TC_X509_extension_summary* extensions, unsigned slot)
{
  return !tc_x509_summary_has(extensions, slot) || tc_x509_summary_critical(extensions, slot);
}

/* Sections 4.2.1.10, 4.2.1.11 and 4.2.1.14, with the exceptions in flags. */
static int constraints_critical(const TC_X509_extension_summary* extensions, unsigned flags)
{
  return (tc_x509_noncritical_names_allowed(flags) ||
          critical_when_present(extensions, TC_X509_SUMMARY_NAME_CONSTRAINTS)) &&
         (tc_x509_noncritical_constraints_allowed(flags) ||
          (critical_when_present(extensions, TC_X509_SUMMARY_POLICY_CONSTRAINTS) &&
           critical_when_present(extensions, TC_X509_SUMMARY_INHIBIT_ANY)));
}

TC_TLV_result tc_x509_profile_dns_names(TC_bytes san, const TC_TLV_limits* limits,
                                        TC_TLV_frames frames, size_t* work, unsigned flags)
{
  TC_X509_general_names_reader names;
  TC_X509_general_name name;
  TC_TLV_result result;
  if (flags & TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS)
    return TC_TLV_OK;
  if (tc_pki_work_charge(work, san.length) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  result = tc_x509_general_names_init(&names, san, limits, frames);
  if (result != TC_TLV_OK)
    return result;
  while ((result = tc_x509_general_name_next(&names, &name)) == TC_TLV_OK) {
    if (name.type != 2)
      continue;
    result = tc_x509_dns_name_conforms(name.value, work);
    if (result != TC_TLV_OK)
      return result;
  }
  return result == TC_TLV_END ? TC_TLV_OK : result;
}

int tc_x509_profile_conforms(const TC_X509_certificate* certificate,
                             const TC_X509_extension_summary* extensions, int issuer,
                             int self_signed, unsigned flags)
{
  if (flags & TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS)
    return 1;
  if (!tc_x509_serial_conforms(certificate) || extensions->misplaced_critical ||
      !constraints_critical(extensions, flags))
    return 0;
  /* 4.2.1.1: only a self-signed certificate may omit the identifier. */
  if (!self_signed && !extensions->authority_key_named)
    return 0;
  /* 4.2.1.2 and 4.2.1.9. */
  if (extensions->basic.ca &&
      (!tc_x509_summary_has(extensions, TC_X509_SUMMARY_SUBJECT_KEY) ||
       !tc_x509_summary_critical(extensions, TC_X509_SUMMARY_BASIC_CONSTRAINTS)))
    return 0;
  /* 4.2.1.3: required where the key verifies certificates or CRLs. */
  return !issuer || tc_x509_summary_has(extensions, TC_X509_SUMMARY_KEY_USAGE);
}
#endif
