/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * CA/Browser Forum "Baseline Requirements for the Issuance and Management of
 * Publicly-Trusted TLS Server Certificates", version 2.3.2 of 3 December 2026.
 * Section numbers below are from that document.
 *
 * The rules here are the ones a relying party can decide from the certificates
 * of one path. They apply whatever TC_X509_PATH_ALLOW_* bits are set.
 * docs/x509-path.md lists the rules that are left unchecked. */
#include <tiny_crypto/x509.h>
/* The profile extends path validation, so it is empty without a path operation. */
#if TC_ENABLE_X509_BASELINE_REQUIREMENTS && TC_X509_NEEDS_PATH
#include "internal.h"
#include "x509_baseline_internal.h"
#include "x509_profile_internal.h"
#include "x509_time_internal.h"
#include "der_internal.h"
#include "pki_internal.h"
#include "pki_extensions_internal.h"
#include "pki_key_internal.h"
#include "pki_names_internal.h"
#include "pki_signature_internal.h"

/* A certificate's place in the path. */
typedef enum { ROOT_CA, SUBORDINATE_CA, SUBSCRIBER } baseline_role;

/* GeneralName tags, RFC 5280 section 4.2.1.6. */
enum { NAME_DNS = 2, NAME_IP = 7, IPV4_BYTES = 4, IPV6_BYTES = 16 };
/* The longest text form written here is "::ffff:255.255.255.255" or eight
 * groups of four digits, 39 characters. */
enum { IP_TEXT_BYTES = 40 };

typedef struct {
  const tc_x509_path_input* input;
  const tc_x509_extension_workspace* workspace;
  size_t* work;
} baseline_context;

/* What the profile reads from one certificate or from the anchor record. */
typedef struct {
  const TC_X509_extension_summary* extensions;
  const TC_X509_public_key* key;
  /* authorityKeyIdentifier and subjectKeyIdentifier values, NULL when absent. */
  TC_bytes authority, identifier;
} baseline_subject;

#define OID(bytes) ((TC_bytes){bytes, sizeof bytes})

static TC_TLV_result require(int condition)
{
  return condition ? TC_TLV_OK : TC_TLV_INVALID;
}

/* Read the two key identifier extension values from an extension list. */
static TC_TLV_result key_identifiers(const baseline_context* c, TC_TLV_reader* reader,
                                     baseline_subject* out)
{
  TC_X509_extension extension;
  TC_TLV_result result;
  while ((result = tc_pki_extension_next(reader, c->work, &extension)) == TC_TLV_OK) {
    const unsigned id = tc_pki_extension_id(&extension);
    if (id == TC_PKI_EXT_AUTHORITY_KEY_IDENTIFIER)
      out->authority = extension.value;
    else if (id == TC_PKI_EXT_SUBJECT_KEY_IDENTIFIER) {
      result =
          tc_x509_subject_key_identifier_read(extension.value, c->input->limits, &out->identifier);
      if (result != TC_TLV_OK)
        return result;
    }
  }
  return result == TC_TLV_END ? TC_TLV_OK : result;
}

/* Sections 6.1.5, 6.1.6 and 7.1.3.1: rsaEncryption with NULL parameters and a
 * modulus of at least 2048 bits divisible by 8, or a P-256, P-384 or P-521 key
 * with namedCurve parameters. The key reader has refused an even exponent or
 * one below 3. */
static TC_TLV_result key_permitted(const TC_X509_public_key* key)
{
  const TC_bytes oid = key->algorithm.oid;
  if (tc_pki_equal(oid, tc_pki_rsa_encryption_oid()))
    return require(tc_der_null(key->algorithm.parameters) == TC_TLV_OK && key->bits >= 2048 &&
                   !(key->bits % 8));
  /* The key reader sets curve only from a namedCurve OID. */
  return require(
      tc_pki_equal(oid, tc_pki_ec_public_key_oid()) &&
      (key->curve == TC_EC_P256 || key->curve == TC_EC_P384 || key->curve == TC_EC_P521));
}

/* Section 7.1.3.2: the signature AlgorithmIdentifier by signing key. RSA takes
 * PKCS #1 v1.5 or PSS with SHA-256, SHA-384 or SHA-512, PSS with a matching
 * MGF1 hash and a salt of the digest length. ECDSA takes the hash that matches
 * the curve. The parameter lengths hold the listed byte encodings. */
static TC_TLV_result signature_permitted(const TC_DER_algorithm* algorithm,
                                         const TC_X509_public_key* issuer)
{
  /* NULL for PKCS #1 v1.5, and the whole RSASSA-PSS-params encoding. */
  enum { NULL_BYTES = 2, PSS_PARAMETER_BYTES = 54 };
  TC_signature_algorithm parsed;
  size_t digest;
  if (tc_pki_signature_algorithm_read(algorithm, TC_TLV_DER, NULL, NULL, &parsed) != TC_TLV_OK)
    return TC_TLV_INVALID;
  switch (parsed.hash) {
  case TC_HASH_SHA256:
    digest = 32;
    break;
  case TC_HASH_SHA384:
    digest = 48;
    break;
  case TC_HASH_SHA512:
    digest = 64;
    break;
  default:
    return TC_TLV_INVALID;
  }
  switch (parsed.scheme) {
  case TC_SIGNATURE_RSA_V15:
    return require(algorithm->parameters.length == NULL_BYTES);
  case TC_SIGNATURE_RSA_PSS:
    return require(algorithm->parameters.length == PSS_PARAMETER_BYTES &&
                   parsed.mgf_hash == parsed.hash && parsed.salt_length == digest);
  case TC_SIGNATURE_ECDSA:
    /* P-521 signs with SHA-512. */
    return require(!algorithm->parameters.length &&
                   issuer->bits == (digest == 64 ? 521u : (unsigned)digest * 8));
  default:
    return TC_TLV_INVALID;
  }
}

/* Sections 7.1.2.1.3 and 7.1.2.11.1: keyIdentifier, equal to the issuer's
 * subjectKeyIdentifier, without authorityCertIssuer or serial number. A root
 * may omit the extension. */
static TC_TLV_result authority_key_permitted(const baseline_context* c,
                                             const baseline_subject* subject, TC_bytes issuer,
                                             baseline_role role)
{
  TC_X509_authority_key_identifier authority;
  if (!subject->authority.data)
    return require(role == ROOT_CA);
  const TC_TLV_result result =
      tc_x509_authority_key_identifier_read(subject->authority, c->input->limits, &authority);
  if (result != TC_TLV_OK)
    return result;
  return require(authority.has_key_identifier && !authority.issuer.length &&
                 !authority.serial.length &&
                 (!issuer.data || tc_pki_equal(authority.key_identifier, issuer)));
}

/* Sections 7.1.2.7.10, 7.1.2.10.6 and 7.1.2.1.2. A root has no
 * extendedKeyUsage. A subscriber needs a non-critical one with serverAuth and
 * without the listed purposes. A CA that has one needs serverAuth under the
 * same exclusions, or anyExtendedKeyUsage alone (section 7.1.2.2.4). A CA
 * without one passes, because a cross-certificate may omit it. */
static TC_TLV_result purposes_permitted(const baseline_context* c,
                                        const TC_X509_extension_summary* extensions,
                                        baseline_role role)
{
  /* id-kp is 1.3.6.1.5.5.7.3 (RFC 5280 section 4.2.1.12). */
  static const uint8_t id_kp[] = {0x2b, 6, 1, 5, 5, 7, 3};
  static const uint8_t precertificate[] = {0x2b, 6, 1, 4, 1, 0xd6, 0x79, 2, 4, 4};
  enum {
    SERVER_AUTH = 1,
    CODE_SIGNING = 3,
    EMAIL_PROTECTION = 4,
    TIME_STAMPING = 8,
    OCSP_SIGNING = 9
  };
  const int present = tc_x509_summary_has(extensions, TC_X509_SUMMARY_EXTENDED_KEY_USAGE);
  size_t i, count;
  int server = 0;
  if (!present)
    return require(role != SUBSCRIBER);
  if (role == ROOT_CA || tc_x509_summary_critical(extensions, TC_X509_SUMMARY_EXTENDED_KEY_USAGE))
    return TC_TLV_INVALID;
  const TC_bytes value = extensions->values[TC_X509_SUMMARY_EXTENDED_KEY_USAGE];
  if (tc_pki_work_charge(c->work, value.length) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  const TC_TLV_result result = tc_x509_extended_key_usage_read(
      value, c->input->limits, c->workspace->oids, c->workspace->oid_capacity, &count);
  if (result != TC_TLV_OK)
    return result;
  for (i = 0; i < count; ++i) {
    const TC_bytes oid = c->workspace->oids[i];
    if (tc_pki_equal(oid, tc_x509_any_purpose_oid()))
      return require(role == SUBORDINATE_CA && count == 1);
    if (tc_pki_equal(oid, OID(precertificate)))
      return TC_TLV_INVALID;
    if (oid.length != sizeof id_kp + 1 || memcmp(oid.data, id_kp, sizeof id_kp))
      continue;
    switch (oid.data[sizeof id_kp]) {
    case SERVER_AUTH:
      server = 1;
      break;
    case CODE_SIGNING:
    case EMAIL_PROTECTION:
    case TIME_STAMPING:
    case OCSP_SIGNING:
      return TC_TLV_INVALID;
    default:
      break;
    }
  }
  return require(server);
}

/* Sections 7.1.2.7.11 and 7.1.2.10.7. A CA needs a critical keyUsage with
 * keyCertSign and cRLSign, and may add digitalSignature. A subscriber may omit
 * it. A critical one on an RSA key takes digitalSignature, keyEncipherment and
 * dataEncipherment, and on an EC key requires digitalSignature and may add
 * keyAgreement. */
static TC_TLV_result key_usage_permitted(const baseline_subject* subject, baseline_role role)
{
  const TC_X509_extension_summary* extensions = subject->extensions;
  const unsigned usage = extensions->key_usage;
  const unsigned authority = TC_KEY_USAGE_CERT_SIGN | TC_KEY_USAGE_CRL_SIGN;
  unsigned allowed;
  if (!tc_x509_summary_has(extensions, TC_X509_SUMMARY_KEY_USAGE))
    return require(role == SUBSCRIBER);
  if (!tc_x509_summary_critical(extensions, TC_X509_SUMMARY_KEY_USAGE))
    return TC_TLV_INVALID;
  if (role != SUBSCRIBER)
    return require((usage & authority) == authority &&
                   !(usage & ~(authority | TC_KEY_USAGE_DIGITAL_SIGNATURE)));
  if (subject->key->type == TC_KEY_RSA)
    allowed = TC_KEY_USAGE_DIGITAL_SIGNATURE | TC_KEY_USAGE_KEY_ENCIPHERMENT |
              TC_KEY_USAGE_DATA_ENCIPHERMENT;
  else {
    if (!(usage & TC_KEY_USAGE_DIGITAL_SIGNATURE))
      return TC_TLV_INVALID;
    allowed = TC_KEY_USAGE_DIGITAL_SIGNATURE | TC_KEY_USAGE_KEY_AGREEMENT;
  }
  return require(usage && !(usage & ~allowed));
}

/* Rules that the root, subordinate CA and subscriber profiles share or
 * contrast: basicConstraints (sections 7.1.2.1.4, 7.1.2.7.8 and 7.1.2.10.4),
 * subjectKeyIdentifier in CA certificates (7.1.2.11.4), and the key,
 * authorityKeyIdentifier, keyUsage and extendedKeyUsage rules. */
static TC_TLV_result role_permitted(const baseline_context* c, const baseline_subject* subject,
                                    TC_bytes issuer_identifier, baseline_role role)
{
  const TC_X509_extension_summary* extensions = subject->extensions;
  const int constraints = tc_x509_summary_has(extensions, TC_X509_SUMMARY_BASIC_CONSTRAINTS);
  const int critical = tc_x509_summary_critical(extensions, TC_X509_SUMMARY_BASIC_CONSTRAINTS);
  TC_TLV_result result;
  /* cRLDistributionPoints is non-critical in CA and subscriber certificates
   * (section 7.1.2). */
  if (role != ROOT_CA && extensions->critical_distribution_points)
    return TC_TLV_INVALID;
  if (role == SUBSCRIBER) {
    if ((constraints && (!critical || extensions->basic.ca || extensions->basic.has_path_length)) ||
        tc_x509_summary_has(extensions, TC_X509_SUMMARY_NAME_CONSTRAINTS))
      return TC_TLV_INVALID;
  } else if (!constraints || !critical || !extensions->basic.ca || !subject->identifier.data)
    return TC_TLV_INVALID;
  result = key_permitted(subject->key);
  if (result == TC_TLV_OK)
    result = authority_key_permitted(c, subject, issuer_identifier, role);
  if (result == TC_TLV_OK)
    result = key_usage_permitted(subject, role);
  if (result == TC_TLV_OK)
    result = purposes_permitted(c, extensions, role);
  return result;
}

/* Days from 1970-01-01 at midnight UTC, in seconds. */
static int64_t date_seconds(unsigned year, uint8_t month, uint8_t day)
{
  const TC_X509_time date = {year, month, day, 0, 0, 0};
  int64_t seconds = 0;
  return tc_x509_time_to_unix(&date, &seconds) == TC_TLV_OK ? seconds : INT64_MAX;
}

/* Section 6.3.2: the longest Validity Period by notBefore date. The period
 * includes both ends (section 1.6.1), and a day is 86,400 seconds. */
static TC_TLV_result validity_permitted(const TC_X509_certificate* certificate, int64_t* not_before)
{
  int64_t start, end, days;
  if (tc_x509_time_to_unix(&certificate->not_before, &start) != TC_TLV_OK ||
      tc_x509_time_to_unix(&certificate->not_after, &end) != TC_TLV_OK)
    return TC_TLV_INVALID;
  *not_before = start;
  if (start >= date_seconds(2029, 3, 15))
    days = 47;
  else if (start >= date_seconds(2027, 3, 15))
    days = 100;
  else if (start >= date_seconds(2026, 3, 15))
    days = 200;
  else
    days = 398;
  return require(end >= start && end - start < days * 86400);
}

static uint8_t lower(uint8_t c)
{
  return c >= 'A' && c <= 'Z' ? (uint8_t)(c - 'A' + 'a') : c;
}

/* 1 when name is zone or lies below it, ignoring ASCII case. */
static int within_zone(TC_bytes name, const char* zone, size_t length)
{
  size_t i;
  if (name.length < length || (name.length > length && name.data[name.length - length - 1] != '.'))
    return 0;
  for (i = 0; i < length; ++i)
    if (lower(name.data[name.length - length + i]) != (uint8_t)zone[i])
      return 0;
  return 1;
}

/* Section 7.1.2.7.12: a Fully-Qualified Domain Name or Wildcard Domain Name of
 * P-Labels and Non-Reserved LDH Labels. A single label, also below "*.", and a
 * numeric top-level label name no public domain (Internal Name, section 1.6.1,
 * and section 3.2.2.6). The reverse zones "in-addr.arpa" and "ip6.arpa" and the
 * names below them are refused for certificates issued from 2026-03-15. */
static TC_TLV_result dns_name_permitted(const baseline_context* c, TC_bytes name,
                                        int64_t not_before)
{
  size_t i, start = 0, labels = 0;
  int numeric = 0;
  TC_TLV_result result = tc_x509_dns_name_conforms(name, c->work);
  if (result != TC_TLV_OK)
    return result;
  if (name.length > 2 && name.data[0] == '*')
    start = 2;
  for (i = start; i <= name.length; ++i) {
    if (i < name.length && name.data[i] != '.') {
      numeric &= name.data[i] >= '0' && name.data[i] <= '9';
      continue;
    }
    /* Reserved LDH labels hold "--" third and fourth. P-Labels are "xn--". */
    if (i - start >= 4 && name.data[start + 2] == '-' && name.data[start + 3] == '-' &&
        (lower(name.data[start]) != 'x' || lower(name.data[start + 1]) != 'n'))
      return TC_TLV_INVALID;
    ++labels;
    if (i == name.length)
      break;
    start = i + 1;
    numeric = 1;
  }
  if (labels < 2 || numeric)
    return TC_TLV_INVALID;
  return require(not_before < date_seconds(2026, 3, 15) ||
                 (!within_zone(name, "in-addr.arpa", 12) && !within_zone(name, "ip6.arpa", 8)));
}

static size_t write_decimal(uint8_t* out, unsigned value)
{
  size_t length = 0;
  if (value >= 100)
    out[length++] = (uint8_t)('0' + value / 100);
  if (value >= 10)
    out[length++] = (uint8_t)('0' + value / 10 % 10);
  out[length++] = (uint8_t)('0' + value % 10);
  return length;
}

static size_t write_ipv4(uint8_t* out, const uint8_t* address)
{
  size_t i, length = 0;
  for (i = 0; i < IPV4_BYTES; ++i) {
    if (i)
      out[length++] = '.';
    length += write_decimal(out + length, address[i]);
  }
  return length;
}

/* One 16-bit group in lowercase hexadecimal without leading zeros. */
static size_t write_group(uint8_t* out, unsigned group)
{
  size_t length = 0;
  int shift;
  for (shift = 12; shift >= 0; shift -= 4) {
    const unsigned digit = (group >> shift) & 15u;
    if (digit || length || !shift)
      out[length++] = (uint8_t)(digit < 10 ? '0' + digit : 'a' + digit - 10);
  }
  return length;
}

/* RFC 5952 section 5: an IPv4-mapped address may end in dotted decimal. Returns
 * zero for any other address. */
static size_t write_mapped(uint8_t* out, const uint8_t* address)
{
  static const uint8_t mapped[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (memcmp(address, mapped, sizeof mapped))
    return 0;
  memcpy(out, "::ffff:", 7);
  return 7 + write_ipv4(out + 7, address + sizeof mapped);
}

/* RFC 5952 section 4: "::" replaces the first longest run of two or more zero
 * groups. */
static size_t write_ipv6(uint8_t* out, const uint8_t* address)
{
  enum { GROUPS = 8 };
  unsigned groups[GROUPS];
  size_t i, length = 0, run = 0, best = 0, best_start = GROUPS;
  for (i = 0; i < GROUPS; ++i) {
    groups[i] = ((unsigned)address[2 * i] << 8) | address[2 * i + 1];
    run = groups[i] ? 0 : run + 1;
    if (run > best && run > 1) {
      best = run;
      best_start = i + 1 - run;
    }
  }
  for (i = 0; i < GROUPS;) {
    if (i == best_start) {
      out[length++] = ':';
      out[length++] = ':';
      i += best;
      continue;
    }
    if (i && i != best_start + best)
      out[length++] = ':';
    length += write_group(out + length, groups[i++]);
  }
  return length;
}

/* 1 when the common name text is the subjectAltName entry in the form section
 * 7.1.4.3 requires: a dNSName character for character, an IPv4 address in
 * dotted decimal (RFC 3986 section 3.2.2) or an IPv6 address as in RFC 5952
 * section 4. The dotted form that section 5 recommends for IPv4-mapped
 * addresses also matches. */
static int common_name_matches(TC_bytes text, const TC_X509_general_name* entry)
{
  uint8_t address[IP_TEXT_BYTES];
  size_t length;
  if (entry->type == NAME_DNS)
    return tc_pki_equal(text, entry->value);
  if (entry->value.length == IPV4_BYTES)
    length = write_ipv4(address, entry->value.data);
  else {
    length = write_mapped(address, entry->value.data);
    if (length && tc_pki_equal(text, (TC_bytes){address, length}))
      return 1;
    length = write_ipv6(address, entry->value.data);
  }
  return tc_pki_equal(text, (TC_bytes){address, length});
}

/* Read the subject's commonName. Section 7.1.4.3 allows one, and section
 * 7.1.4.2 encodes it as UTF8String or PrintableString of at most 64 characters.
 * It has to equal an ASCII subjectAltName entry, so octets count characters.
 * text stays NULL when there is none. */
static TC_TLV_result common_name(const baseline_context* c, TC_bytes subject, TC_bytes* text)
{
  static const uint8_t common_name_oid[] = {0x55, 4, 3};
  enum { UTF8_STRING = 0x0c, PRINTABLE_STRING = 0x13, COMMON_NAME_CHARACTERS = 64 };
  TC_TLV_reader name, attributes;
  TC_X509_name_attribute attribute;
  TC_TLV_element value;
  TC_bytes rdn;
  text->data = NULL;
  text->length = 0;
  if (tc_pki_work_charge(c->work, subject.length) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  TC_TLV_result result = tc_x509_name_init(&name, subject, c->input->limits);
  if (result != TC_TLV_OK)
    return result;
  while ((result = tc_x509_rdn_next(&name, &rdn)) == TC_TLV_OK) {
    result = tc_tlv_reader_init(&attributes, rdn, TC_TLV_DER, c->input->limits);
    if (result != TC_TLV_OK)
      return result;
    while ((result = tc_x509_name_next_attribute(&attributes, c->work, &attribute, NULL)) ==
           TC_TLV_OK) {
      if (!tc_pki_equal(attribute.oid, OID(common_name_oid)))
        continue;
      result = tc_tlv_read_definite(attribute.value, TC_TLV_DER, c->input->limits, &value);
      if (result != TC_TLV_OK)
        return result;
      if (text->data || !value.value.length || value.value.length > COMMON_NAME_CHARACTERS ||
          (!tc_tlv_tag_is(&value, UTF8_STRING) && !tc_tlv_tag_is(&value, PRINTABLE_STRING)))
        return TC_TLV_INVALID;
      *text = value.value;
    }
    if (result != TC_TLV_END)
      return result;
  }
  return result == TC_TLV_END ? TC_TLV_OK : result;
}

/* Sections 7.1.2.7.12 and 7.1.4.3: subjectAltName holds only dNSName and
 * iPAddress entries, at least one, and is critical exactly when the subject is
 * empty. A commonName repeats one entry. */
static TC_NOINLINE TC_TLV_result names_permitted(const baseline_context* c,
                                                 const TC_X509_certificate* certificate,
                                                 const TC_X509_extension_summary* extensions,
                                                 int64_t not_before)
{
  /* An empty Name is the two octets of an empty SEQUENCE. */
  const int empty_subject = certificate->subject.length == 2;
  TC_X509_general_names_reader names;
  TC_X509_general_name entry;
  TC_bytes text;
  size_t count = 0;
  int repeated = 0;
  if (!tc_x509_summary_has(extensions, TC_X509_SUMMARY_SUBJECT_ALT_NAME) ||
      tc_x509_summary_critical(extensions, TC_X509_SUMMARY_SUBJECT_ALT_NAME) != empty_subject)
    return TC_TLV_INVALID;
  const TC_bytes san = extensions->values[TC_X509_SUMMARY_SUBJECT_ALT_NAME];
  TC_TLV_result result = common_name(c, certificate->subject, &text);
  if (result != TC_TLV_OK)
    return result;
  if (tc_pki_work_charge(c->work, san.length) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  result = tc_x509_general_names_init(&names, san, c->input->limits, c->workspace->names.frames);
  if (result != TC_TLV_OK)
    return result;
  while ((result = tc_x509_general_name_next(&names, &entry)) == TC_TLV_OK) {
    if (entry.type == NAME_DNS) {
      result = dns_name_permitted(c, entry.value, not_before);
      if (result != TC_TLV_OK)
        return result;
    } else if (entry.type != NAME_IP ||
               (entry.value.length != IPV4_BYTES && entry.value.length != IPV6_BYTES))
      return TC_TLV_INVALID;
    ++count;
    if (text.data) {
      if (tc_pki_work_charge(c->work, text.length) != TC_TLV_OK)
        return TC_TLV_LIMIT;
      repeated |= common_name_matches(text, &entry);
    }
  }
  if (result != TC_TLV_END)
    return result;
  return require(count && (!text.data || repeated));
}

/* Section 7.1.2.7.9: certificatePolicies with exactly one reserved identifier
 * (section 7.1.6.1) and without anyPolicy. */
static TC_TLV_result policies_permitted(const baseline_context* c,
                                        const TC_X509_extension_summary* extensions)
{
  /* 2.23.140.1: the Extended Validation identifier ends in .1 and the three
   * Baseline Requirements identifiers in .2.1 to .2.3. */
  static const uint8_t cabf[] = {0x67, 0x81, 0x0c, 1};
  static const uint8_t any_policy[] = {0x55, 0x1d, 0x20, 0};
  enum { EXTENDED_VALIDATION = 1, BASELINE = 2, INDIVIDUAL_VALIDATED = 3 };
  TC_X509_policy_reader policies;
  TC_X509_policy policy;
  size_t reserved = 0;
  if (!tc_x509_summary_has(extensions, TC_X509_SUMMARY_POLICIES))
    return TC_TLV_INVALID;
  const TC_bytes value = extensions->values[TC_X509_SUMMARY_POLICIES];
  TC_TLV_result result = tc_x509_policies_init(&policies, value, c->input->limits,
                                               c->workspace->oids, c->workspace->oid_capacity);
  if (result != TC_TLV_OK)
    return result;
  for (;;) {
    if (tc_pki_work_charge(c->work, value.length) != TC_TLV_OK)
      return TC_TLV_LIMIT;
    result = tc_x509_policy_next(&policies, &policy);
    if (result != TC_TLV_OK)
      break;
    if (tc_pki_equal(policy.oid, OID(any_policy)))
      return TC_TLV_INVALID;
    if (policy.oid.length > sizeof cabf && !memcmp(policy.oid.data, cabf, sizeof cabf)) {
      const uint8_t* arcs = policy.oid.data + sizeof cabf;
      const size_t length = policy.oid.length - sizeof cabf;
      reserved +=
          (length == 1 && arcs[0] == EXTENDED_VALIDATION) ||
          (length == 2 && arcs[0] == BASELINE && arcs[1] >= 1 && arcs[1] <= INDIVIDUAL_VALIDATED);
    }
  }
  if (result != TC_TLV_END)
    return result;
  return require(reserved == 1);
}

/* 1 for the INTEGER contents of a number above zero and below 2^159 (sections
 * 7.1.2.1, 7.1.2.2, 7.1.2.6 and 7.1.2.7). RFC 5280 section 4.1.2.2 also allows
 * 20 octets with the top bit set, which take a leading zero octet here. */
static int serial_permitted(TC_bytes serial)
{
  enum { MAX_CONTENT_BYTES = 20 };
  return serial.length && serial.length <= MAX_CONTENT_BYTES && !(serial.data[0] & 0x80) &&
         (serial.data[0] || serial.length > 1);
}

/* 1 when issuerUniqueID [1] or subjectUniqueID [2] follows the
 * SubjectPublicKeyInfo in the TBSCertificate (RFC 5280 section 4.1). */
static int unique_identifier_present(const TC_X509_certificate* certificate)
{
  enum { ISSUER_UNIQUE_ID = 0x81, SUBJECT_UNIQUE_ID = 0x82 };
  const uint8_t* next = certificate->spki.data + certificate->spki.length;
  return next < certificate->tbs.data + certificate->tbs.length &&
         (*next == ISSUER_UNIQUE_ID || *next == SUBJECT_UNIQUE_ID);
}

/* Section 7.1.2.1 applied to the certificate the anchor record came from. */
static TC_NOINLINE TC_TLV_result root_permitted(const baseline_context* c,
                                                const TC_X509_store_anchor* anchor,
                                                TC_bytes* identifier)
{
  TC_X509_extension_summary extensions;
  baseline_subject subject = {&extensions, &anchor->trust.public_key, {NULL, 0}, {NULL, 0}};
  TC_TLV_reader reader;
  TC_TLV_result result;
  /* A name and key carry nothing to check, nor does a record built without the
   * certificate's serial number. */
  if (!anchor->certificate_version || !anchor->certificate_serial.data)
    return TC_TLV_UNSUPPORTED;
  if (anchor->certificate_version != 3 || !anchor->certificate_extensions.data ||
      !serial_permitted(anchor->certificate_serial))
    return TC_TLV_INVALID;
  result =
      tc_tlv_reader_init(&reader, anchor->certificate_extensions, TC_TLV_DER, c->input->limits);
  if (result != TC_TLV_OK)
    return result;
  result = tc_x509_extensions_summarize_list(&reader, c->input->limits, c->work, &extensions);
  if (result != TC_TLV_OK)
    return result;
  result =
      tc_tlv_reader_init(&reader, anchor->certificate_extensions, TC_TLV_DER, c->input->limits);
  if (result == TC_TLV_OK)
    result = key_identifiers(c, &reader, &subject);
  if (result == TC_TLV_OK)
    result = role_permitted(c, &subject, subject.identifier, ROOT_CA);
  *identifier = subject.identifier;
  return result;
}

TC_TLV_result tc_x509_baseline_check(const tc_x509_path_input* input,
                                     const TC_X509_store_anchor* anchor,
                                     const tc_x509_extension_workspace* workspace, size_t* work)
{
  const baseline_context c = {input, workspace, work};
  const TC_X509_public_key* issuer_key = &anchor->trust.public_key;
  TC_bytes issuer_identifier = {NULL, 0}, issuer_name = anchor->trust.name;
  size_t i;
  TC_TLV_result result = root_permitted(&c, anchor, &issuer_identifier);
  if (result != TC_TLV_OK)
    return result;
  for (i = 0; i < input->count; ++i) {
    const baseline_role role = i + 1 == input->count ? SUBSCRIBER : SUBORDINATE_CA;
    const TC_X509_certificate* certificate;
    baseline_subject subject = {NULL, NULL, {NULL, 0}, {NULL, 0}};
    TC_TLV_reader reader;
    int64_t not_before = 0;
    result = tc_x509_path_certificate(input, i, work, &certificate);
    if (result == TC_TLV_OK)
      result = tc_x509_path_summary(input, i, workspace->names.names, work, &subject.extensions);
    if (result != TC_TLV_OK)
      return result;
    subject.key = &certificate->public_key;
    /* Sections 7.1.1 and 7.1.2: version 3, a serial number above zero and
     * below 2^159, and no unique identifiers. Section 7.1.4.1: the issuer
     * repeats the issuing CA's encoded subject. The issuer's key decides the
     * signature algorithm. */
    if (tc_pki_work_charge(work, issuer_name.length) != TC_TLV_OK)
      return TC_TLV_LIMIT;
    if (certificate->version != 3 || !serial_permitted(certificate->serial) ||
        unique_identifier_present(certificate) || !tc_pki_equal(certificate->issuer, issuer_name))
      return TC_TLV_INVALID;
    result = signature_permitted(&certificate->signature_algorithm, issuer_key);
    if (result == TC_TLV_OK)
      result = tc_pki_extensions_init(&reader, certificate, input->limits, work);
    if (result == TC_TLV_OK)
      result = key_identifiers(&c, &reader, &subject);
    if (result == TC_TLV_OK)
      result = role_permitted(&c, &subject, issuer_identifier, role);
    if (result == TC_TLV_OK && role == SUBSCRIBER) {
      result = validity_permitted(certificate, &not_before);
      if (result == TC_TLV_OK)
        result = names_permitted(&c, certificate, subject.extensions, not_before);
      if (result == TC_TLV_OK)
        result = policies_permitted(&c, subject.extensions);
    }
    if (result != TC_TLV_OK)
      return result;
    issuer_key = subject.key;
    issuer_identifier = subject.identifier;
    issuer_name = certificate->subject;
  }
  return TC_TLV_OK;
}
#endif
