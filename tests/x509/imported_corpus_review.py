# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Expected results of the imported BoringSSL and OpenSSL cases that differ
from upstream, and the reasons upstream items have no case.

DEVIATIONS maps a case to (outcome, reason). imported_corpus.py --report
prints every case for re-review."""

# Current default.
ANCHOR_EXPIRED = (
    "An anchor outside its validity period is rejected (RFC 5280 section 6.2 condition, TC_X509_PATH_ALLOW_EXPIRED_ANCHOR).")
ANCHOR_NOT_CA = (
    "An anchor with cA=FALSE is rejected (RFC 5280 section 4.2.1.9, TC_X509_PATH_ALLOW_NON_CA_ANCHOR).")
ANCHOR_NO_BASIC_CONSTRAINTS = (
    "A version 3 anchor without critical basicConstraints is rejected (RFC 5280 section 4.2.1.9, TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS).")

# Anchor constraints.
ANCHOR_POLICY = (
    "Anchor certificate policy constraints apply at once, without SkipCerts counts (RFC 5937 section 3.2).")
ANCHOR_PATH_LENGTH = (
    "The anchor pathLenConstraint bounds the path (RFC 5937 section 3.2).")
ANCHOR_MAPPINGS = (
    "A critical anchor policyMappings extension has no anchor control to apply it, so the anchor is unsupported (RFC 5937 section 3.2).")
ANCHOR_KEY_USAGE = (
    "An anchor keyUsage without keyCertSign cannot issue certificates (RFC 5280 section 4.2.1.3).")
ANCHOR_PURPOSE = (
    "The requested purpose is not checked against the anchor certificate, which supplies a name, a key and path controls (RFC 5280 section 6.1.1(d), RFC 5937 section 3.2).")
ANCHOR_NEED_NOT_BE_ROOT = (
    "Any trusted name and key may be the anchor, self-signed or not (RFC 5280 section 6.1.1(d)).")
TARGET_AS_ANCHOR = (
    "The anchor must issue the first path certificate. Trusting the target itself is not a path (RFC 5280 section 6.1).")

# Certificate profile.
CA_BIT_REQUIRED = (
    "keyCertSign or pathLenConstraint without cA=TRUE violates the profile (RFC 5280 sections 4.2.1.3 and 4.2.1.9).")
CA_NOT_CRITICAL = (
    "A CA certificate marks basicConstraints non-critical (RFC 5280 section 4.2.1.9).")
EC_KEY_ENCIPHERMENT = (
    "An EC key cannot encipher keys (RFC 8813 section 3).")
YEAR_ZERO = (
    "The validity uses GeneralizedTime for the year 0000, where UTCTime is required through 2049 (RFC 5280 section 4.1.2.5).")
DNS_SYNTAX = (
    "The leaf dNSName contains spaces and is not in preferred name syntax (RFC 5280 section 4.2.1.6).")
EXPLICIT_DEFAULT = (
    "The target encodes a DEFAULT FALSE value, which DER forbids (X.690 section 11.5).")
EMPTY_SUBTREES = (
    "The anchor has an empty excludedSubtrees list (RFC 5280 section 4.2.1.10).")
KEY_ALGORITHM = (
    "The anchor has a non-critical basicConstraints and no keyUsage (RFC 5280 sections 4.2.1.9 "
    "and 4.2.1.3). With the profile exception the result is unsupported, because its key is identified as id-ea-rsa "
    "(2.5.8.1.1) and rsaEncryption identifies RSA keys (RFC 3279 section 2.3.1).")
UNKNOWN_KEY_ALGORITHM = (
    "The signer key is identified as 1.2.3.4, an algorithm the library does not implement, so the "
    "signature cannot be judged (RFC 5280 section 4.1.2.7 refers key identifiers to RFC 3279, "
    "RFC 4055 and RFC 4491).")
ODD_MODULUS = (
    "The signing keys have 2047-bit moduli, below the 2048-bit minimum of the default strength "
    "rule (SP 800-131A Rev. 2 Table 2). With the weak key exception the result is unsupported.")

# Fail closed.
CRITICAL_EXTENSION = (
    "A critical extension that the path validator does not process (RFC 5280 section 4.2).")
MAILBOX_CONSTRAINT = (
    "A mailbox-specific rfc822Name constraint is not implemented (RFC 5280 section 4.2.1.10, docs/x509-path.md).")
SHA3 = (
    "SHA-3 certificate signatures are not implemented by the native provider.")
DSA = (
    "DSA certificate signatures are not implemented.")
MD5 = (
    "MD5 certificate signatures are not implemented.")
SMALL_RSA = (
    "RSA moduli below the supported widths are not implemented.")

# Resource limit.
NAME_WORK = (
    "The name constraint checks exceed the reader's work budget.")
DEPTH = (
    "The path is longer than max_certificates, reported as a limit.")

# Accepted where upstream rejects. Each needs review.
PURPOSE_PROFILE = (
    "Purpose checks cover extendedKeyUsage (RFC 5280 section 4.2.1.12). The extra leaf rules of the upstream browser, code signing and time stamping profiles are not checked.")

# Purpose mapping.
CA_EKU_ABSENT = (
    "The upstream strict clientAuth rule requires the purpose in the intermediate. A CA certificate without extendedKeyUsage is unrestricted, and TC_X509_PATH_REQUIRE_EXTENDED_KEY_USAGE applies to the target (RFC 5280 section 4.2.1.12).")
LEAF_ONLY_STRICT = (
    "SERVER_AUTH_STRICT_LEAF is strict for the leaf only. TC_X509_PATH_INHIBIT_ANY_PURPOSE applies to the whole path.")

# CRL.
CRL_EXTENSION_DER = (
    "The unknown extension value is not DER, so the CRL index rejects the CRL (RFC 5280 section 4.1, X.690).")
CRL_NEXT_UPDATE = (
    "A CRL without nextUpdate gives no current status (RFC 5280 section 5.1.2.5).")
CRL_SIGN_USAGE = (
    "A version 3 CRL issuer without keyUsage cannot sign CRLs (RFC 10007 section 4).")
INTERMEDIATE_NOT_CA = (
    "The path holds a version 3 intermediate without basicConstraints (RFC 5280 section 6.1.4 (k)).")
ISSUER_CRL_FALLBACK = (
    "The certificate issuer's CRL still counts when the distribution point names another CRL issuer (RFC 5280 section 6.3.3, final paragraph).")
OWN_INDIRECT_CRL = (
    "An indirectCRL from the certificate issuer covers the issuer's own certificates (RFC 5280 section 6.3.3 (b)(1)).")
CRL_AGE = (
    "Freshness comes from thisUpdate and nextUpdate. The reader sets no maximum age (RFC 5280 section 6.3.3 (a)).")
V1_USER_CERTS = (
    "A version 1 leaf has no cA assertion, so onlyContainsUserCerts covers it (RFC 5280 section 6.3.3 (b)(2)(ii)).")

# Certificate reader.
SHALLOW_PARSE = (
    "Upstream splits the outer structure only. TC_X509_read parses every field, and this skeleton is not a certificate (RFC 5280 section 4.1).")
BOOLEAN_DEFAULT = (
    "basicConstraints encodes cA FALSE, a DEFAULT value that DER omits (X.690 section 11.5).")
NEGATIVE_SERIAL = (
    "The serial number is negative (RFC 5280 section 4.1.2.2).")

# Name matching and name constraint queries.
TRAILING_DOT_BASE = (
    "A constraint base with a trailing period is not in preferred name syntax, so the extension is invalid (RFC 5280 sections 4.2.1.6 and 4.2.1.10).")
DOT_BASE = (
    "A dNSName constraint with a leading period or an empty label is not a host name (RFC 5280 section 4.2.1.10).")
DNS_SAN_SYNTAX = (
    "The queried dNSName is not in preferred name syntax (RFC 5280 section 4.2.1.6).")
PARTIAL_WILDCARD = (
    "Only a whole leftmost wildcard label is evaluated. Other uses of '*' are unsupported (docs/x509-path.md).")
EMPTY_QUERY = (
    "The query is carried in a subjectAltName, where an empty name is invalid (RFC 5280 section 4.2.1.6).")
NAME_FORM = (
    "Constraints on x400Address, ediPartyName and registeredID are not implemented (RFC 5280 section 4.2.1.10, docs/x509-path.md).")
MAILBOX_SYNTAX = (
    "The mail name is not a mailbox, and a malformed name is invalid (RFC 5280 section 4.2.1.6).")
MAIL_BASE = (
    "The constraint base is empty, an address literal or has an empty local part, so it names no mailbox, host or domain (RFC 5280 section 4.2.1.10).")
QUOTED_MAILBOX = (
    "A quoted local part is a Mailbox, and its host is inside the permitted host (RFC 5280 sections 4.2.1.6 and 4.2.1.10). Upstream does not support the form.")
EMAIL_STRING = (
    "The subject emailAddress is not an IA5String (RFC 5280 section 4.1.2.6).")
OTHER_NAME_VALUE = (
    "The upstream otherName omits the [0] EXPLICIT wrapper (RFC 5280 section 4.2.1.6).")
URI_BASE = (
    "A URI constraint names a host or domain. The upstream base is a whole URI (RFC 5280 section 4.2.1.10).")
UNPREPARED_VALUES = (
    "Differing TeletexString values have no comparison rule, so the result is unsupported (RFC 5280 section 7.1, TC_X509_name_equal).")
DC_SPACES = (
    "domainComponent compares as a domain label, ignoring ASCII case only, so the padding spaces are significant (RFC 5280 section 7.3).")

# OCSP responses.
EXTENSION_NOT_DER = (
    "The extension value is the text DEADBEEF, which is not a DER value (RFC 5280 section 4.2).")
OCSP_SERIAL = (
    "The serial number is negative (RFC 5280 section 4.1.2.2).")
OCSP_TRUNCATED = (
    "The response holds a truncated DER value.")
EMPTY_SAN = (
    "The delegated responder certificate holds an empty subjectAltName, so it is invalid (RFC 5280 section 4.2.1.6). The rejected D3 cases meet the same certificate.")
PRODUCED_AT = (
    "producedAt precedes the target certificate. The OCSP acceptance requirements set no such rule (RFC 6960 section 3.2), and this library checks producedAt only against the evaluation time.")

DEVIATIONS = {
    "boringssl/chain/expired-root/not-after":
        ("invalid", ANCHOR_EXPIRED),
    "boringssl/chain/expired-root/not-after-ta-with-constraints":
        ("invalid", ANCHOR_EXPIRED),
    "boringssl/chain/expired-root/not-before":
        ("invalid", ANCHOR_EXPIRED),
    "boringssl/chain/intermediate-basic-constraints-not-critical/main":
        ("invalid", CA_NOT_CRITICAL),
    "boringssl/chain/intermediate-eku-any-and-clientauth/serverauth-strict-leaf":
        ("invalid", LEAF_ONLY_STRICT),
    "boringssl/chain/intermediate-eku-c2pamanifest/any":
        ("invalid", YEAR_ZERO),
    "boringssl/chain/intermediate-eku-c2patimestamping/any":
        ("invalid", YEAR_ZERO),
    "boringssl/chain/intermediate-eku-mlsclientauth/mlsclientauth":
        ("invalid", YEAR_ZERO),
    "boringssl/chain/intermediate-invalid-spki/main":
        ("unsupported", UNKNOWN_KEY_ALGORITHM),
    "boringssl/chain/intermediate-unknown-critical-extension/main":
        ("unsupported", CRITICAL_EXTENSION),
    "boringssl/chain/issuer-and-subject-not-byte-for-byte-equal/anchor":
        ("invalid", ODD_MODULUS),
    "boringssl/chain/many-names/ok-all-types":
        ("limit", NAME_WORK),
    "boringssl/chain/many-names/toomany-all-types":
        ("limit", NAME_WORK),
    "boringssl/chain/many-names/toomany-dirnames-excluded":
        ("limit", NAME_WORK),
    "boringssl/chain/many-names/toomany-dirnames-permitted":
        ("limit", NAME_WORK),
    "boringssl/chain/many-names/toomany-dns-excluded":
        ("limit", NAME_WORK),
    "boringssl/chain/many-names/toomany-dns-permitted":
        ("limit", NAME_WORK),
    "boringssl/chain/many-names/toomany-ips-excluded":
        ("limit", NAME_WORK),
    "boringssl/chain/many-names/toomany-ips-permitted":
        ("limit", NAME_WORK),
    "boringssl/chain/policies-inhibit-anypolicy-by-root-fail/main":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policies-inhibit-anypolicy-by-root-ok/main":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policies-inhibit-anypolicy-by-root-ok/ta-with-constraints":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policies-inhibit-mapping-by-root-fail/main":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policies-inhibit-mapping-by-root-ok/main":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policies-inhibit-mapping-by-root-ok/ta-with-constraints":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policies-on-root-wrong/main":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policies-required-by-root-fail/main":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policies-required-by-root-ok/main":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policies-required-by-root-ok/ta-with-constraints":
        ("invalid", ANCHOR_POLICY),
    "boringssl/chain/policy-mappings-on-root-fail/main":
        ("unsupported", ANCHOR_MAPPINGS),
    "boringssl/chain/policy-mappings-on-root-fail/ta-with-constraints":
        ("unsupported", ANCHOR_MAPPINGS),
    "boringssl/chain/policy-mappings-on-root-ok/main":
        ("unsupported", ANCHOR_MAPPINGS),
    "boringssl/chain/policy-mappings-on-root-ok/ta-with-constraints":
        ("unsupported", ANCHOR_MAPPINGS),
    "boringssl/chain/root-basic-constraints-ca-false/main":
        ("invalid", ANCHOR_NOT_CA),
    "boringssl/chain/root-eku-clientauth/serverauth-ta-with-constraints":
        ("valid", ANCHOR_PURPOSE),
    "boringssl/chain/root-eku-clientauth/serverauth-ta-with-constraints-strict":
        ("valid", ANCHOR_PURPOSE),
    "boringssl/chain/root-eku-clientauth/serverauth-ta-with-expiration-and-constraints":
        ("valid", ANCHOR_PURPOSE),
    "boringssl/chain/root-lacks-basic-constraints/main":
        ("invalid", ANCHOR_NO_BASIC_CONSTRAINTS),
    "boringssl/chain/root-lacks-basic-constraints/ta-with-constraints":
        ("invalid", ANCHOR_NO_BASIC_CONSTRAINTS),
    "boringssl/chain/root-lacks-basic-constraints/ta-with-require-basic-constraints":
        ("invalid", ANCHOR_NO_BASIC_CONSTRAINTS),
    "boringssl/chain/root-lacks-keycertsign-key-usage/main":
        ("invalid", ANCHOR_KEY_USAGE),
    "boringssl/chain/target-eku-clientauth/clientauth-strict":
        ("valid", CA_EKU_ABSENT),
    "boringssl/chain/target-eku-many/clientauth-strict":
        ("valid", CA_EKU_ABSENT + " " + PURPOSE_PROFILE),
    "boringssl/chain/target-eku-many/clientauth-strict-leaf":
        ("valid", PURPOSE_PROFILE),
    "boringssl/chain/target-eku-many/serverauth-strict":
        ("valid", PURPOSE_PROFILE),
    "boringssl/chain/target-eku-many/serverauth-strict-leaf":
        ("valid", PURPOSE_PROFILE),
    "boringssl/chain/target-has-ca-basic-constraints/strict":
        ("valid", PURPOSE_PROFILE),
    "boringssl/chain/target-has-keycertsign-but-not-ca/main":
        ("invalid", CA_BIT_REQUIRED),
    "boringssl/chain/target-has-pathlen-but-not-ca/main":
        ("invalid", CA_BIT_REQUIRED),
    "boringssl/chain/target-msapplicationpolicies-and-eku/main":
        ("unsupported", CRITICAL_EXTENSION),
    "boringssl/chain/target-msapplicationpolicies-no-eku/main":
        ("unsupported", CRITICAL_EXTENSION),
    "boringssl/chain/target-serverauth-various-keyusages/ec-keyEncipherment":
        ("invalid", EC_KEY_ENCIPHERMENT),
    "boringssl/chain/target-unknown-critical-extension/main":
        ("unsupported", CRITICAL_EXTENSION),
    "boringssl/chain/unknown-critical-policy-qualifier/main":
        ("unsupported", CRITICAL_EXTENSION),
    "boringssl/chain/violates-pathlen-1-from-root/main":
        ("invalid", ANCHOR_PATH_LENGTH),
    "boringssl/crl/bad_crldp_has_crlissuer":
        ("valid/unrevoked", ISSUER_CRL_FALLBACK),
    "boringssl/crl/bad_idp_indirectcrl":
        ("valid/unrevoked", OWN_INDIRECT_CRL),
    "boringssl/crl/bad_key_rollover_signature":
        ("invalid", INTERMEDIATE_NOT_CA),
    "boringssl/crl/bad_thisupdate_too_old":
        ("valid/unrevoked", CRL_AGE),
    "boringssl/crl/good_fake_extension":
        ("valid/crl_invalid", CRL_EXTENSION_DER),
    "boringssl/crl/good_fake_extension_no_nextupdate":
        ("valid/crl_invalid", CRL_EXTENSION_DER),
    "boringssl/crl/good_issuer_no_keyusage":
        ("valid/invalid", CRL_SIGN_USAGE),
    "boringssl/crl/good_key_rollover":
        ("invalid", INTERMEDIATE_NOT_CA),
    "boringssl/crl/good_no_nextupdate":
        ("valid/unsupported", CRL_NEXT_UPDATE),
    "boringssl/crl/invalid_idp_onlycontainsusercerts_v1_leaf":
        ("valid/unrevoked", V1_USER_CERTS),
    "boringssl/crl/invalid_key_rollover_issuer_keyusage_no_crlsign":
        ("invalid", INTERMEDIATE_NOT_CA),
    "boringssl/crl/revoked_fake_crlentryextension":
        ("valid/invalid", CRL_EXTENSION_DER),
    "boringssl/crl/revoked_key_rollover":
        ("invalid", INTERMEDIATE_NOT_CA),
    "boringssl/crl/revoked_no_nextupdate":
        ("valid/unsupported", CRL_NEXT_UPDATE),
    "boringssl/parse/cert_skeleton":
        ("reject", SHALLOW_PARSE),
    "boringssl/parse/cert_version3":
        ("reject", BOOLEAN_DEFAULT),
    "boringssl/path_builder/TestDepthLimit-2":
        ("limit", DEPTH),
    "boringssl/path_builder/TestEndEntityHasSameNameAndSpkiAsIntermediate":
        ("valid", ANCHOR_NEED_NOT_BE_ROOT),
    "boringssl/verify/DepthLimit-2":
        ("limit", DEPTH),
    "openssl/smime/badrsa-0":
        ("reject", NEGATIVE_SERIAL),
    "openssl/verify/accept-cert-generated-with-ec-and-sha3-224":
        ("unsupported", SHA3),
    "openssl/verify/accept-cert-generated-with-ec-and-sha3-256":
        ("unsupported", SHA3),
    "openssl/verify/accept-cert-generated-with-ec-and-sha3-384":
        ("unsupported", SHA3),
    "openssl/verify/accept-cert-generated-with-ec-and-sha3-512":
        ("unsupported", SHA3),
    "openssl/verify/accept-critical-ocsp-no-check":
        ("unsupported", CRITICAL_EXTENSION),
    "openssl/verify/accept-dsa-cert-chain-with-sha-384-signatures":
        ("unsupported", DSA),
    "openssl/verify/accept-dsa-cert-chain-with-sha-512-signatures":
        ("unsupported", DSA),
    "openssl/verify/accept-last-resort-direct-leaf-match":
        ("invalid", TARGET_AS_ANCHOR),
    "openssl/verify/accept-last-resort-direct-leaf-match-2":
        ("invalid", TARGET_AS_ANCHOR),
    "openssl/verify/accept-last-resort-direct-leaf-match-ed25519-signed-self-issued-cert":
        ("invalid", TARGET_AS_ANCHOR),
    "openssl/verify/accept-md5-intermediate-at-auth-level-0":
        ("unsupported", MD5),
    "openssl/verify/accept-md5-leaf-at-auth-level-0":
        ("unsupported", MD5),
    "openssl/verify/accept-mixed-rsa-ecc-chain":
        ("invalid", DNS_SYNTAX),
    "openssl/verify/accept-non-ca-with-pathlen-0-by-default":
        ("invalid", CA_BIT_REQUIRED),
    "openssl/verify/accept-rsa-768-intermediate-at-auth-level-0":
        ("unsupported", SMALL_RSA),
    "openssl/verify/accept-rsa-768-root-at-auth-level-0":
        ("unsupported", SMALL_RSA),
    "openssl/verify/accept-trusted-ed25519-self-signed-ca-cert":
        ("invalid", ANCHOR_NO_BASIC_CONSTRAINTS),
    "openssl/verify/accept-trusted-self-signed-ee-cert-excluding-key-usage-keycertsign":
        ("invalid", ANCHOR_KEY_USAGE),
    "openssl/verify/accept-trusted-self-signed-ee-cert-with-key-usage-keycertsign-also-when-strict":
        ("invalid", CA_BIT_REQUIRED),
    "openssl/verify/accept-x25519-ee-cert-issued-by-trusted-ed25519-self-signed-ca-cert":
        ("invalid", EXPLICIT_DEFAULT),
    "openssl/verify/fail-client-purpose":
        ("valid", ANCHOR_PURPOSE),
    "openssl/verify/fail-client-purpose-intermediate-trusted":
        ("valid", ANCHOR_PURPOSE),
    "openssl/verify/fail-codesign-with-additional-anyextendedkeyusage":
        ("valid", PURPOSE_PROFILE),
    "openssl/verify/fail-codesign-with-additional-crlsign":
        ("valid", PURPOSE_PROFILE),
    "openssl/verify/fail-codesign-with-additional-serverauth":
        ("valid", PURPOSE_PROFILE),
    "openssl/verify/fail-codesign-without-critical-ku":
        ("valid", PURPOSE_PROFILE),
    "openssl/verify/fail-partial-chain-with-client-purpose":
        ("valid", ANCHOR_PURPOSE),
    "openssl/verify/fail-timestampsign-according-to-cab-forum-with-anyextendedkeyusage":
        ("valid", PURPOSE_PROFILE),
    "openssl/verify/fail-timestampsign-according-to-cab-forum-with-crlsign":
        ("valid", PURPOSE_PROFILE),
    "openssl/verify/fail-timestampsign-according-to-cab-forum-with-extendedkeyusage-not-critical":
        ("valid", PURPOSE_PROFILE),
    "openssl/verify/fail-timestampsign-according-to-cab-forum-with-serverauth":
        ("valid", PURPOSE_PROFILE),
    "openssl/verify/fail-timestampsign-according-to-rfc-3161-with-extendedkeyusage-not-critical":
        ("valid", PURPOSE_PROFILE),
    "openssl/verify/name-constraints-bad-othername-name-constraint-2":
        ("invalid", EMPTY_SUBTREES),
    "openssl/verify/name-constraints-cn-bmpstring-hostname-not-checked-by-default":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-cn-hostname-not-checked-by-default":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-email-address-not-permitted":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-everything-permitted":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-hostname-excluded":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-hostname-not-permitted":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-ip-address-not-permitted":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-nested-dns-name-excluded":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-nested-dns-name-not-permitted-1":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-nested-dns-name-not-permitted-2":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-nested-test-all-permitted":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-nothing-excluded":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/name-constraints-subject-email-address-not-permitted":
        ("unsupported", MAILBOX_CONSTRAINT),
    "openssl/verify/not-too-many-names-and-constraints-to-check-1":
        ("limit", NAME_WORK),
    "openssl/verify/not-too-many-names-and-constraints-to-check-2":
        ("limit", NAME_WORK),
    "openssl/verify/not-too-many-names-and-constraints-to-check-3":
        ("limit", NAME_WORK),
    "openssl/verify/public-key-algorithm-rsa-instead-of-rsaencryption":
        ("invalid", KEY_ALGORITHM),
    "openssl/verify/reject-chain-with-verify-depth-0":
        ("limit", DEPTH),
    "openssl/verify/reject-critical-unknown-extension":
        ("unsupported", CRITICAL_EXTENSION),
    "openssl/verify/reject-md5-intermediate-at-auth-level-1":
        ("unsupported", MD5),
    "openssl/verify/reject-md5-leaf-at-auth-level-1":
        ("unsupported", MD5),
    "openssl/verify/reject-rollover-chain-when-only-transition-cert-is-trusted":
        ("valid", ANCHOR_NEED_NOT_BE_ROOT),
    "openssl/verify/too-many-names-and-constraints-to-check-1":
        ("limit", NAME_WORK),
    "openssl/verify/too-many-names-and-constraints-to-check-2":
        ("limit", NAME_WORK),
    "openssl/verify/too-many-names-and-constraints-to-check-3":
        ("limit", NAME_WORK),
    "boringssl/name_constraints/DNSNames/*":
        ("unsupported", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/*.":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/*.*":
        ("unsupported", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/*.*/without-trailing-period-base":
        ("unsupported", PARTIAL_WILDCARD),
    "boringssl/name_constraints/DNSNames/*./without-trailing-period-base":
        ("invalid", DNS_SAN_SYNTAX),
    "boringssl/name_constraints/DNSNames/*.alsopermitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/*.example2.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/*.excluded.permitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/*.foo.permitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/*.permitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/*/without-trailing-period-base":
        ("unsupported", PARTIAL_WILDCARD),
    "boringssl/name_constraints/DNSNames/*xcluded.permitted.example.com":
        ("unsupported", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/*xcluded.permitted.example.com/without-trailing-period-base":
        ("unsupported", PARTIAL_WILDCARD),
    "boringssl/name_constraints/DNSNames/.*":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/.*/without-trailing-period-base":
        ("invalid", DNS_SAN_SYNTAX),
    "boringssl/name_constraints/DNSNames/a.excluded.permitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/a.extraneousexclusion.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/a.permitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/a.permitted.example3.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/a.permitted.example3.com.":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/a.stillnotpermitted.excluded.permitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/alsopermitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/apermitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/apermitted.example.com.":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/apermitted.example.com./without-trailing-period-base":
        ("invalid", DNS_SAN_SYNTAX),
    "boringssl/name_constraints/DNSNames/excl*ded.permitted.example.com":
        ("unsupported", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/excl*ded.permitted.example.com/without-trailing-period-base":
        ("unsupported", PARTIAL_WILDCARD),
    "boringssl/name_constraints/DNSNames/exclude*.permitted.example.com":
        ("unsupported", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/exclude*.permitted.example.com/without-trailing-period-base":
        ("unsupported", PARTIAL_WILDCARD),
    "boringssl/name_constraints/DNSNames/excluded.permitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/extraneousexclusion.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/other.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/other.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/permitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/permitted.example.com.":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/permitted.example.com./without-trailing-period-base":
        ("invalid", DNS_SAN_SYNTAX),
    "boringssl/name_constraints/DNSNames/permitted.example3.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/permitted.example3.com.":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/san-excluded-directoryname":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/san-excluded-dnsname":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/san-excluded-ipaddress":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/san-permitted":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNames/stillnotpermitted.excluded.permitted.example.com":
        ("invalid", TRAILING_DOT_BASE),
    "boringssl/name_constraints/DNSNamesExcludeAll/empty":
        ("invalid", EMPTY_QUERY),
    "boringssl/name_constraints/DNSNamesExcludeDot/foo.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesExcludeDot/foo.permitted.example.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesExcludeDot/permitted.example.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesExcludeOnly/empty":
        ("invalid", EMPTY_QUERY),
    "boringssl/name_constraints/DNSNamesExcludedWithLeadingDot/*.bar.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesExcludedWithLeadingDot/bar.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesExcludedWithLeadingDot/com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesExcludedWithLeadingDot/foo.bar.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesExcludedWithLeadingDot/foobar.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesPermittedTwoDot/*.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesPermittedTwoDot/com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesPermittedTwoDot/com.":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesPermittedTwoDot/foo.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesPermittedWithLeadingDot/*.bar.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesPermittedWithLeadingDot/bar.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesPermittedWithLeadingDot/com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesPermittedWithLeadingDot/foo.bar.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DNSNamesPermittedWithLeadingDot/foobar.com":
        ("invalid", DOT_BASE),
    "boringssl/name_constraints/DirectoryNamesExcludeAll/name-empty":
        ("invalid", EMPTY_QUERY),
    "boringssl/name_constraints/DirectoryNamesExcludeOnly/name-empty":
        ("invalid", EMPTY_QUERY),
    "boringssl/name_constraints/EdiPartyNamesInExcluded/san-edipartyname":
        ("unsupported", NAME_FORM),
    "boringssl/name_constraints/EdiPartyNamesInPermitted/san-edipartyname":
        ("unsupported", NAME_FORM),
    "boringssl/name_constraints/IsPermittedCertSubjectEmailAddressExcluded/name-us-arizona-email":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/IsPermittedCertSubjectEmailAddressExcluded/name-us-arizona-email-localpartcase":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/IsPermittedCertSubjectEmailAddressExcluded/name-us-arizona-email-multiple":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/IsPermittedCertSubjectEmailAddressIsNotOk/name-us-arizona-email":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/IsPermittedCertSubjectEmailAddressIsNotOk/name-us-arizona-email-localpartcase":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/IsPermittedCertSubjectEmailAddressIsNotOk/name-us-arizona-email-multiple":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/IsPermittedCertSubjectEmailAddressIsOk/name-us-arizona-email-invalidstring":
        ("invalid", EMAIL_STRING),
    "boringssl/name_constraints/IsPermittedCertSubjectEmailAddressNoEmailConstraint/name-us-arizona-email-invalidstring":
        ("invalid", EMAIL_STRING),
    "boringssl/name_constraints/OtherNamesInExcluded/san-othername":
        ("invalid", OTHER_NAME_VALUE),
    "boringssl/name_constraints/OtherNamesInPermitted/san-othername":
        ("invalid", OTHER_NAME_VALUE),
    "boringssl/name_constraints/QuotedRfc822SanMatchesQuotedPermitted/san-rfc822name-quoted":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/QuotedRfc822SanWithNoRfc822Constraints/san-rfc822name-quoted":
        ("invalid", OTHER_NAME_VALUE),
    "boringssl/name_constraints/RegisteredIDsInExcluded/san-registeredid":
        ("unsupported", NAME_FORM),
    "boringssl/name_constraints/RegisteredIDsInPermitted/san-registeredid":
        ("unsupported", NAME_FORM),
    "boringssl/name_constraints/Rfc822NameEmptyExcluded/san-rfc822name":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameEmptyExcluded/san-rfc822name-empty":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameEmptyPermitted/san-rfc822name":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameEmptyPermitted/san-rfc822name-empty":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameInExcluded/san-rfc822name-empty-localpart":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NameHostnameInExcluded/san-rfc822name-no-at":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NameHostnameInExcluded/san-rfc822name-two-ats":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NameHostnameInPermitted/san-rfc822name-empty-localpart":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NameHostnameInPermitted/san-rfc822name-no-at":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NameHostnameInPermitted/san-rfc822name-quoted":
        ("permitted", QUOTED_MAILBOX),
    "boringssl/name_constraints/Rfc822NameHostnameInPermitted/san-rfc822name-two-ats":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInExcluded/san-rfc822name":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInExcluded/san-rfc822name-domaincase":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInExcluded/san-rfc822name-empty-localpart":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInExcluded/san-rfc822name-localpartcase":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInExcluded/san-rfc822name-no-at":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInExcluded/san-rfc822name-subdomain":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInExcluded/san-rfc822name-two-ats":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInPermitted/san-rfc822name":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInPermitted/san-rfc822name-domaincase":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInPermitted/san-rfc822name-empty-localpart":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInPermitted/san-rfc822name-localpartcase":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInPermitted/san-rfc822name-no-at":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInPermitted/san-rfc822name-subdomain":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameHostnameWithAtInPermitted/san-rfc822name-two-ats":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameIPv4Excluded/san-rfc822name":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameIPv4Excluded/san-rfc822name-empty":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameIPv4Excluded/san-rfc822name-ipv4":
        ("unsupported", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameIPv4Permitted/san-rfc822name":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameIPv4Permitted/san-rfc822name-empty":
        ("invalid", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameIPv4Permitted/san-rfc822name-ipv4":
        ("unsupported", MAIL_BASE),
    "boringssl/name_constraints/Rfc822NameSubdomainInExcluded/san-rfc822name-subdomain-no-at":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NameSubdomainInExcluded/san-rfc822name-subdomain-two-ats":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NameSubdomainInPermitted/san-rfc822name-subdomain-no-at":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NameSubdomainInPermitted/san-rfc822name-subdomain-two-ats":
        ("invalid", MAILBOX_SYNTAX),
    "boringssl/name_constraints/Rfc822NamesInExcluded/san-rfc822name":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInExcluded/san-rfc822name-domaincase":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInExcluded/san-rfc822name-ipv4":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInExcluded/san-rfc822name-localpartcase":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInExcluded/san-rfc822name-no-at":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInExcluded/san-rfc822name-subdomain":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInExcluded/san-rfc822name-two-ats":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInPermitted/san-rfc822name":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInPermitted/san-rfc822name-domaincase":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInPermitted/san-rfc822name-ipv4":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInPermitted/san-rfc822name-localpartcase":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInPermitted/san-rfc822name-multiple":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInPermitted/san-rfc822name-no-at":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInPermitted/san-rfc822name-quoted":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInPermitted/san-rfc822name-subdomain":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/Rfc822NamesInPermitted/san-rfc822name-two-ats":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/URIsInExcluded/san-uri":
        ("invalid", URI_BASE),
    "boringssl/name_constraints/URIsInPermitted/san-uri":
        ("invalid", URI_BASE),
    "boringssl/name_constraints/UnquotedRfc822SanNotMatchingQuotedExcluded/san-rfc822name-subdomain":
        ("unsupported", MAILBOX_CONSTRAINT),
    "boringssl/name_constraints/X400AddresssInExcluded/san-x400address":
        ("unsupported", NAME_FORM),
    "boringssl/name_constraints/X400AddresssInPermitted/san-x400address":
        ("unsupported", NAME_FORM),
    "boringssl/name_match/CaseInsensitivity/ascii-T61STRING-case_swap~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/CaseInsensitivity/ascii-T61STRING-unmangled~ascii-T61STRING-case_swap":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/CollapseWhitespace/ascii-T61STRING-extra_whitespace~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/CollapseWhitespace/ascii-T61STRING-unmangled~ascii-T61STRING-extra_whitespace":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/DifferingTypes/ascii-BMPSTRING-unmangled~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/DifferingTypes/ascii-PRINTABLESTRING-unmangled~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/DifferingTypes/ascii-T61STRING-unmangled~ascii-BMPSTRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/DifferingTypes/ascii-T61STRING-unmangled~ascii-PRINTABLESTRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/DifferingTypes/ascii-T61STRING-unmangled~ascii-UNIVERSALSTRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/DifferingTypes/ascii-T61STRING-unmangled~ascii-UTF8-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/DifferingTypes/ascii-UNIVERSALSTRING-unmangled~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/DifferingTypes/ascii-UTF8-unmangled~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/RDNSortingDuplicateTypes/ascii-mixed-rdn_dupetype_sorting_1~ascii-mixed-rdn_dupetype_sorting_2":
        ("mismatch", DC_SPACES),
    "boringssl/name_match/RDNSortingDuplicateTypes/ascii-mixed-rdn_dupetype_sorting_2~ascii-mixed-rdn_dupetype_sorting_1":
        ("mismatch", DC_SPACES),
    "boringssl/name_match/Subtree/ascii-BMPSTRING-unmangled-extra_rdn~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-BMPSTRING-unmangled~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-PRINTABLESTRING-unmangled-extra_rdn~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-PRINTABLESTRING-unmangled~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-T61STRING-unmangled-extra_rdn~ascii-BMPSTRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-T61STRING-unmangled-extra_rdn~ascii-PRINTABLESTRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-T61STRING-unmangled-extra_rdn~ascii-UNIVERSALSTRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-T61STRING-unmangled-extra_rdn~ascii-UTF8-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-T61STRING-unmangled~ascii-BMPSTRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-T61STRING-unmangled~ascii-PRINTABLESTRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-T61STRING-unmangled~ascii-UNIVERSALSTRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-T61STRING-unmangled~ascii-UTF8-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-UNIVERSALSTRING-unmangled-extra_rdn~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-UNIVERSALSTRING-unmangled~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-UTF8-unmangled-extra_rdn~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/name_match/Subtree/ascii-UTF8-unmangled~ascii-T61STRING-unmangled":
        ("unsupported", UNPREPARED_VALUES),
    "boringssl/ocsp/good_response_invalid_serial":
        ("invalid", OCSP_SERIAL),
    "boringssl/ocsp/has_critical_ct_extension":
        ("invalid", OCSP_TRUNCATED),
    "boringssl/ocsp/has_extension":
        ("invalid", EXTENSION_NOT_DER),
    "boringssl/ocsp/has_single_extension":
        ("invalid", EXTENSION_NOT_DER),
    "boringssl/ocsp/produced_early_response":
        ("good", PRODUCED_AT),
    "openssl/ocsp/D3-D3_Issuer_Root":
        ("invalid", EMPTY_SAN),
    "openssl/ocsp/D3-ISIC_D3_Issuer_Root":
        ("invalid", EMPTY_SAN),
}

# Omission code: (upstream items, reason). A changed count needs review.
OMITTED = {
    "API error result": (7,
        "Expects a library API error, not a verification result."),
    "ASN.1 type fixture": (9,
        "An ASN.1 decoder fixture that is not a certificate."),
    "PKITS expectations": (94,
        "Expected errors for NIST PKITS, which tests/x509 already replays."),
    "RSA size": (54,
        "The RSA modulus is not 1024, 2048, 3072 or 4096 bits."),
    "algorithm identifier": (6,
        "The signature algorithm identifier has no signature reader form."),
    "automatic salt length": (3,
        "PSS salt length recovery, which this library does not do."),
    "auxiliary trust": (56,
        "OpenSSL TRUSTED CERTIFICATE trust and reject settings have no anchor equivalent."),
    "certificate file absent": (2,
        "The recipe generates the certificate or names a file that is absent."),
    "digest length": (10,
        "The digest is shorter or longer than the hash, an argument error before verification."),
    "generator script": (4,
        "Script that generates the upstream fixtures."),
    "extension value reader": (1,
        "Extension decoding tables need an extension reader."),
    "generated CRL": (1,
        "The recipe generates the CRL at run time."),
    "input built in the test": (2,
        "The test builds or edits its input in C++."),
    "key": (5,
        "The key is absent or not convertible."),
    "key and algorithm differ": (4,
        "The signature algorithm does not fit the key type, which the reader form cannot carry."),
    "key encoding": (8,
        "The public key cannot be converted to the signature reader's form."),
    "key size fixtures": (1,
        "RSA key fixtures without verification expectations."),
    "normalized output": (2,
        "No API returns a normalized Name to compare."),
    "no certificate": (2,
        "The file holds no certificate."),
    "no digest": (8,
        "The stanza signs without a digest."),
    "no trust anchor": (1,
        "The case trusts no certificate, and the reader needs an anchor."),
    "option -allow_proxy_certs": (6,
        "verify option -allow_proxy_certs has no reader setting."),
    "option -crl_check_all": (1,
        "verify option -crl_check_all has no reader setting."),
    "option -vfyopt": (2,
        "verify option -vfyopt has no reader setting."),
    "other algorithm": (122,
        "Not certificate path or signature verification: decryption, key agreement, MAC, KDF, digest, cipher or post-quantum vectors."),
    "other verifier feature": (12,
        "Merkle tree certificates or another verifier feature the library lacks."),
    "partial structure": (95,
        "A fragment of a certificate. The certificate reader takes whole certificates."),
    "path builder internals": (38,
        "Tests builder callbacks, iteration counts, deadlines or distrust, not a validity verdict."),
    "public key encoding": (3,
        "The public key is not in canonical DER, which the reader form cannot carry."),
    "purpose": (5,
        "The purpose or name type has no EKU mapping in the reader."),
    "remaining byte sweep": (1,
        "The test sweeps every byte value. Cases hold boundary samples."),
    "repeats NIST vectors": (1,
        "FIPS module copies of NIST vectors."),
    "security level": (5,
        "OpenSSL security levels above 1 have no equivalent option."),
    "signature BIT STRING": (1,
        "The signature BIT STRING is malformed, which the reader form cannot carry."),
    "symmetric vectors": (1,
        "Cipher vectors have no file-driven reader here."),
    "trust setting": (21,
        "BoringSSL trust settings for distrust or a trusted leaf have no anchor equivalent."),
    "unreferenced file": (243,
        "Certificate, key or name file that the converted test does not name."),
    "variable argument": (9,
        "The recipe passes Perl variables."),
    "vendored PKITS": (1,
        "A copy of NIST PKITS, which tests/x509 already replays."),
    "private key": (9,
        "A private key. Cases hold public data only."),
    "option -no_cert_checks": (3,
        "openssl ocsp -no_cert_checks has no verification setting."),
    "OCSP path building": (2,
        "The call chains the signer to another certificate. OCSP verification takes a validated issuer."),
    "OCSP API test input": (2,
        "Keys and certificates of the OCSP API tests."),
    "CMS decryption or attribute printing": (13,
        "Decryption inputs and attribute printing samples, not signature verification."),
    "generated at run time": (2,
        "The recipe generates the message at run time."),
}
