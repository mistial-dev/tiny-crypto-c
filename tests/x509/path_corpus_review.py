# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Reviewed expectations for tests/x509/path_corpus.py.

An x509-limbo case without an entry here runs with the upstream verdict:
SUCCESS expects TC_X509_PATH_VALID and FAILURE expects TC_X509_PATH_INVALID.
"""

SERVER_AUTH = "2b06010505070301"  # id-kp-serverAuth
POLICY_TEST_1 = "2b06010401868d1f0101"  # 1.3.6.1.4.1.99999.1.1
REQUIRE_EXPLICIT_POLICY = "1"  # TC_X509_PATH_REQUIRE_EXPLICIT_POLICY
ALLOW_PROFILE_VIOLATIONS = "512"  # TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS

# x509-limbo cases that also check CRL revocation:
# (path status, revocation status, category).
LIMBO_REVOCATION_CASES = {
    "crl::revoked-certificate-with-crl": ("valid", "revoked", "direct-anchor-revoked"),
    "crl::crlnumber-missing": ("valid", "unsupported", "missing-crl-number"),
    "crl::certificate-not-on-crl": ("valid", "unrevoked", "absent-serial"),
    "crl::certificate-serial-on-crl-different-issuer":
        ("valid", "unrevoked", "same-serial-different-issuer"),
    "crl::crlnumber-critical": ("valid", "invalid", "critical-crl-number"),
    "crl::issuer-missing-crlsign": ("valid", "invalid", "missing-crl-sign-usage"),
    "crl::issuer-no-keyusage-extension": ("valid", "invalid", "absent-key-usage"),
    "crl::issuer-valid-crlsign-and-keycertsign":
        ("valid", "unrevoked", "valid-crl-sign-usage"),
}

UNSUPPORTED_MAILBOX = ("RFC 9549 section 2.2 removed name constraints that name one mailbox. "
                       "They are deprecated and stay unsupported, so the path fails closed.")
ISSUER_RULE = ("RFC 5280 states this as a rule for conforming CAs. The section 6.1 "
               "path validation algorithm does not check it.")
UNSUPPORTED_ML_DSA = "ML-DSA (RFC 9881) signatures are unsupported."

LARGE_CHAIN_LIMIT = ("limit", "The full 100-candidate search reaches a validation limit.")

# FAILURE cases that end with a status other than TC_X509_PATH_INVALID:
# (path status, reason).
LIMBO_FAILURE_STATUS = {
    **{f"rfc5280::unknown-critical-extension-{role}":
       ("unsupported", "An unrecognized critical extension is unsupported.")
       for role in ("ee", "intermediate", "root")},
    "pathological::nc-dos-1": ("limit", "Name constraint processing exhausts its limits."),
    "pathological::nc-dos-2": ("limit", "Name constraint processing exhausts its limits."),
    "pathological::nc-dos-3": ("limit", "Name constraint processing exhausts its limits."),
    "pathological::pathological-chain-distinct-subject-distinct-key": LARGE_CHAIN_LIMIT,
    "pathological::pathological-chain-distinct-subject-same-key": LARGE_CHAIN_LIMIT,
    "pathological::pathological-chain-same-subject-distinct-key": LARGE_CHAIN_LIMIT,
    "pathological::pathological-chain-same-subject-same-key": LARGE_CHAIN_LIMIT,
    "rfc5280::nc::nc-permits-email-literal-asterisk-rejects-user":
        ("unsupported", UNSUPPORTED_MAILBOX),
    "rfc5280::nc::nc-permits-email-literal-asterisk-rejects-subdomain":
        ("unsupported", UNSUPPORTED_MAILBOX),
    "rfc5280::nc::nc-permits-email-literal-double-asterisk-rejects-single":
        ("unsupported", UNSUPPORTED_MAILBOX),
    "rfc5280::nc::nc-forbids-othername":
        ("unsupported", "The excluded otherName type 1.3.6.1.4.1.55738.666.3 has no published "
                        "comparison rule (RFC 5280 section 4.2.1.10), so a certificate with that "
                        "type fails closed."),
    "rfc9881::ml-dsa-44-bad-signature": ("unsupported", UNSUPPORTED_ML_DSA),
    "rfc9881::ml-dsa-44-key-agreement": ("unsupported", UNSUPPORTED_ML_DSA),
    "rfc9881::ml-dsa-44-key-encipherment": ("unsupported", UNSUPPORTED_ML_DSA),
    "webpki::forbidden-dsa-root":
        ("unsupported", "DSA is deprecated and its signatures are never verified. FIPS 186-5 "
                        "section 4 no longer approves DSA for signature generation."),
    "webpki::forbidden-rsa-not-divisible-by-8-in-root":
        ("unsupported", "The modulus length in bits is no multiple of 8, which the library cannot "
                        "verify (RFC 8017 section 3.1 allows the length)."),
}

# Reader flags for cases whose certificates break a profile rule that the case
# does not test.
LIMBO_FLAGS = {
    # The anchor lacks keyUsage. The case tests the CRL signer check.
    "crl::issuer-no-keyusage-extension": ALLOW_PROFILE_VIOLATIONS,
}

# Cases where this library deliberately disagrees with x509-limbo:
# (path status, reason with its citation).
LIMBO_DEVIATIONS = {
    "crl::issuer-no-keyusage-extension":
        ("invalid", "RFC 10007 requires keyUsage with cRLSign on a v3 CRL issuer certificate."),
    "rfc5280::nc::nc-permits-email-exact": ("unsupported", UNSUPPORTED_MAILBOX),
    "rfc5280::nc::nc-permits-email-literal-asterisk-exact-match":
        ("unsupported", UNSUPPORTED_MAILBOX),
    "rfc5280::nc::nc-permits-email-literal-double-asterisk": ("unsupported", UNSUPPORTED_MAILBOX),
    "rfc5280::nc::nc-permits-email-literal-mid-asterisk": ("unsupported", UNSUPPORTED_MAILBOX),
    "rfc9881::ml-dsa-44": ("unsupported", UNSUPPORTED_ML_DSA),
    "rfc9881::ml-dsa-65": ("unsupported", UNSUPPORTED_ML_DSA),
    "rfc9881::ml-dsa-87": ("unsupported", UNSUPPORTED_ML_DSA),
    "rfc5280::aki::cross-signed-root-missing-aki":
        ("valid", "RFC 5280 section 6.1.1(d) takes a trust anchor as a name and key. "
                  "cve::cve-2024-0567 accepts the same kind of anchor."),
    "webpki::nc::permitted-dns-match-noncritical":
        ("invalid", "RFC 5280 section 4.2.1.10 requires critical nameConstraints. The CA/Browser "
                    "Forum exception is TC_X509_PATH_BASELINE_REQUIREMENTS."),
}

HOSTNAME = ("valid", "The upstream rejection also requires service identity matching "
            "(RFC 9525 section 1).")
WEBPKI = ("valid", "The upstream rejection also requires a Web PKI profile rule.")

# Path-only expectations. Preserve the upstream endpoint rejection separately.
LIMBO_PATH_ONLY = {
    **dict.fromkeys((
        "rfc5280::ca-as-leaf-wrong-san",
        "rfc5280::san::ip-in-dns",
        "webpki::san::mismatch-apex-subdomain-san",
        "webpki::san::mismatch-domain-san",
        "webpki::san::mismatch-subdomain-apex-san",
        "webpki::san::mismatch-subdomain-san",
        "webpki::san::no-san",
        "webpki::san::public-suffix-multi-label-wildcard-san",
        "webpki::san::public-suffix-private-namespace-wildcard-san",
        "webpki::san::public-suffix-wildcard-san",
        "webpki::san::wildcard-match-across-labels-san",
    ) + tuple(f"bettertls::nameconstraints::tc{number}" for number in (
        90, 121, 202, 513, 577, 776, 826, 877, 1611, 2041, 2170, 2311, 2332, 2407, 3665, 3793,
        3801, 4142, 4926, 5114, 5170, 5600, 5601, 6335, 6614, 6623, 6640, 7587, 8030, 8525,
        8531, 8577)), HOSTNAME),
    **dict.fromkeys((
        "webpki::aki::root-with-aki-all-fields",
        "webpki::aki::root-with-aki-authoritycertissuer",
        "webpki::aki::root-with-aki-authoritycertserialnumber",
        "webpki::aki::root-with-aki-missing-keyidentifier",
        "webpki::aki::root-with-aki-ski-mismatch",
        "webpki::ca-as-leaf",
        "webpki::cn::case-mismatch",
        "webpki::cn::ipv4-hex-mismatch",
        "webpki::cn::ipv4-leading-zeros-mismatch",
        "webpki::cn::ipv6-non-rfc5952-mismatch",
        "webpki::cn::ipv6-uncompressed-mismatch",
        "webpki::cn::ipv6-uppercase-mismatch",
        "webpki::cn::not-in-san",
        "webpki::cn::punycode-not-in-san",
        "webpki::cn::utf8-vs-punycode-mismatch",
        "webpki::ee-basicconstraints-ca",
        "webpki::eku::ee-anyeku",
        "webpki::eku::ee-critical-eku",
        "webpki::eku::ee-without-eku",
        "webpki::eku::root-has-eku",
        "webpki::forbidden-dsa-leaf",
        "webpki::forbidden-rsa-key-not-divisible-by-8-in-leaf",
        "webpki::san::san-critical-with-nonempty-subject",
    ), WEBPKI),
}

# Outcomes with TC_X509_PATH_BASELINE_REQUIREMENTS over the webpki cases. Cases
# listed here end otherwise than "invalid". The
# upstream fixtures predate the profile: nearly every server certificate lacks
# certificatePolicies and is valid for centuries, and roots carry a non-critical
# keyUsage. Cases that upstream accepts are therefore rejected too, and the
# rules are tested one at a time in the regression vectors (issue 111).
_UNSUPPORTED_ROOT_KEY = ("unsupported", "The root's key cannot verify signatures here, so path "
                         "building stops before the profile.")
LIMBO_BASELINE = {
    "webpki::cryptographydotio-chain": ("valid", "A chain issued by a public CA."),
    "webpki::forbidden-dsa-root": _UNSUPPORTED_ROOT_KEY,
    "webpki::forbidden-rsa-not-divisible-by-8-in-root": _UNSUPPORTED_ROOT_KEY,
}

PKITS_CASES = {
    "ValidCertificatePathTest1": {
        "target": "certs/ValidCertificatePathTest1EE.crt",
        "candidates": ["certs/GoodCACert.crt"],
        "anchors": ["certs/TrustAnchorRootCertificate.crt"],
        "crls": ["crls/TrustAnchorRootCRL.crl", "crls/GoodCACRL.crl"],
        "validation_time": "2024-01-01T00:00:00+00:00",
        "expected": ("valid", "unrevoked", "complete-root-and-ca-crls"),
        "sha256": {
            "certs/ValidCertificatePathTest1EE.crt":
                "967ed7ed2be0506b82000a377751c5525619d3b9e7fed8a0e7aa554947af5e9e",
            "certs/GoodCACert.crt":
                "86d218374763fce77d5b2b45398db48f10e553da1875be7d6103085baca0343f",
            "certs/TrustAnchorRootCertificate.crt":
                "87d1dfcc73f979bb348bb4f159d9115c40ab0a9afc4b21d77e6ddf20c7782b89",
            "crls/TrustAnchorRootCRL.crl":
                "2bd174a338a482986bf54a9f8fa36b0ec8f6e4bb49b35fa3ebbe5afd8fa4879a",
            "crls/GoodCACRL.crl":
                "d78e5eca421f082f55bf1c25ddf697111be3eeee0d395e339f1b97711ee2b496",
        },
    },
}

# Synthetic path_violations scenarios keyed by target file. openssl is the
# manifest's OpenSSL verdict and status the reviewed library path status.
# The manifest chain supplies the intermediates and the root anchor.
SYNTHETIC_CASES = {
    "path_violations/akid_mismatch/leaf.pem": {
        "openssl": "error 20 at 0 depth lookup: unable to get local issuer certificate",
        "status": "valid",
        "reason": "The issuer signature is valid. RFC 5280 section 4.2.1.2 permits validation "
                  "without matching the authority and subject key identifiers.",
    },
    "path_violations/eku_ca_restricts/leaf.pem": {
        "openssl": "error 26 at 1 depth lookup: unsuitable certificate purpose",
        "status": "invalid",
        "reason": "Issuer EKUs also restrict the requested purpose unless the caller sets "
                  "TC_X509_PATH_PURPOSE_TARGET_ONLY.",
        "settings": {"TC_X509_PURPOSE": SERVER_AUTH},
    },
    "path_violations/inhibit_any_policy/leaf.pem": {
        "openssl": "error 43 at 0 depth lookup: no explicit policy",
        "status": "invalid",
        "reason": "inhibitAnyPolicy 0 leaves the leaf's anyPolicy unmatched while an explicit "
                  "policy is required (RFC 5280 section 6.1.3(d)).",
        "settings": {"TC_X509_POLICY_0": POLICY_TEST_1, "TC_X509_FLAGS": REQUIRE_EXPLICIT_POLICY},
    },
    "path_violations/intermediate_expired/leaf.pem": {
        "openssl": "error 10 at 1 depth lookup: certificate has expired",
        "status": "invalid",
        "reason": "The intermediate expired in 2015.",
    },
    "path_violations/intermediate_missing_basic_constraints/leaf.pem": {
        "openssl": "error 79 at 1 depth lookup: invalid CA certificate",
        "status": "invalid",
        "reason": "A v3 issuer needs basicConstraints cA (RFC 5280 section 6.1.4(k)).",
    },
    "path_violations/intermediate_no_keycertsign/leaf.pem": {
        "openssl": "error 79 at 1 depth lookup: invalid CA certificate",
        "status": "invalid",
        "reason": "The issuer keyUsage lacks keyCertSign (RFC 5280 section 6.1.4(n)).",
    },
    "path_violations/intermediate_not_ca/leaf.pem": {
        "openssl": "error 79 at 1 depth lookup: invalid CA certificate",
        "status": "invalid",
        "reason": "The issuer has cA FALSE (RFC 5280 section 6.1.4(k)).",
    },
    "path_violations/intermediate_not_yet_valid/leaf.pem": {
        "openssl": "error 9 at 1 depth lookup: certificate is not yet valid or the system clock "
                   "is incorrect",
        "status": "invalid",
        "reason": "The intermediate is valid from 2050.",
    },
    "path_violations/issuer_name_mismatch/leaf.pem": {
        "openssl": "error 20 at 0 depth lookup: unable to get local issuer certificate",
        "status": "invalid",
        "reason": "The root's name matches but its key did not sign the leaf.",
    },
    "path_violations/leaf_ca_true/leaf.pem": {
        "openssl": "error 26 at 0 depth lookup: unsuitable certificate purpose",
        "status": "valid",
        "reason": "RFC 5280 section 6.1 accepts a CA certificate as the target. OpenSSL's "
                  "sslserver purpose check is an application profile.",
    },
    "path_violations/leaf_expired/leaf.pem": {
        "openssl": "error 10 at 0 depth lookup: certificate has expired",
        "status": "invalid",
        "reason": "The leaf expired in 2021.",
    },
    "path_violations/leaf_key_usage_no_digital_signature/leaf.pem": {
        "openssl": "ok",
        "status": "invalid",
        "reason": "An EC key cannot perform keyEncipherment (RFC 8813 section 3).",
    },
    "path_violations/leaf_outside_intermediate_validity/leaf.pem": {
        "openssl": "ok",
        "status": "valid",
        "reason": "RFC 5280 checks each validity period at the validation time only.",
    },
    "path_violations/name_constraints_cn_fallback/leaf.pem": {
        "openssl": "error 47 at 0 depth lookup: permitted subtree violation",
        "status": "valid",
        "reason": "RFC 5280 section 4.2.1.10 applies dNSName constraints to dNSName names. "
                  "The subject common name is outside name constraint processing.",
    },
    "path_violations/name_constraints_excluded/leaf.pem": {
        "openssl": "error 48 at 0 depth lookup: excluded subtree violation",
        "status": "invalid",
        "reason": "The excluded dNSName subtree has a leading period, which RFC 5280 section "
                  "4.2.1.10 leaves to URI and email constraints.",
    },
    "path_violations/name_constraints_not_permitted/leaf.pem": {
        "openssl": "error 47 at 0 depth lookup: permitted subtree violation",
        "status": "invalid",
        "reason": "The permitted dNSName subtree has a leading period, which RFC 5280 section "
                  "4.2.1.10 leaves to URI and email constraints.",
    },
    "path_violations/pathlen_exceeded/leaf.pem": {
        "openssl": "ok",
        "status": "valid",
        "reason": "pathLenConstraint 0 permits a leaf directly below the intermediate.",
    },
    "path_violations/pathlen_exceeded/leaf_depth2.pem": {
        "openssl": "error 25 at 2 depth lookup: path length constraint exceeded",
        "status": "invalid",
        "reason": "pathLenConstraint 0 forbids a second intermediate (RFC 5280 section "
                  "6.1.4(l)).",
    },
    "path_violations/policy_required_missing/leaf.pem": {
        "openssl": "error 43 at 0 depth lookup: no explicit policy",
        "status": "invalid",
        "reason": "requireExplicitPolicy 0 in the intermediate needs a leaf policy (RFC 5280 "
                  "section 6.1.5(g)).",
    },
    "path_violations/self_signed_wrong_key/self_signed_bad_signature.pem": {
        "openssl": "error 7 at 0 depth lookup: certificate signature failure",
        "status": "invalid",
        "reason": "The genuine certificate with the same name and key is the anchor, and its "
                  "key did not sign the target.",
        "anchors": ["path_violations/self_signed_wrong_key/self_signed_good.pem"],
    },
    "path_violations/signature_wrong_key/leaf.pem": {
        "openssl": "error 7 at 0 depth lookup: certificate signature failure",
        "status": "invalid",
        "reason": "The intermediate's name and key identifier match, but an unrelated key "
                  "signed the leaf.",
    },
    "path_violations/unknown_critical_ext_in_intermediate/leaf.pem": {
        "openssl": "error 34 at 1 depth lookup: unhandled critical extension",
        "status": "unsupported",
        "reason": "An unrecognized critical extension ends validation (RFC 5280 section 6.1.4(o)).",
    },
}
