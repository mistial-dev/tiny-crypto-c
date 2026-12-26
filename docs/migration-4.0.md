<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Migrating to 4.0

Each entry gives the change, the reason for it and the option that restores the earlier behavior.
Rebuild every C and C++ consumer, because public structures have new fields. Zero-initialized fields
select the default checks. The host ABI is now version 4, so install matching Python, .NET and Rust
FFI clients with the shared library.

## dNSName constraints with a leading period

A dNSName name constraint such as `.example.com` now gives `TC_X509_PATH_INVALID` when a dNSName
is checked against it, in a permitted or an excluded list. RFC 5280 section 4.2.1.10 defines the
leading period for URI and email constraints only. Earlier versions read it as "subdomains only"
([#102](https://github.com/mistial-dev/tiny-crypto-c/issues/102)).

Some deployed certificates use the form. To keep the earlier reading during path validation, set
`TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS`. The direct checks, such as
`TC_X509_name_constraints_check`, have no options and reject it. Write `example.com` to permit or
exclude a domain and its subdomains.

## Wildcard names under name constraints

A certificate with a wildcard dNSName, such as `*.example.com`, under a dNSName constraint used to
give `TC_X509_PATH_UNSUPPORTED`. The path is now valid or invalid. A `*` in a domain constraint
used to be unsupported and is now invalid. No option restores the earlier results
([#104](https://github.com/mistial-dev/tiny-crypto-c/issues/104)).

## Malformed mailbox constraints

An email constraint with an `@` that is not a valid mailbox used to give
`TC_X509_PATH_UNSUPPORTED` and now gives `TC_X509_PATH_INVALID`. A valid mailbox constraint is
still unsupported ([#105](https://github.com/mistial-dev/tiny-crypto-c/issues/105)).

## dNSName syntax

A path certificate whose `subjectAltName` holds a dNSName outside the preferred name syntax is now
invalid. Underscores, a trailing period, a lone `*` and partial or inner wildcards are examples. A
whole left-most `*` label is allowed. Set `TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS` to accept such
certificates ([#99](https://github.com/mistial-dev/tiny-crypto-c/issues/99)).

## otherName constraints

An otherName constraint used to make any certificate with any otherName unsupported. It now applies
only to names with the same type-id, where the PIV and TWIC FASC-N count as one, and SRVName
constraints are evaluated. A certificate with
another type of otherName can now be valid, or invalid under its other constraints. No option
restores the earlier result ([#106](https://github.com/mistial-dev/tiny-crypto-c/issues/106)).

## Trust anchor certificates

An anchor record built from a certificate now fails path validation with `TC_X509_PATH_INVALID` when
the certificate is outside its validity period, says `cA` FALSE, or is version 3 without a critical
`basicConstraints`. Earlier versions used only its name, key and path controls, so a non-CA or
retired root could vouch for other certificates. RFC 5280 sections 4.2.1.9 and 6.2 support the
checks ([#100](https://github.com/mistial-dev/tiny-crypto-c/issues/100),
[#101](https://github.com/mistial-dev/tiny-crypto-c/issues/101)).

Some older roots fail, including YubiKey attestation roots without `basicConstraints`. To keep one,
set `TC_X509_PATH_ALLOW_EXPIRED_ANCHOR`, `TC_X509_PATH_ALLOW_NON_CA_ANCHOR` or
`TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS` in the path options and in the CRL signer policy.

`TC_X509_store_anchor` gained `certificate_version`, `not_before`, `not_after` and
`certificate_serial`. Records built by `TC_X509_store_anchor_from_certificate` and
`TC_X509_trust_anchor_next` fill them. If you build records by hand from certificates, set them too,
or leave `certificate_version` zero for a name and key.

Safe Rust `PathOptions` and OCSP `VerificationOptions`, and Rust FFI `Policy`, `Trust` and
`OcspPolicy`, gained an `exceptions` field. Struct literals set it to `PathExceptions::NONE`.

Safe Rust `TrustAnchor` gained `certificate: Option<AnchorCertificate>`. The readers and
`from_certificate_der` fill it, and `TrustAnchor::new` leaves it `None`. Struct literals need the
field. Host callers of `TC_FFI_x509_trust_anchors_read` reserve
`TC_FFI_X509_TRUST_ANCHOR_ENTRIES` slots per record, now 54.

## Weak keys and SHA-1 signatures

Path, CRL, OCSP and CMS validation now reject RSA keys below 2048 bits, curves below 224 bits and
signatures over SHA-1. The key rule covers the anchor and the target. The SHA-1 rule covers a CMS
content digest too. NIST SP 800-131A Rev. 2 Tables 2 and 8 limit both to legacy use for verification
([#118](https://github.com/mistial-dev/tiny-crypto-c/issues/118)).

For older certificates, set `TC_X509_PATH_ALLOW_WEAK_KEYS` or `TC_X509_PATH_ALLOW_SHA1` in the path
options, the CRL signer policy and `TC_X509_ocsp_verify_request.path_flags`. TWIC Legacy cards with
RSA-1024 keys need the first flag along with `allow_rsa1024`.

## Certificate profile

Path validation now applies the certificate rules of RFC 5280 section 4 and returns
`TC_X509_PATH_INVALID` for a violation. [Certificate profile](x509-path.md#certificate-profile)
lists them. Earlier versions ran the section 6.1 algorithm alone, so certificates without key
identifiers, with a zero serial number or with non-critical constraints passed
([#99](https://github.com/mistial-dev/tiny-crypto-c/issues/99)).

A critical `authorityKeyIdentifier`, `authorityInfoAccess` or similar extension changes from
`TC_X509_PATH_UNSUPPORTED` to `TC_X509_PATH_INVALID`, because no build can make such a certificate
conform ([#109](https://github.com/mistial-dev/tiny-crypto-c/issues/109)).

Federal PKI chains often have non-critical policy constraints. The card validators accept them. For
direct path validation, set `TC_X509_PATH_ALLOW_NONCRITICAL_CONSTRAINTS`, which keeps every other
rule. Private PKI and older cards may break more rules and need
`TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS`. `TC_X509_extension_summary` gained fields in
bytes that were padding on 32-bit Arm, where it stays at 84 bytes. Rebuild code that allocates it.

## Native signature workspace

`TC_X509_native_workspace` has a new last member, `eddsa`, for the Ed25519 and Ed448 scratch.
Positional initializers add `NULL` for it, or the address of a `TC_EdDSA_workspace`. A C
initializer that omits it sets NULL and draws `-Wmissing-field-initializers`. The layout changes in
every build, so recompile callers. In Rust, `sys::TC_X509_native_workspace` literals name the
member.

`TC_X509_native_workspace` also gains `mldsa` after `eddsa`. Positional initializers add `NULL`,
or the address of a `TC_MLDSA_workspace`. `TC_key_type` gains `TC_KEY_ML_DSA_44`, `_65` and `_87`,
and `TC_X509_KEY_TYPE_ALL` now includes the ML-DSA bit. Only builds with `TC_ENABLE_ML_DSA` read
these key types. Other builds report ML-DSA keys as `TC_KEY_UNKNOWN`.

## Key usage and key type

Every certificate in a path must have a `keyUsage`, when present, that suits its own key. EC keys
fail with an encipherment bit. X25519 and X448 keys need `keyAgreement` without signature or
encipherment bits. Ed25519, Ed448 and ML-DSA keys need a signature bit without encipherment or
agreement bits, and RSASSA-PSS keys need a signature bit. The ML-DSA rule exists in builds with
ML-DSA. The rules come from RFC 8813 section 3,
RFC 9295 section 3 and RFC 4055 section 1.2
([#117](https://github.com/mistial-dev/tiny-crypto-c/issues/117)).

Set `TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS` to accept such certificates.

## Path depth

`TC_X509_path_options` and `TC_validation_certificate_policy` gained two fields, `max_depth`
and `has_max_depth` ([#103](https://github.com/mistial-dev/tiny-crypto-c/issues/103)). Zeroed fields
set no depth limit. Rebuild callers that allocate these structures. If you used `max_certificates`
as a policy on depth, set `max_depth` instead: it leaves out the target and self-issued
certificates, and a deeper path returns `INVALID` in place of `LIMIT`.

Safe Rust `PathOptions` and Rust FFI `Policy` and `Trust` gained `max_depth`. Struct literals set it
to `None` for no limit.

## CRLs from several keys

Each CRL signing key that shares an issuer name is its own series. A revocation in any key's newest
CRL, in any applicable scope, gives `TC_X509_REVOCATION_REVOKED`. Earlier versions could report such
a certificate as good when another key or another scope had already covered every reason. These
results change ([#113](https://github.com/mistial-dev/tiny-crypto-c/issues/113)):

- Conflicting or unsupported CRLs from one key now give `TC_TLV_INVALID` or `TC_TLV_UNSUPPORTED`
  even when another key or scope reports the certificate good.
- Two keys with equal CRL numbers no longer conflict with each other.
- With several revocations, the reported reason and date are those of the earliest one.
- Every applicable scope is read, so a check can need more work. Raise the work budget if a check
  that passed before now returns `TC_TLV_LIMIT`.

## CMS signer keyUsage

CMS path building and credential validation now reject a signer certificate whose keyUsage allows
neither digitalSignature nor nonRepudiation. Earlier versions verified the signature with any key,
so an encryption or CA certificate could sign messages (RFC 8550 section 4.4.2, RFC 5280 section
4.2.1.3, [#114](https://github.com/mistial-dev/tiny-crypto-c/issues/114)). Certificates without
keyUsage still pass.

To keep the earlier behavior, set `signer_key_usage = TC_CMS_SIGNER_KEY_USAGE_ANY` in the
verification policy, `allow_any_signer_key_usage` in Rust and Python, or `allowAnySignerKeyUsage`
in .NET, and apply a usage rule of your own.

`TC_CMS_verification_policy` and `TC_FFI_cms_request` gained the `signer_key_usage` field, and safe
Rust's `VerificationPolicy` and Rust FFI's `CmsRequest` gained `allow_any_signer_key_usage`. Rust
struct literals need the new field or `..Default::default()`.

## CMS signing certificate and algorithm protection

Signature verification now compares `signingCertificate`, `signingCertificateV2` (RFC 5035) and
`cmsAlgorithmProtection` (RFC 6211). Earlier versions skipped them, so a signature verified under
another certificate of the same key or under other algorithm identifiers
([#115](https://github.com/mistial-dev/tiny-crypto-c/issues/115)).

Signature-only verification needs the signer certificate for a signer with a signing-certificate
attribute:

- C and C++: set `TC_CMS_signer_verify_request.signer_certificate`. Without it the result is
  `TC_X509_SIGNATURE_UNSUPPORTED`.
- Host ABI: `TC_FFI_cms_signer_verify` gained `signing_certificate` and `signer_certificate`
  arguments after `other`.
- Safe Rust and Rust FFI: `SignerVerification` and `cms::Verification` gained `signer_certificate`
  and, for `Verification`, `allow_unchecked_signing_certificate`.
- Python and .NET: pass `signer_certificate` or `signerCertificate`.

`TC_FFI_piv_card_check`, `TC_FFI_piv_inventory_prove` and `TC_FFI_piv_credential_validate` gained a
`signing_certificate` argument before `trust`, and zero compares. Rust FFI's `Inventory::check`
gained `allow_unchecked_signing_certificate`, and its `Credential` and `ProofPlan` gained a field of
that name.

`TC_CMS_verification_policy` and `TC_FFI_cms_request` gained `signing_certificate`, and safe Rust's
`VerificationPolicy` and Rust FFI's `CmsRequest` gained `allow_unchecked_signing_certificate`.
`TC_CMS_signed_attributes` and the bindings' signed-attribute views gained the three encoded values,
and `TC_FFI_CMS_ATTRIBUTE_ENTRIES` and `TC_FFI_PIV_CMS_ENTRIES` grew to 30 and 71. To keep the
earlier signing-certificate behavior, set `TC_CMS_SIGNING_CERTIFICATE_UNCHECKED` and compare the
attribute yourself. The example CMS and X.509 workspaces grew from 16 to 32 frames. The
`example_verify_cms_digest` and `example_verify_cms_content` helpers gained a `signer_certificate`
argument.

## CIV content signer policy

`TC_CIV_CARD` validation with an empty `initial_policies` accepted any content signer policy. The
signer and its path must now carry CertiPath `id-civContentSigning` (1.3.6.1.4.1.24019.1.1.2.4). For
cards from another CIV issuer, pass that issuer's content-signing policies in `initial_policies`.
Pass `anyPolicy` to accept any signer policy, as before. The set is `initial_policies` of the
certificate policy in C, C++ and safe Rust, `Trust.initial_policies` in Python,
`ValidationTrust.InitialPolicies` in .NET, `Trust::initial_policies` in Rust FFI and
`TC_FFI_trust.initial_policies` in the host ABI.

## Unusable CRLs in scope

A CRL with a CRL profile error now withholds a good result for every certificate that its issuer
name and distribution point scope cover, even when another current CRL in the set is usable.
Earlier versions returned good in that case. RFC 5280 section 5.2 forbids using the unusable CRL, so
its revocations are unknown ([#121](https://github.com/mistial-dev/tiny-crypto-c/issues/121)).
Remove the CRL from the index to get the earlier result.

## TLS Baseline Requirements

Safe Rust `PathOptions` and Rust FFI `Policy` and `Trust` gained `baseline_requirements`. Struct
literals set it to `false`, which keeps the
[TLS server profile](x509-path.md#tls-server-profile) off.

## ML-DSA trust anchor keys

Rust FFI `PublicKeyKind` gained `MlDsa44`, `MlDsa65` and `MlDsa87`. An exhaustive `match` needs arms
for them or a wildcard arm.

## Other layout changes

`TC_X509_ocsp_verify_request` gained `path_flags`. In `TC_X509_search_frame`, `verified` replaces
`bytes`, and the size is unchanged. The search owns every field of that frame, so callers only
allocate it. Recompile code that uses either type.

In the host interface, `TC_FFI_trust` gained `path_flags`, `max_depth`, `has_max_depth`,
`initial_policies` and `initial_policy_count` at the end. Zero them for the default checks, no depth
limit and the default initial policy set.

## Certificates without revocation information

A certificate with noRevAvail (RFC 9608) now skips the revocation step, and it is INVALID on a CA
or beside CRL distribution points, freshestCRL or an OCSP address.

- Handle `TC_X509_REVOCATION_NOT_AVAILABLE` from `TC_X509_path_check_revocation`. Treat it apart
  from GOOD.
- Under `TC_VALIDATION_REVOCATION_REQUIRED` a valid result can now report `revocation_checked` 0.
  Select `TC_VALIDATION_REVOCATION_REQUIRED_FOR_ALL` to keep requiring evidence for every member.
- Set `require_no_rev_avail_evidence` in `TC_X509_revocation_options` or
  `TC_CMS_revocation_policy` to do the same there. Positional initializers gain one field.
- Rust: `Decision` and `Evidence` gain `NotAvailable`, `EvidencePolicy` gains `RequiredForAll` and
  revocation `Options` gains `require_no_rev_avail_evidence`.
- Rust FFI: `Revocation` gains `RequiredForAll` and `RevocationReport` gains `not_available`. Add
  the arm to an exhaustive `match` and the field to a full destructuring pattern.

## Path options for revocation

`TC_X509_path_options` and safe Rust's `PathOptions` gained `revocation_follows`, and
`TC_X509_extension_summary` gained `critical_distribution_points`
([#125](https://github.com/mistial-dev/tiny-crypto-c/issues/125)). Rust struct literals need the new
field. Zero keeps the earlier behavior.

## RSA keys the build cannot verify with

These results changed from `INVALID` to `UNSUPPORTED`
([#110](https://github.com/mistial-dev/tiny-crypto-c/issues/110)):

- An RSA modulus whose first byte has its top bit clear, such as RSA-2047 or RSA-3070, in every RSA
  operation that takes a key (RFC 8017 section 3.1 allows the length). Safe Rust's
  `PublicKey::from_components` returns `Error::Unsupported` for it. A leading zero byte stays
  `INVALID`.
- A signature checked with a key whose algorithm identifier the library does not implement, such as
  id-ea-rsa (2.5.8.1.1) in place of rsaEncryption (RFC 3279 section 2.3.1).

Code that treated only `INVALID` as a rejection must reject `UNSUPPORTED` too. Neither result is a
success. A key below 2048 bits stays `INVALID` under the default strength rule.

## OCSP unknown status and nonces

An authenticated OCSP "unknown" answer used to be `TC_TLV_UNSUPPORTED`, the same as an unsupported
algorithm or missing evidence. It is now its own outcome
([#124](https://github.com/mistial-dev/tiny-crypto-c/issues/124)):

- `TC_X509_ocsp_response_verify` returns `TC_TLV_OK` with `status`
  `TC_X509_REVOCATION_UNKNOWN`. Code that treated every `TC_TLV_OK` result other than REVOKED as
  good must compare with `TC_X509_REVOCATION_GOOD`.
- `TC_X509_path_check_revocation` can report `TC_X509_REVOCATION_UNKNOWN`. A covering CRL still
  decides.
- Credential and CMS results gain `TC_CREDENTIAL_REVOCATION_UNKNOWN` (`TC_FFI_REVOCATION_UNKNOWN`),
  returned under every evidence policy. PIV card checks report it with
  `TC_PIV_REASON_REVOCATION_UNKNOWN`.
- `TC_X509_ocsp_verify_request` gained `nonce_mode`. Zero keeps a required nonce. Positional
  initializers gain one field.
- `TC_FFI_x509_ocsp_response_verify` takes `nonce_mode` after `nonce`.
- Python `VerifiedOcsp.revoked` and .NET `VerifiedOcsp.Revoked` are replaced by `status`. Rust
  `VerifiedOcsp.revoked` is replaced by `status`, and `OcspPolicy` gains `nonce_mode`.
- Safe Rust: `CertificateStatus` gains `Unknown`, `Error` gains `RevocationUnknown` and
  `ResponseToVerify` gains `nonce_mode`.
