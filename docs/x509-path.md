<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# X.509 path validation

A certificate path links a target certificate to a trust anchor your application has already
approved. If you know the chain order, supply it directly. If you have a collection of
possible issuers, let path discovery search for a valid chain.

Include `<tiny_crypto/x509_path.h>` and enable `TINY_CRYPTO_ENABLE_X509_PATH_VALIDATE`
to validate an ordered certificate path against an explicit trust anchor.
Enable `TINY_CRYPTO_ENABLE_X509_PATH_DISCOVER` to discover and validate a path from a
caller-owned source. The `TINY_CRYPTO_ENABLE_X509_PATH` bundle includes discovery, ordered
validation and snapshot stores.
Related steps have their own guides:

- [Certificate store](x509-store.md): path discovery with `TC_X509_path_build`.
- [Trust anchors](x509-trust-anchors.md): RFC 5914 anchor records and their RFC 5937 path controls,
  used by `TC_X509_path_validate_with_anchor`.
- [Path revocation](x509-revocation.md): CRL and OCSP checks after validation.
- [Native signature verification](x509-crypto.md): `TC_X509_native_provider` and the provider
  callback contract.

Set the signature provider in `options.signatures`, either the native provider or a hardware
provider. The OpenSSL provider used by the tests stays in the test tree. Certificate verification
passes the provider one span holding the original DER TBSCertificate.
`TC_X509_signature_verify_message` accepts segmented messages without joining them.

## Validate a chain in Rust

Select `x509-path-validate` in the application manifest. Set the validation
time, DER limits, and work budget in `PathOptions`. Use `PathCapacity` to size
a caller-owned slice of `PathStorage`, then bind it with `PathWorkspace::new`.

Pass the anchor-issued certificate first and the target last to `x509::path::validate`.
The verifier closure receives each original TBSCertificate and its issuer
key. Select `x509-signature-native-message` and the required key and hash
profiles to use `NativeVerifier::verify_message` in that closure. A valid
path returns the target key and accepted policy OIDs.

## Inputs

Pass an array of DER spans from the certificate the anchor issued to the target. Leave the anchor
certificate out. The anchor supplies the trusted name and public key, and a self-signature carries
no trust.

Initialize `TC_X509_path_options` to zero, then set:

- `at`: the validation time in UTC from the caller's clock.
- `clock_skew_seconds`: widens each validity period by this amount on both sides. Zero requires
  `notBefore <= at <= notAfter`. `TC_X509_time_check` validates a caller-built time.
- `parsing`: per-certificate input, value, element and nesting limits.
- `max_certificates`, `max_input`: resource bounds on the chain length and total DER bytes. Every
  certificate counts. A longer chain returns `TC_X509_PATH_LIMIT`.
- `max_depth`, with `has_max_depth` set: the most intermediates your policy allows. Self-issued
  intermediates, such as key rollover certificates, are free, as in RFC 5280 section 6.1.4(l). Zero
  requires the anchor to issue the target. A deeper chain returns `TC_X509_PATH_INVALID`. Safe
  Rust, Rust FFI and Python call it `max_depth` and .NET `MaxDepth`, with no value for no limit.
- `max_work`: a shared [work budget](api.md#work-budgets) that includes the signature provider.
- `signatures`: the verifier callback and its context.

### Usage

`purpose` holds an EKU OID's DER contents without tag and length. `key_usage` takes the
`TC_KEY_USAGE_*` masks, for example `TC_KEY_USAGE_DIGITAL_SIGNATURE` for a signing key.

- EKU extensions present anywhere in the path constrain the requested purpose. The key-usage bits
  apply to the target.
- `REQUIRE_KEY_USAGE` and `REQUIRE_EXTENDED_KEY_USAGE` also require those extensions on the target.
- `TC_X509_PATH_INHIBIT_ANY_PURPOSE` disables the `anyExtendedKeyUsage` wildcard throughout the
  path, so a present EKU extension must list the requested OID. Add `REQUIRE_EXTENDED_KEY_USAGE`
  when the target must carry EKU.
- `TC_X509_PATH_PURPOSE_TARGET_ONLY` applies the purpose match only to the target. Issuer EKUs are
  still parsed and checked as extensions. Use this for protocols such as delegated OCSP, where the
  required purpose belongs to the response signer's certificate.

Profile rules such as EKU criticality or exclusive use of one EKU need separate checks.

### Policies and names

`initial_policies` lists acceptable policy OIDs as DER contents. An empty list is the RFC 5280
default user-initial-policy-set, `{anyPolicy}`, and accepts the authority-constrained policy set.
Listing `anyPolicy` (`55 1d 20 00`) has the same effect. Set `TC_X509_PATH_REQUIRE_EXPLICIT_POLICY`
to require a nonempty selected set. The mapping and any-policy inhibition flags apply independently.

`anchor_names` adds permitted and excluded subtrees from trusted configuration, as GeneralSubtree
list contents returned by `TC_X509_name_constraints_read`. Self-issued intermediates receive the
standard exception, and the target receives none.

## CA requirements and limitations

Every intermediate must be version 3 with `basicConstraints` `cA` TRUE. A present `keyUsage` must
set `keyCertSign`. RFC 5280 section 6.1.4(k) lets a relying party establish CA status for v1 and v2
certificates by other means. The validator has no such input, so a v1 or v2 intermediate makes the
path `TC_X509_PATH_INVALID`.

A present `keyUsage` must also suit the certificate's own key, in every certificate of the path:

| Key               | Requires                               | Rejects                         | Source               |
| ----------------- | -------------------------------------- | ------------------------------- | -------------------- |
| EC                |                                        | Encipherment bits               | RFC 8813 section 3   |
| X25519 and X448   | `keyAgreement`                         | Signature and encipherment bits | RFC 9295 section 3   |
| Ed25519 and Ed448 | A signature bit, `keyCertSign` in a CA | Encipherment and agreement bits | RFC 9295 section 3   |
| RSASSA-PSS        | A signature bit                        |                                 | RFC 4055 section 1.2 |

The signature bits are `digitalSignature`, `contentCommitment`, `keyCertSign` and `cRLSign`. An
`rsaEncryption` key may set any bit.

Name constraints use `TC_X509_name_within` for directoryName and `TC_X509_general_name_within` for
the other forms. A dNSName constraint names a domain and its subdomains, and a
zero-length one names every DNS name, the form the CA/Browser Forum TLS Baseline Requirements use to
exclude all of them. A leading period in one
breaks the [profile](#certificate-profile). Under `TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS` it means
"subdomains only". The unimplemented forms listed in `x509.h` make the path
`TC_X509_PATH_UNSUPPORTED` when they apply to a name in the path. Examples are mailbox
constraints, partial wildcards and subtrees with a nondefault minimum or maximum.

### otherName constraints

A constraint on an otherName applies only to names with the same type-id. A permitted
user principal name subtree therefore says nothing about a FASC-N in the same certificate.

| Type-id | Name                                  | Result under a constraint of its type   |
| ------- | ------------------------------------- | --------------------------------------- |
| SRVName | `1.3.6.1.5.5.7.8.7` (RFC 4985)        | Matched by RFC 4985 section 4           |
| Other   | User principal name, FASC-N and so on | `TC_X509_PATH_UNSUPPORTED`, fail closed |

An SRVName constraint is `_service.domain`, `_service` or `domain`. The service compares ignoring
case and the domain holds its subdomains. RFC 5280 leaves otherName constraints undefined, and no
published rule covers the Microsoft user principal name or the PIV and TWIC FASC-N, so a constraint
applied to them returns `TC_X509_PATH_UNSUPPORTED`. The PIV and TWIC FASC-N type-ids,
`2.16.840.1.101.3.6.6` and `1.3.6.1.4.1.29138.6.6`, count as one type (TWIC Part 2 v5 section 6). A
subtree of either applies to a name of the other, with or without TWIC support, and gives
`TC_X509_PATH_UNSUPPORTED`. SmtpUTF8Mailbox names are constrained through rfc822Name (RFC 9598).

### Email constraints

An email constraint names a host (`example.com`) or a domain (`.example.com`). It applies to
rfc822Name, to SmtpUTF8Mailbox (RFC 9598) and, without a subjectAltName, to the subject
emailAddress attribute.

A constraint that names one mailbox, such as `user@example.com`, is permanently unsupported because
RFC 9549 section 2.2 removed the form. When such a constraint meets an email name, a well-formed
mailbox gives `TC_X509_PATH_UNSUPPORTED` and a malformed one, such as `a@b@example.com` or a
zero-length constraint, gives `TC_X509_PATH_INVALID`.

### Wildcard names

RFC 5280 leaves open how a wildcard dNSName meets a name constraint. The library reads
`*.example.com` as every name one label below `example.com` (RFC 9525 section 6.3) and checks that
whole set:

- One permitted subtree must hold all of the names. `example.com` and `com` qualify. `a.example.com`
  holds too few.
- No excluded subtree may hold any of them. Excluding `a.example.com`, `example.com` or `com`
  rejects the certificate. Excluding `a.b.example.com` leaves it acceptable, because the wildcard
  spans one label.

This keeps a constrained CA from reaching, through a wildcard, a name it is barred from certifying
directly (CVE-2025-61727 is this defect in another library). A partial or inner wildcard such as
`f*.example.com` or `a.*.com` breaks the [profile](#certificate-profile). Under
`TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS` it is unsupported when a dNSName constraint applies. A `*`
in a constraint is malformed. URI and email hosts take no wildcard.

### Anchor certificates

An anchor record built from a certificate keeps that certificate's version, validity period and
extensions. Validation then requires:

- a validity period that covers `at`, widened by `clock_skew_seconds`
- a critical `basicConstraints` with `cA` TRUE when the certificate is version 3
- `keyCertSign` when `keyUsage` is present, checked when the record is built and again in the
  anchor's extension lists, so a hand-filled record follows the same rule

RFC 5280 section 4.2.1.9 requires that extension in version 3 CA certificates. Section 6.1.1(d)
uses only an anchor's name and key, and section 6.2 lets an application add conditions such as
these. A v1 or v2 root has no extensions, so installing it as an anchor makes it a CA. An
anchor given as a name and key has no certificate to check.

### Certificate profile

RFC 5280 section 6.1 describes path processing. Section 4 adds rules for the certificates
themselves, and validation applies these by default:

| Rule                                                                                                                                       | RFC 5280                         |
| ------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------- |
| The serial number is positive and at most 20 octets                                                                                        | 4.1.2.2                          |
| `authorityKeyIdentifier` has a `keyIdentifier`, except in a self-signed certificate                                                        | 4.2.1.1                          |
| CA certificates have a `subjectKeyIdentifier`                                                                                              | 4.2.1.2                          |
| Issuer certificates have a `keyUsage`                                                                                                      | 4.2.1.3                          |
| `basicConstraints` in a CA certificate, `nameConstraints`, `policyConstraints` and `inhibitAnyPolicy` are critical                         | 4.2.1.9 to 4.2.1.11, 4.2.1.14    |
| Key identifiers, `subjectDirectoryAttributes`, `freshestCRL`, `authorityInfoAccess`, `subjectInfoAccess` and `noRevAvail` are non-critical | 4.2.1, 4.2.2, RFC 9608 section 2 |
| A dNSName constraint has no leading period                                                                                                 | 4.2.1.10                         |
| Each `subjectAltName` dNSName is a host name in the preferred syntax, or `*.` before one                                                   | 4.2.1.6, RFC 9525 section 6.3    |
| `keyUsage` suits the certificate's own key                                                                                                 | RFC 8813, RFC 9295, RFC 4055     |

A violation returns `TC_X509_PATH_INVALID`. An unrecognized critical extension returns
`TC_X509_PATH_UNSUPPORTED`. A non-critical one is ignored, whatever bytes it holds (section 4.2).
Extensions under id-ce and id-pe must still hold DER. Section 4.1.2.2 suggests that software handle
zero and negative serial numbers gracefully. The default is stricter.

An anchor certificate follows the extension rules. Its serial number and `authorityKeyIdentifier`
are ignored, because some widely deployed roots have serial number zero. An anchor given as a name
and key has no certificate to check.

Federal PKI CAs may leave `policyConstraints` and `inhibitAnyPolicy` non-critical (FBCA CP v3.7
sections 7.1.7 and 7.1.10). The PIV, PIV-I, CIV and TWIC card validators accept that. Set
`TC_X509_PATH_ALLOW_NONCRITICAL_CONSTRAINTS` when you validate such a chain with the path API.

`TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS` turns off the whole table. Path processing still applies
every constraint it finds, and an extension it cannot process still returns
`TC_X509_PATH_UNSUPPORTED` when critical.

### Exceptions

These flags accept certificates the defaults reject. Each one widens what your application trusts,
so set only what your certificates need. The CRL signer policy and OCSP requests take the same bits
separately.

| Flag                                         | Accepts                                                                                                        |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS`      | Certificates that break the [RFC 5280 profile](#certificate-profile)                                           |
| `TC_X509_PATH_ALLOW_NONCRITICAL_CONSTRAINTS` | Non-critical `nameConstraints`, `policyConstraints` and `inhibitAnyPolicy` extensions, which are still applied |
| `TC_X509_PATH_ALLOW_EXPIRED_ANCHOR`          | An anchor certificate outside its validity period                                                              |
| `TC_X509_PATH_ALLOW_NON_CA_ANCHOR`           | An anchor whose certificate says `cA` FALSE                                                                    |
| `TC_X509_PATH_ALLOW_SHA1`                    | Signatures over SHA-1                                                                                          |
| `TC_X509_PATH_ALLOW_WEAK_KEYS`               | RSA keys below 2048 bits and curves below 224 bits                                                             |

Every binding takes the same bits and defaults to none:

| Binding   | Path, CMS and CRL signer                              | OCSP                                |
| --------- | ----------------------------------------------------- | ----------------------------------- |
| C++       | `path_options.flags`                                  | `TC_X509_ocsp_verify_request`       |
| Safe Rust | `PathOptions::exceptions`                             | `VerificationOptions::exceptions`   |
| Rust FFI  | `Trust::exceptions`, `Policy::exceptions`             | `OcspPolicy::exceptions`            |
| Python    | `Trust.exceptions`, `PathPolicy.exceptions`           | `verify_ocsp(..., exceptions=)`     |
| .NET      | `ValidationTrust.Exceptions`, `PathPolicy.Exceptions` | the `exceptions` argument of verify |

### TLS server profile

`TC_X509_PATH_BASELINE_REQUIREMENTS` checks a TLS server path against the CA/Browser Forum
[TLS Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/),
version 2.3.2 of 3 December 2026. It is off by default, because PIV, TWIC and private PKI follow
other rules. The rules run after the RFC 5280 checks, and the exception flags leave them in force.

```c
options.flags |= TC_X509_PATH_BASELINE_REQUIREMENTS;
```

C and C++ set the flag bit. Safe Rust, Rust FFI and Python set `baseline_requirements`, and .NET
sets `BaselineRequirements`. In the host clients it is a setting of the path policy, and of the
trust for plain certificate validation. The anchor must be built from the root certificate, so an
anchor given as a name and key returns `TC_X509_PATH_UNSUPPORTED`. So does a build without
`TC_ENABLE_X509_BASELINE_REQUIREMENTS` (Cargo feature `x509-baseline-requirements`). That switch is
on in the desktop profile and the `full` target. The profile covers TLS server paths, so CRL signer
paths and OCSP responder paths stay outside it. CMS, card and credential validation in the host ABI
reject the flag.

| Certificates   | Rules checked                                                                                                                                                               | Sections              |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------- |
| All            | Version 3. RSA of 2048 bits or more, divisible by 8, or P-256, P-384 or P-521, with the listed `AlgorithmIdentifier` encodings                                              | 6.1.5, 7.1.1, 7.1.3.1 |
| Root and path  | Serial number above zero and below 2^159                                                                                                                                    | 7.1.2                 |
| Path           | No `issuerUniqueID` or `subjectUniqueID`. The listed signature algorithms for the issuer's key                                                                              | 7.1.2, 7.1.3.2        |
| Path           | `issuer` repeats the issuing CA's encoded `subject` octet for octet                                                                                                         | 7.1.4.1               |
| Path           | `authorityKeyIdentifier` holds only a `keyIdentifier`, equal to the issuer's `subjectKeyIdentifier`                                                                         | 7.1.2.11.1            |
| Path           | A non-critical `cRLDistributionPoints`, also when `revocation_follows` would accept a critical one                                                                          | 7.1.2                 |
| Root           | Critical `basicConstraints` and `keyUsage` with `keyCertSign` and `cRLSign`, a `subjectKeyIdentifier`, no `extendedKeyUsage`, a matching `authorityKeyIdentifier` if any    | 7.1.2.1               |
| Subordinate CA | The root's CA rules. `extendedKeyUsage`, when present, has `serverAuth` and none of the refused purposes, or is `anyExtendedKeyUsage` alone                                 | 7.1.2.2, 7.1.2.10     |
| Server         | `cA` FALSE, no `pathLenConstraint`, no `nameConstraints`                                                                                                                    | 7.1.2.7, 7.1.2.7.8    |
| Server         | Non-critical `extendedKeyUsage` with `serverAuth`, without `anyExtendedKeyUsage`, `codeSigning`, `emailProtection`, `timeStamping`, `OCSPSigning` or precertificate signing | 7.1.2.7.10            |
| Server         | A critical `keyUsage`, if present, that suits an RSA or EC server key                                                                                                       | 7.1.2.7.11            |
| Server         | Exactly one reserved certificate policy and no `anyPolicy`                                                                                                                  | 7.1.2.7.9, 7.1.6.1    |
| Server         | `subjectAltName` with only dNSName and iPAddress entries, critical exactly when the subject is empty                                                                        | 7.1.2.7.12            |
| Server         | dNSNames of two or more labels below any wildcard, a non-numeric top label, only `xn--` reserved labels, no reverse zone or name below one from 2026-03-15                  | 3.2.2.6, 7.1.2.7.12   |
| Server         | At most one common name of up to 64 characters, UTF8String or PrintableString, equal to a `subjectAltName` entry in its required text form                                  | 7.1.4.2, 7.1.4.3      |
| Server         | Validity of at most 398, 200, 100 or 47 days, by `notBefore`                                                                                                                | 6.3.2                 |

The profile also accepts a non-critical `nameConstraints` extension in a CA certificate (sections
7.1.2.5.2 and 7.1.2.10.8). CRL signer and OCSP responder paths apply the default rule instead, so
revocation checking of such a chain fails until you set
`TC_X509_PATH_ALLOW_NONCRITICAL_CONSTRAINTS` in the signer policy flags or OCSP `path_flags`. The
constraints still apply.

The profile leaves these unchecked:

- Public suffixes. A wildcard directly under a two-label suffix such as `*.co.uk` passes, because
  the library ships no suffix list (section 3.2.2.6).
- Internal names under an unregistered top-level domain, and reserved IP addresses, which need the
  IANA registries (sections 1.6.1 and 7.1.2.7.12).
- The Punycode content of `xn--` labels.
- Subject names of CA certificates, subject attributes other than the common name in the server
  certificate, and `certificatePolicies` of CA certificates.
- `authorityInformationAccess` and `cRLDistributionPoints`, certificate transparency timestamps and
  serial number entropy.
- The root's signature, issuer name and unique identifiers, and its validity period beyond the
  RFC 5280 checks. The anchor record keeps only the validity period and serial number.
- A CA without `extendedKeyUsage` passes, since a cross-certificate may omit it.
- OCSP responder certificates, CRL and OCSP contents and their issuance intervals.
- Matching the requested host name against `subjectAltName` stays with the application.

### Key and signature strength

The PKIX RFCs set no minimum strength. The defaults follow NIST SP 800-131A Rev. 2, which limits
verification with these to legacy use: RSA keys below 2048 bits and curves below 224 bits (Table 2),
and SHA-1 signatures (Table 8). They apply to:

- the anchor key and every subject key in the path, including the target's
- every signature in the path, and CRL, OCSP and CMS signatures
- the content digest of a CMS signature, which RSASSA-PSS lets differ from the signature hash

DSA is deprecated here. FIPS 186-5 section 4 no longer approves it for generating signatures, and no
build verifies a DSA signature. A certificate, CRL or OCSP response signed with DSA returns
`UNSUPPORTED`. DSA with SHA-1 is `INVALID` unless `TC_X509_PATH_ALLOW_SHA1` is set. Key parsing
still reports a DSA key as `TC_KEY_DSA`, so a caller can name it in a diagnostic. A DSA key below
the strength limit gives `INVALID` by default.

A rejected key or signature gives the same `INVALID` result as a bad signature. The anchor
certificate's own signature is never checked, so its hash has no effect. A curve without a
`TC_EC_curve` value is sized from its encoded point. A DSA key follows the RSA limit, and one with
inherited parameters has no known size and is accepted as a target.

`TC_X509_PATH_ALLOW_SHA1` covers every SHA-1 signature identifier the library lists, including
DSA with SHA-1. MD2, MD4 and MD5 signatures are `INVALID` under every flag
([RFC 6149](https://www.rfc-editor.org/rfc/rfc6149), [RFC 6150](https://www.rfc-editor.org/rfc/rfc6150),
[RFC 6151](https://www.rfc-editor.org/rfc/rfc6151)). An unlisted signature algorithm reaches the
application's provider, which owns its strength rules.

## Workspace

The validator uses twelve caller-owned scratch arrays. Describe their element counts in a
`TC_X509_path_capacity` and let the library partition one arena:

```c
#include <tiny_crypto/x509_path.h>

static TC_X509_path_storage arena[1024];

TC_result prepare_path_workspace(TC_X509_path_workspace* workspace)
{
    static const TC_X509_path_capacity capacity = {
        .frames = 16, .oids = 16, .name_scalars = 64, .name_attributes = 8,
        .policy_nodes = 32, .policy_edges = 64, .policy_expected = 64,
        .policy_mappings = 16, .policies = 16, .path = 4};
    const TC_buffer storage = {(uint8_t*)arena, sizeof arena};
    size_t required;
    TC_result status = TC_X509_path_workspace_size(&capacity, &required);
    if (status != TC_RESULT_OK)
        return status;
    if (required > sizeof arena)
        return TC_RESULT_LIMIT;
    return TC_X509_path_workspace_init(&capacity, storage, workspace);
}
```

`TC_X509_path_workspace_size` reports the exact arena bytes, including alignment padding between
arrays. `TC_X509_path_workspace_alignment` reports the base alignment, which an array of
`TC_X509_path_storage` meets. `TC_X509_path_workspace_init` returns `TC_RESULT_ARGUMENT` for a
misaligned base and `TC_RESULT_LIMIT` for a short arena, with the workspace unchanged in both cases.
Initialization writes only the descriptor.

Capacity fields:

- `path`: one certificate view and one `TC_X509_extension_summary` per path certificate. A shorter
  array returns `TC_X509_PATH_LIMIT`.
- `oids`: shared by extension decoding, policy decoding and EKU checks.
- `name_scalars`: sizes both name buffers of prepared Unicode scalars. `name_attributes` holds
  matching state for one RDN.
- Policy counts: zero leaves those arrays NULL. `policy_nodes` needs at least one entry for the
  anyPolicy root. A full policy array returns `TC_X509_PATH_LIMIT`. `policies` holds the returned
  policy spans.

For fixed array locations, set each `TC_X509_path_workspace` field directly with capacities as
element counts. `TC_X509_PATH_WORKSPACE_INIT` fills the workspace from arrays, including array
members of a storage structure, and infers their capacities. Pointers lose the array size. The
smaller name array sets the scalar capacity.
[examples/x509_workspace.h](../examples/x509_workspace.h) uses this form.

The validator owns the node, edge, expected-policy and summary fields. Treat them as private.

Each certificate is parsed once into its view and its extensions are scanned once per validation.
The subject and issuer of each intermediate are compared once. Workspace limits bound the policy
graph, and the work budget bounds scanning and comparison.

### Lifetimes

The workspace borrows the arena. Give each concurrent validation its own arena, and keep it alive
while the workspace or a result that borrows it is in use. Workspace arrays, inputs, the result and
the provider context follow [Input stability and overlap](api.md#input-stability-and-overlap).
Certificate views borrow the input DER and are overwritten by the next validation.

After success, the returned key borrows the target DER. Policy OIDs borrow issuer DER or
`initial_policies`, and the policy-span array lives in the workspace, so reusing the workspace
overwrites it.

Path discovery returns its path-span array in search workspace. Copy the path and policy spans you
still need into caller-owned arrays before reusing either workspace. A copy of
`TC_X509_search_report` alone still points into the scratch arrays. Certificate DER stays in its
shared buffers, so keep those and the source snapshot alive.

## Results

- `TC_X509_PATH_VALID`: the ordered-path checks succeeded and `out` is populated.
- `TC_X509_PATH_INVALID`: the certificate encoding or path requirements failed.
- `TC_X509_PATH_UNSUPPORTED`: a required algorithm, key size, name rule or critical extension is
  missing from the build.
- `TC_X509_PATH_LIMIT`: an input, workspace or processing limit was reached.
- `TC_X509_PATH_ERROR`: invalid arguments or options, overlapping storage, a provider error or a
  storage source that failed to supply bytes. Invalid options, such as `options.at` or a malformed
  initial-policy OID, are reported before any work is charged.

A signature whose signer key cannot be used here is `UNSUPPORTED`, for certificates, CRLs, OCSP
and CMS:

- an RSA modulus of a size the build lacks, including a length in bits that is no multiple of 8.
  With the default [strength rule](#key-and-signature-strength), a modulus below 2048 bits is
  `INVALID` first.
- a key under an unimplemented algorithm identifier, such as id-ea-rsa (2.5.8.1.1).
  [RFC 3279 section 2.3.1](https://www.rfc-editor.org/rfc/rfc3279#section-2.3.1) assigns
  rsaEncryption to RSA keys.

A certificate reader can decode an extension that the path validator cannot process.
For example, the general path validator returns `TC_X509_PATH_UNSUPPORTED` for a critical
CRL distribution points (see below), authority information access, authority key identifier,
subject key identifier or issuer alternative name extension. A recognized OID alone
cannot satisfy [RFC 5280 section 4.2](https://www.rfc-editor.org/rfc/rfc5280#section-4.2).
SCP11 peer validation also checks its protocol-specific leaf extensions.

### Critical CRL distribution points

RFC 5280 section 4.2.1.13 allows a critical `cRLDistributionPoints`, which only revocation checking
processes. `TC_X509_validate` and `TC_CMS_credential_validate` check revocation themselves and
accept it. Without revocation evidence for that certificate they report it as unsupported, under
every revocation policy.

Path validation alone returns `TC_X509_PATH_UNSUPPORTED`. If you call
`TC_X509_path_check_revocation` on the same path next and reject every result except good, set
`revocation_follows` in `TC_X509_path_options`. The host interface takes
`TC_FFI_X509_PATH_REVOCATION_FOLLOWS` in `flags`, and safe Rust has
`PathOptions::revocation_follows`.

Only `VALID` authorizes the returned key under the supplied settings. Other results leave `out`
unchanged. Workspace and provider state may change on any result. Revocation needs a separate check.

## After path validation

`TC_X509_PATH_VALID` says that a trusted issuer vouches for this certificate at the given time.
Finish these checks before you act on it:

- **Who it names.** Compare the certificate with the peer you meant to reach, as [RFC 9525 section
  6](https://www.rfc-editor.org/rfc/rfc9525#section-6) requires for services. A valid certificate
  for another host passes path validation. `example_certificate_names_host` in
  [examples/x509_client.c](../examples/x509_client.c) does an exact DNS comparison. Cards carry
  identifiers instead, which [credential validation](credential-validation.md) compares.
- **Revocation.** Check [CRLs or OCSP](x509-revocation.md) for the whole path.
- **The leaf key.** Path validation uses each issuer's key and so rejects a bad one. The target's
  key is returned unused. Call `TC_EC_validate_public_key` on an EC key before you store it or use
  it in key agreement. Verification and ECDH in this library repeat that check.
- **Possession.** Have the peer sign a fresh challenge. Anyone can copy a certificate.

`TC_X509_general_name_within` answers a name constraint question, where `example.com` also covers
`a.example.com`. Use a host comparison to identify a peer.

## Client-certificate example

[examples/x509_client.c](../examples/x509_client.c) requires a client-authentication purpose and
digital-signature key usage, and accepts up to four certificates of 4096 bytes each. Its
`TC_X509_path_capacity` sets explicit graph and name capacities. Adjust those limits to your
certificates and memory.

Compile the source with your application and link `tiny-crypto-c`. Check the arena once at startup
against `example_client_workspace_size`, then pass the anchor, UTC time, signature provider and work
budget to `example_check_client_certificate`. It returns the library statuses and leaves the result
unchanged on failure. A short arena returns `TC_X509_PATH_LIMIT`, and a NULL or misaligned arena
`TC_X509_PATH_ERROR`. Place the arena outside a small task stack, keep it and the certificate
buffers alive while using the result, and check revocation before granting access.

The installed-consumer test builds this example as C99 and C++11 callers against an installed
library. The OpenSSL suite runs valid, invalid and work-limited signed chains through it, and the
signed-chain tests compare the public API with OpenSSL verdicts for signatures, validity periods,
CA, name and policy constraints, usage restrictions and unknown critical extensions. See
[Testing](testing.md).
