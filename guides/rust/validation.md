<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `validation::Context` to apply the same trust sources and verification policy to DER certificates and CMS messages. Keep the candidate certificates, configured anchors and CRL index alive while the context borrows them.

## Build a validation profile

Select `cms-validation`, `validation-workspace`, `x509-certificate-read` and `x509-trust-validate` together with your path source, CRL index and resolver. Add the algorithms required by the signer, such as `cms-signed-data-path-sha256` and `cms-verify-digest-sha256` for SHA-256. See [application builds](/rust-reference/#application-builds) for manifest selection.

## Check signed content

Construct a `SignedDataRequest` with the expected content type. For attached data, check the content carried in the message. For a detached signature, supply the exact bytes the signer used, preserving line endings. Provide a verifier for both original messages and prehashed digests. Pass the remaining signature budget through the entire operation.

```rust
let report = context.validate_cms(request, &mut workspace, &mut budget, verify)?;
```

Inspect revocation coverage when policy allows optional evidence. Reuse the workspace after the call. For a certificate alone, use `context.validate_certificate` with the same policy.

## Choose compatibility settings for each source

`context.with_compatibility` replaces the compatibility settings as a group. Start from `ValidationCompatibility::default()` and change only the documented choice for the source you are processing. CMS envelope encoding and signed attribute ordering are independent settings.
