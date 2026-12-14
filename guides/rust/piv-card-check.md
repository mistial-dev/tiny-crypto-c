<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A reader checks both the certificate and the card's ability to use its private key. Start with the certificate. Retain the card's encoded certificate, the application profile and its slot. Build a `piv::card_certificate_validation::Request` and a [trust context](/rust/validation/).

## Check a retained certificate

Add `piv-card-certificate-validation` and either `piv-certificate-profile` or `twic-certificate-profile`. Choose `Usage::CardAuthentication` for slot 9E. For slot 9A, use the GUID from the authenticated Cardholder Unique Identifier (CHUID).

```rust
let report = context.validate_card_certificate(
    request, &mut workspace, &mut budget, verify,
)?;
```

The path result and identifiers borrow the certificate. Keep the DER stable while comparing the identifiers against the authenticated inventory. A supplied leaf OCSP response can be checked with `validate_card_certificate_with_ocsp`. Maintain CRL coverage for the issuers.

## Check possession

Choose a proof capability matching the accepted public key, such as `piv-key-proof-ecdsa-p256`. `piv::key_proof::Policy::parameters` checks the key usage and selects parameters. Complete the fresh challenge and verify its response before treating possession as proven. Apply the remaining [credential checks](/rust/credential-validation/) to the same inventory.
