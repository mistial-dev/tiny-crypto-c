<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `validation::Context` when the reader has retained certificate bytes and separate trust sources for card keys and signed objects. Select `piv-card-certificate-validation` plus `piv-certificate-profile` or `twic-certificate-profile` in a [validation build](/rust/validation/).

## Identify the card key

Build a `piv::card_certificate_validation::Request` for the selected application and slot. Slot 9E uses `Usage::CardAuthentication`. For slot 9A, verify the signed Cardholder Unique Identifier (CHUID) first. Pass its globally unique identifier (GUID) in `Usage::PivAuthentication`. For the PIV application on a TWIC card, choose `Request::twic_piv_authentication` explicitly.

```rust
let report = context.validate_card_certificate(
    request, &mut workspace, &mut budget, verify,
)?;
```

The report borrows the certificate DER. Retain that storage while matching the card identifiers and verifying key possession. The scratch workspace can serve subsequent checks.

## Check that the card holds the private key

A copied certificate can pass a path check. Ask the card to answer a fresh challenge and verify the response with the accepted public key. Validate the signed CHUID under content-signer trust and bind the Security Object to the accepted CHUID before comparing group digests. For TWIC, use the same authenticated [canceled card list](/rust/twic-ccl/) throughout the decision. Treat missing evidence for a required step as a failed check.

## Run the certificate check with test data

From the repository root, run the [Rust replay](../bindings/rust/safe/tests/piv_security_authentication.rs)
against the [synthetic TWIC cards](../tests/vectors/twic/synthetic/).

```sh
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" cargo +stable test --locked \
  -p tiny-crypto-rust --all-features --test piv_security_authentication \
  -- --include-ignored replays_signed_security_objects
```

Follow the first two calls to `validate_card_certificate` in the replay. The first
checks the path with revocation evidence and compares the returned identifiers
with the card. The second gives the verifier one work unit. Expect
`Error::Limit` even though the certificate bytes are identical. That result
means the check ran out of work before it could establish trust.
