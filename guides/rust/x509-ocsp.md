<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

An Online Certificate Status Protocol (OCSP) response reports certificate status at a particular time. Select `x509-ocsp-read` to inspect a DER response. Bound the input with `tlv::Limits`, nesting frames and a work budget. The fourth argument below permits at most one SingleResponse.

## Read and verify a response

```rust
let response = tiny_crypto_rust::x509::ocsp::read_response(
    der, limits, &mut frames, 1, &mut work,
)?;
```

For an authenticated status, select `x509-ocsp-verify` and call `ResponseToVerify::verify` using the issuer from a validated path, `PathWorkspace`, a work budget and a signature verifier. Bind the response to the expected CertID and nonce. The verified result may borrow the responder certificate from the response or your candidate set.

## Resolve a delegated responder

`GoodPendingResponderRevocation` means the reported status is good but a separate check of the responder's own certificate is still required. Keep the responder certificate alive through that check. For nonce-free evidence on a held path, add `x509-revocation-ocsp` and the CRL resolver. Pass `HeldPath::check_revocation_with_ocsp` one response slot for each certificate in path order.
