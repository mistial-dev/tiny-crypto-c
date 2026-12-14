<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A card-verifiable certificate (CVC) links a card key to a signer. Select `piv-cvc-read` and the curve verifier matching the secure messaging suite. CS2 uses `piv-cvc-verify-p256`. CS7 uses `piv-cvc-verify-p384`. Add `piv-cvc-verify-intermediate` for a chain containing an intermediate card-verifiable certificate.

## Establish signer trust

For a signer from object `5FC122`, decode its certificate with `piv-object-certificate-sm-signer-decode` and call `piv::cvc::authenticate_signer` under the expected profile and trust policy. Pass the accepted signer to `Chain::verify_authenticated`.

When your own policy has already validated the signer certificate, mark that decision explicitly for `Chain::verify`. The constructor records that decision. Only call it after checking the signer's chain and authorization.

```rust
let signer = tiny_crypto_rust::piv::cvc::TrustedSigner::for_validated_certificate(&certificate);
```

## Confirm the session

Keep the certificate and its DER alive while the signer borrows them. Provide the chain verifier with a `KeyWorkspace` and a signature callback. Use the verified card key for [secure messaging key confirmation](/rust/piv-sm/) before processing any protected data.
