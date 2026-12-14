<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Select `x509-crl-resolve`, `x509-crl-index` and the discovery operation for your certificate source. Use `revocation::discover` or `discover_from_source` to retain the accepted path in caller-owned `CertificateDer` slots. Reserve one slot per non-anchor certificate.

The held path keeps the issuer order from the successful path check. Reuse it so the revocation decision covers exactly the certificates you validated.

## Check the held path

Build a CRL index and set freshness, delta and signer policy in `revocation::Options`. Use the held path's time for signer validation. The temporary storage for this check includes the validation and search buffers plus a `revocation::Workspace<CRLS, NODES, DEPTH, POLICIES>`.

```rust
let decision = path.check_crls(&crls, &options, scratch, &mut budget, verify)?;
```

The verifier receives original message bytes for DER evidence or digest input for prepared CRLs. Charge both to the shared signature budget.

## Interpret the result

Require `Decision::Good` for the whole path. `Decision::Revoked` identifies the affected member by zero-based position starting at the anchor-issued certificate. Missing coverage can surface as `Error::Unsupported`. Propagate that error instead of converting it to a successful check.
