<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A certificate revocation list (CRL) identifies certificates by serial number within the scope of its issuer. Two issuers can assign the same serial number. Select `x509-crl-read` for DER-encoded lists. Supply `tlv::Limits`, a `Frames<N>` stack and a remaining work budget. The returned view borrows the original signed bytes and issuer fields.

## Read a list

```rust
let list = tiny_crypto_rust::x509::read_revocation_list(
    der, limits, &mut frames, &mut work,
)?;
```

To decode the extension sequence, add `x509-crl-extensions` and pass an `OidWorkspace` to `read_crl_extensions`. Retain the original bytes through signature verification. Check the issuer's authorization, list freshness and scope before relying on a serial lookup.

## Index several lists

Enable `x509-crl-index` and supply one `RecordSlot` per CRL. `Index::push_der` takes certificate scratch and charges the work budget. `push_prepared` borrows a previously prepared list when that capability is enabled. Keep every backing record alive until the index is retired.

[Check the certificates in the accepted path](/rust/x509-revocation/) to apply the index under an explicit freshness and signer policy.
