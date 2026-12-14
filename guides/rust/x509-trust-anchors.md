<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A trust anchor is a starting point your application has approved for certificate validation. Choose the RFC 5914 representation in the [application manifest](/rust-reference/#application-builds). Use `x509-trust-anchor-certificate` for complete certificates, `x509-trust-anchor-tbs-certificate` for TBSCertificate records or `x509-trust-anchor-info` for TrustAnchorInfo.

## Read an anchor list

Supply a complete list, `tlv::Limits` and a `CertificateWorkspace`. Keep the workspace available to the iterator until the last entry has been checked.

```rust
let anchors = tiny_crypto_rust::x509::trust_anchor::TrustAnchors::new(
    der, limits, &mut workspace,
)?;
```

An early entry can decode successfully even when a later entry is malformed. Consume the iterator to the end and propagate every entry error before publishing the list. Parsed records continue to borrow the DER after the iterator releases its workspace.

## Authorize anchors

With `x509-trust-anchor-from-certificate`, use `from_certificate_der` to normalize the controls from a single certificate. Apply the application's independent trust decision to each proposed anchor. Publish approved anchors separately from untrusted candidates in the [certificate store](/rust/x509-store/).
