<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A CMS SignedData message identifies the signers and may include the signed content. For a detached signature, keep the original content separately. Select `cms-signed-data-der` to read the complete DER-encoded `ContentInfo` wrapper. The returned SignedData view borrows the original message. Keep those bytes unchanged until signature verification finishes.

## Read the envelope

Pass the encoded slice, `tlv::Limits`, caller-owned `Frames<N>` for nesting and a remaining work budget. For an explicitly permitted BER envelope, select `cms-signed-data-ber` and call `read_signed_data_ber` instead.

```rust
let message = tiny_crypto_rust::cms::read_signed_data_der(
    encoded, limits, &mut frames, &mut work,
)?;
```

## Check the signer

1. Select `cms-signers-der` to iterate the signer set with `cms::Signers::new`. Choose the signer your protocol requires.
2. With `cms-attributes-der`, call `read_signed_attributes` under the expected OID policy. Require `Ok(true)` from `check_content_digest` for the expected content type and digest. `Ok(false)` means the comparison failed.
3. Verify the two slices of `signature_input` in order. Preserve their original encoding.
4. Establish the signer's trust, purpose and revocation coverage before accepting the content.

For a combined decision, use [validation::Context](/rust/validation/) with the expected content type and attached or detached data.
