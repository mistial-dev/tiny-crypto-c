<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A Logical Data Structure (LDS) Security Object lists the expected digest for each covered data group. Use `lds-read` for an object encoded in DER. `SecurityObject::read_der` expects the object itself. If the input still includes a BER OCTET STRING, choose `lds-read-content` and provide scratch to join fragmented content.

## Inspect the object

Configure `tlv::Limits` for the input size and nesting you accept. Supply `Frames<N>` and a work budget. The result borrows the original encoding, including the data group digests.

```rust
let object = tiny_crypto_rust::lds::SecurityObject::read_der(
    der, limits, &mut frames, &mut work,
)?;
```

## Verify a group

Authenticate the enclosing [CMS message](/rust/cms/) and bind each group number to the appropriate retained object. Select `lds-hash-find` to look up a digest or the matching `lds-hash-check-sha*` operation to hash ordered byte slices. Use the algorithm declared by the object under your policy. A match means the group bytes agree with the digest in the Security Object. The enclosing signature identifies who vouched for that digest.
