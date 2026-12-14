<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read an RFC 5914 trust anchor list in Rust

Suppose you receive a list of public keys for validating certificate
chains. Before adding any key to your trust store, check whether the
record supplies the information needed to start a path. Then decide
whether you trust the source and authorize the key for that purpose.

An RFC 5914 `TrustAnchorList` can carry a complete certificate, the signed
body of a certificate (`TBSCertificate`), or a `TrustAnchorInfo` record.
The last form can carry a key without a subject name. This example shows
how to recognize that case.

## Read exactly one candidate

From the directory containing the `tiny-crypto-c` checkout, create a sibling
project. The `full` feature includes readers for all three forms.

```sh
cargo new anchor-example
cd anchor-example
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Save the program in `src/main.rs` and run `cargo run`. The synthetic
`TrustAnchorInfo` has a one-byte key identifier and a two-byte dummy key.
It omits `certPath`, the field that supplies the trust anchor name and
can constrain the certificates below it.

```rust
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        trust_anchor::{TrustAnchor, TrustAnchors},
        CertificateWorkspace, PublicKeyKind,
    },
    Error,
};

fn read_one(input: &[u8]) -> Result<TrustAnchor<'_>, Error> {
    let limits = Limits {
        max_input: 256,
        max_value: 256,
        max_elements: 128,
        max_depth: 16,
    };
    let mut workspace = CertificateWorkspace::<16, 4>::new();
    let mut anchors = TrustAnchors::new(input, limits, &mut workspace)?;
    let first = anchors.next().transpose()?.ok_or(Error::Invalid)?;
    if anchors.next().transpose()?.is_some() {
        return Err(Error::Limit);
    }
    Ok(first)
}

fn main() -> Result<(), Error> {
    let input = b"\x30\x15\xa2\x13\x30\x11\x30\x0c\x30\x05\x06\x03\
                  \x2a\x03\x04\x03\x03\x00\x01\x02\x04\x01\x01";
    let anchor = read_one(input)?;
    let key_id = anchor.key_identifier.ok_or(Error::Invalid)?;
    assert_eq!(key_id, &[1]);
    assert!(anchor.subject.is_none());
    assert_eq!(anchor.public_key.encoded_key, &[1, 2]);
    assert!(matches!(anchor.public_key.kind, PublicKeyKind::Unknown));

    assert_eq!(read_one(&[0x30, 0]), Err(Error::Invalid));
    let two = [&[0x30, 42][..], &input[2..], &input[2..]].concat();
    assert_eq!(read_one(&two), Err(Error::Limit));
    println!("Trust anchor: key ID {:02X}, missing path controls", key_id[0]);
    Ok(())
}
```

The program prints `Trust anchor: key ID 01, missing path controls`.
The key identifier helps locate a candidate. It cannot supply the missing
issuer name. With `subject` set to `None`, this record is unusable as an
X.509 path anchor. The reader still returns the original key bytes. This
fixture also uses an unrecognized key algorithm.

## Bound the list and check every record

The list must contain at least one record. This application accepts at
most one, so `read_one` asks the iterator for a second item. The call to
`transpose()?` propagates a decoding error if that item is malformed.
A valid second item exceeds the application's limit.

For a larger list, consume the iterator to the end and check every result
before publishing a replacement. The iterator borrows the workspace until
you finish reading. The returned records borrow the original DER. Keep it
alive as long as you use their names, keys or constraints.

A smaller build can select the representations it accepts in the
[application manifest](/rust-reference/#application-builds).

| Representation | Operation |
| --- | --- |
| Certificate | `x509-trust-anchor-certificate` |
| TBSCertificate | `x509-trust-anchor-tbs-certificate` |
| TrustAnchorInfo | `x509-trust-anchor-info` |

## Authorize a candidate

Authenticate the source of the list and confirm each candidate against
your application's trust policy. Preserve its permitted and excluded
names, certificate policies, signing permissions and path length. For
example, `Some(0)` allows zero non-self-issued intermediates below the
anchor. `None` means this field supplies no limit.

For a single certificate outside a list, select
`x509-trust-anchor-from-certificate` and use `from_certificate_der` to
extract its controls. Keep approved anchors separate from untrusted
candidates in the [certificate store](/rust/x509-store/).

## Use the installed host library

In the [standalone Rust client](/rust/operations/), call
`x509_trust_anchor::read_trust_anchors(input, limits, 1)?` with
`ParseLimits` to apply the same one-record limit. The host checks the
entire list before returning its vector. Each record borrows the input.
Check `x509_unusable` before considering the record for path validation.
