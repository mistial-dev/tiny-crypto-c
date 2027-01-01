<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read an X.509 certificate revocation list in Rust

A certificate revocation list (CRL) names certificates an issuer has
revoked. This synthetic list contains three numbers with different jobs.
Version 2 describes the format. List number 7 identifies this publication
within the issuer's CRL scope. Serial number 1 identifies the certificate
in the single revoked entry.

Start by reading the entire DER list. Then pass the extension sequence
from that result to a second reader. The second step gives you the list
number and the authority key identifier, a hint for finding the signing key.

## Inspect the list and its extensions

From the directory containing the `tiny-crypto-c` checkout, create a sibling
project. The `full` feature includes both readers. For a smaller build,
select `x509-crl-read` and `x509-crl-extensions`.

```sh
cargo new crl-example
cd crl-example
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Save the program in `src/main.rs` and run `cargo run`. The fixture uses the
name `CN=A`, a placeholder algorithm identifier `1.2.3` and one dummy
signature byte. It lets you inspect the list without a signing key.

```rust
use tiny_crypto_rust::{
    tlv::{Frames, Limits},
    x509::{read_crl_extensions, read_revocation_list, CrlExtension, OidWorkspace},
    Error, WorkBudget,
};

fn main() -> Result<(), Error> {
    let der = b"\x30\x75\x30\x69\x02\x01\x01\x30\x04\x06\x02\x2a\x03\
                \x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A\
                \x17\x0d260101000000Z\x17\x0d260201000000Z\
                \x30\x14\x30\x12\x02\x01\x01\x17\x0d260101000000Z\
                \xa0\x1c\x30\x1a\x30\x0a\x06\x03\x55\x1d\x14\x04\x03\x02\x01\x07\
                \x30\x0c\x06\x03\x55\x1d\x23\x04\x05\x30\x03\x80\x01\x42\
                \x30\x04\x06\x02\x2a\x03\x03\x02\x00\x07";
    let limits = Limits {
        max_input: 256,
        max_value: 256,
        max_elements: 128,
        max_depth: 16,
    };
    let mut work = WorkBudget::new(10_000);
    let mut frames = Frames::<16>::new();
    let mut oids = OidWorkspace::<2>::new();
    let list = read_revocation_list(der, limits, &mut frames, &mut work)?;
    assert_eq!(list.version(), 2);
    assert_eq!(list.this_update().date(), (2026, 1, 1));
    let next = list.next_update().ok_or(Error::Invalid)?;
    assert_eq!(next.date(), (2026, 2, 1));
    assert_eq!(list.this_update().time(), (0, 0, 0));
    assert_eq!(next.time(), (0, 0, 0));
    assert!(list.revoked_certificates().is_some());
    assert_eq!(list.signature_algorithm().oid, &[0x2a, 0x03]);
    assert_eq!(list.signature_algorithm().parameters, None);
    assert_eq!(list.signature(), &[7]);

    let extensions = read_crl_extensions(
        list.extensions(), limits, &mut frames, &mut oids, &mut work,
    )?;
    assert!(!extensions.is_critical(CrlExtension::Number));
    assert!(extensions.unknown_critical_oid.is_none());
    let number = extensions.number.ok_or(Error::Invalid)?;
    let authority = extensions.authority_key_identifier.ok_or(Error::Invalid)?;
    let key_id = authority.key_identifier.ok_or(Error::Invalid)?;
    assert_eq!(number, &[7]);
    assert_eq!(key_id, &[0x42]);

    assert_eq!(
        read_revocation_list(&der[..der.len() - 1], limits, &mut frames, &mut work),
        Err(Error::Truncated)
    );
    println!(
        "CRL: version {}, list {}, key ID {:02X}",
        list.version(), number[0], key_id[0]
    );
    Ok(())
}
```

The program prints `CRL: version 2, list 7, key ID 42`. It displays the
list number in decimal and the key identifier in hexadecimal. Each fits
in one byte in this example. For real lists, keep the complete identifier
and read the entire [DER INTEGER](/rust/der/), including any leading sign
byte. Compare list numbers only for the same issuer and scope.

## Set limits and retain the signed bytes

The readers share 10,000 work units. Each call can reduce the remaining
budget even when parsing fails. The example reserves 16 frames for nested
structures and two OID slots for two extensions. Reserve one slot per
extension so the reader can detect duplicates. An exhausted budget or
insufficient scratch space returns `Error::Limit`.

You can reuse the scratch space as soon as a call returns. Keep the
original DER alive while using the borrowed views. Pass `list.signed_bytes()`
to the [signature verifier](/rust/x509-crypto/) so it sees the exact bytes
the issuer signed. Removing the final byte from this fixture leaves the
outer length unsatisfied, so the reader returns `Error::Truncated`.

Before relying on a serial lookup, authenticate the signer, check its
authority to sign CRLs and confirm that this list covers the certificate
at the evaluation time. Resolve critical extensions before accepting a
result. Treat an unsupported critical extension as a validation failure.

## Index several lists

Enable `x509-crl-index` and supply one `RecordSlot` per CRL.
`Index::push_der` takes certificate scratch and charges the work budget.
`push_prepared` borrows a previously prepared list when that capability is
enabled. Keep every backing record alive until the index is retired.
[Check the certificates in the accepted path](/rust/x509-revocation/)
to apply the index under an explicit freshness and signer policy.

## Use the installed host library

The [standalone Rust client](/rust/operations/) exposes
`x509_crl::read_revocation_list` and `x509_crl::read_crl_extensions`.
Pass the same mutable `ParseLimits` to both calls to share `limits.work`.
The host supplies 32 frames and 128 extension OID slots. Pass the
`extensions` field from the first result to the second reader. Use
`present.contains(CrlExtension::Number)` to test whether the number appears
and `critical.contains(CrlExtension::Number)` to check its criticality.
