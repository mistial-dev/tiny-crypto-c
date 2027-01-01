<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check LDS data group hashes in Rust

A Logical Data Structure (LDS) Security Object lists the digest for each
data group the issuer covered. If a reader delivers a group in pieces,
pass them to the hash check in the order they arrived. The check computes
one digest over the whole group.

This synthetic object uses SHA-256. Group 1 contains the three bytes
`abc`. Group 16 has a digest for zero bytes. Group 2 has no entry.
The last two cases matter when you decide whether a document contains
all the groups your application requires.

## Read the object and check a group

From the parent directory of your checkout, create a sibling Cargo
project. Save the program in `src/main.rs` and run `cargo run`.

```sh
cargo new lds-example
cd lds-example
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

The example reserves eight parser frames and shares one work budget
across operations. Use a separate buffer as large as the encoded OCTET
STRING to hold joined fragments.

The program reads the same 98-byte object twice. First it reads the
object directly in DER. Then it simulates fragmented CMS content by
putting the first 20 bytes in one OCTET STRING and the remaining
78 bytes in another. The outer tag `24` tells the reader to join them.
These two fragments carry the hash list. The pieces `a` and `bc` carry
the actual group data.

```rust
use tiny_crypto_rust::{
    lds::{self, DataPart, Frames, GroupNumber, Limits, SecurityObject, Version, WorkBudget},
    DigestAlgorithm, Error, Verdict,
};

fn main() -> Result<(), Error> {
    let der: [u8; 98] = [
        0x30, 0x60, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60,
        0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x30, 0x4e,
        0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20, 0xba, 0x78, 0x16,
        0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
        0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a,
        0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad, 0x30,
        0x25, 0x02, 0x01, 0x10, 0x04, 0x20, 0xe3, 0xb0, 0xc4, 0x42,
        0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
        0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    ];
    let mut octets = vec![0x24, 102, 0x04, 20];
    octets.extend_from_slice(&der[..20]);
    octets.extend_from_slice(&[0x04, 78]);
    octets.extend_from_slice(&der[20..]);

    let limits = Limits { max_input: 512, max_value: 512, max_elements: 64, max_depth: 8 };
    let mut frames = Frames::<8>::new();
    let mut work = WorkBudget::new(10_000);
    let object = SecurityObject::read_der(&der, limits, &mut frames, &mut work)?;
    assert_eq!(object.version(), Version::V0);
    assert_eq!(object.digest_algorithm(), DigestAlgorithm::Sha256);
    assert!(object.groups().map(GroupNumber::get).eq([1, 16]));

    let mut storage = vec![0; octets.len()];
    let joined = SecurityObject::read_content(
        &octets, &mut storage, limits, &mut frames, &mut work,
    )?;
    assert_eq!(joined.encoded(), der);

    let first = GroupNumber::new(1).ok_or(Error::Invalid)?;
    let missing = GroupNumber::new(2).ok_or(Error::Invalid)?;
    let last = GroupNumber::new(16).ok_or(Error::Invalid)?;
    let digest = object.group_hash(first, limits, &mut frames, &mut work)?;
    assert_eq!(digest.map(|bytes| bytes.len()), Some(32));
    assert_eq!(lds::find_group_hash(&der, missing, limits, &mut frames, &mut work)?, None);

    let mut parts = [DataPart::new(b"a"), DataPart::new(b"bc")];
    assert_eq!(
        joined.check_group(first, &parts, limits, &mut frames, &mut work)?,
        Some(Verdict::Pass)
    );
    parts.reverse();
    assert_eq!(
        object.check_group(first, &parts, limits, &mut frames, &mut work)?,
        Some(Verdict::Fail)
    );
    assert_eq!(object.check_group(missing, &parts, limits, &mut frames, &mut work)?, None);
    assert_eq!(
        lds::check_group_hash(&der, last, &[], limits, &mut frames, &mut work)?,
        Some(Verdict::Pass)
    );

    let mut exhausted = WorkBudget::new(0);
    assert_eq!(object.group_hash(first, limits, &mut frames, &mut exhausted), Err(Error::Limit));
    println!("LDS: group 1 matches, reversed parts differ, group 2 absent, group 16 empty");
    Ok(())
}
```

## Interpret the comparisons

The program prints `LDS: group 1 matches, reversed parts differ, group 2 absent, group 16 empty`.

After `?` propagates errors, `Some(Verdict::Pass)` means the group matches,
`Some(Verdict::Fail)` means its digest differs and `None` means the group is
absent. The final lookup uses an exhausted budget to demonstrate
`Error::Limit`.

Reuse `group_hash` and `check_group` on a parsed object for multiple
lookups. For a single operation, `lds::find_group_hash` and
`lds::check_group_hash` accept DER directly. The object borrows the
DER or joined bytes. You can reuse the parser frames between calls.

For a smaller build, the capabilities used here are `lds-read`,
`lds-read-content`, `lds-hash-find` and `lds-hash-check-sha256`.

Reversing the two pieces of group 1 produces `bca`, so the comparison
finishes with a mismatch. Group 16 matches an empty sequence of pieces.
For group 2 there is no expected digest to compare. Require a positive
match for each mandatory group.

## Use the right bytes

For a real document, authenticate the [CMS signed content](/rust/cms/)
and validate the signer before trusting this list. Anyone can construct
an unsigned list like the one above. Use the original bytes that the
document profile assigns to each group. Decoding a field and re-encoding
its value can change the bytes covered by the digest.

The reader accepts versions 0 and 1 with 2 to 16 distinct groups numbered
1 through 16. Version 1 also records the LDS and Unicode versions.
