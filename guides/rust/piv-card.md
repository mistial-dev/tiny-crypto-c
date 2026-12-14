<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read PIV and TWIC card objects in Rust

Suppose you have a captured response to a card's GET DATA command.
Which reader should you use? Start with the selected application, the
card profile and the tag you requested. Look up that tag in the catalog
to find the object type. Then check whether your capture includes the
outer [tag and length](/rust/tlv/).

The examples use public test bytes and run without a card reader.
The catalog describes which objects a profile defines. You still need
to check which objects the card returned and
[authenticate the card data](/rust/piv-card-check/) before relying on it.

## Build the examples

From the directory containing your `tiny-crypto-c` checkout, create a
sibling project.

```sh
cargo new card-objects
cd card-objects
cargo add --path ../tiny-crypto-c/bindings/rust/safe
```

Save these operation selections as `crypto.toml` beside `Cargo.toml`.

```toml
schema = 1
select = [
  "piv-object-discovery", "twic-object-discovery",
  "piv-object-discovery-pin-reference",
  "piv-catalog", "twic-catalog-legacy", "twic-catalog-nexgen",
  "piv-object-ccc", "piv-object-key-history", "piv-object-bit-group",
]
```

Copy each program into `src/main.rs` in turn and run it with the same
configuration.

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run
```

## Identify the application from its Discovery Object

A Discovery Object starts with tag `7E`. Inside it, `4F` carries the
application identifier (AID) and `5F 2F` carries two policy bytes.
Pass the whole object to `Discovery::read`. Its `aid` field borrows
the eleven identifier bytes from your input.

The TWIC profile accepts a Discovery Object for either application on
a TWIC card. Compare the returned AID with the application you selected.
The first fixture below advertises the global PIN as preferred. The
example checks how the library interprets those bytes. On a live card,
authenticate the object before using the policy to choose a PIN reference.

```rust
use tiny_crypto_rust::{
    piv::{
        objects::{Discovery, DiscoveryProfile},
        PinReference,
    },
    Error,
};

fn main() -> Result<(), Error> {
    let piv = [
        0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0,
        0x5f, 0x2f, 2, 0x60, 0x20,
    ];
    let discovery = Discovery::read(&piv, DiscoveryProfile::Piv)?;
    assert_eq!(discovery.aid, &[0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0]);
    assert_eq!(discovery.pin_usage.preferred_pin(), PinReference::Global);
    assert_eq!(
        Discovery::read(&piv[..19], DiscoveryProfile::Piv),
        Err(Error::Truncated)
    );

    let twic = [
        0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0, 0, 3, 0x67, 0x20, 0, 0, 1, 1, 3,
        0x5f, 0x2f, 2, 0, 0,
    ];
    let selected = Discovery::read(&twic, DiscoveryProfile::Twic)?;
    assert_eq!(selected.aid, &[0xa0, 0, 0, 3, 0x67, 0x20, 0, 0, 1, 1, 3]);
    Ok(())
}
```

## Look up a tag and read the object metadata

The GET DATA tag `5F C1 02` identifies the Cardholder Unique Identifier
(CHUID) in all three catalogs. Its container ID is `3000` in hexadecimal.
Use the tag to request an object and the container ID to locate it in a
Security Object's data-group map. Tag `DF C0 01` shows why the profile
matters. TWIC NEXGEN defines it as optional personal data. The Legacy
catalog has no entry for it.

The second program checks each catalog in published order. It then
reads three different response formats.

| Object | First bytes in the example | What to pass |
| --- | --- | --- |
| Card Capability Container (CCC) | `F0 00` | Inner fields with `Contents` |
| Key History | `53 08` | Entire response with `Container` |
| Biometric Information Template (BIT) group | `7F 61` | Entire group, including its tag |

```rust
use tiny_crypto_rust::{
    piv::{
        catalog::{Catalog, ObjectKind, Requirement},
        objects::{BitGroup, CardCapabilityContainer, ContainerEncoding, KeyHistory},
    },
    Error,
};

fn main() -> Result<(), Error> {
    for (catalog, expected) in [
        (Catalog::Piv, 36),
        (Catalog::TwicLegacy, 5),
        (Catalog::TwicNexgen, 12),
    ] {
        assert_eq!(catalog.len(), expected);
        let mut visited = 0;
        for (index, entry) in catalog.entries().enumerate() {
            assert_eq!(catalog.get(index), Some(entry));
            assert_eq!(catalog.find(entry.tag), Some(entry));
            visited += 1;
        }
        assert_eq!(visited, expected);
        let chuid = catalog.find(&[0x5f, 0xc1, 2]).ok_or(Error::Invalid)?;
        assert_eq!(chuid.kind, ObjectKind::Chuid);
        assert_eq!(chuid.container_id, 0x3000);
    }

    let personal = &[0xdf, 0xc0, 1];
    assert!(Catalog::TwicLegacy.find(personal).is_none());
    let entry = Catalog::TwicNexgen.find(personal).ok_or(Error::Invalid)?;
    assert_eq!(entry.requirement, Requirement::Optional);

    let contents = [
        0xf0, 0, 0xf1, 0, 0xf2, 0, 0xf3, 0, 0xf4, 0, 0xf5, 1, 0x10,
        0xf6, 0, 0xf7, 0, 0xfa, 0, 0xfb, 0, 0xfc, 0, 0xfd, 0, 0xfe, 0,
    ];
    let ccc = CardCapabilityContainer::read(&contents, ContainerEncoding::Contents)?;
    assert_eq!(ccc.data_model, 0x10);
    assert!(ccc.card_identifier.is_empty());

    let mut encoded = [0x53, 8, 0xc1, 1, 2, 0xc2, 1, 0, 0xfe, 0];
    let history = KeyHistory::read(&encoded, ContainerEncoding::Container)?;
    assert_eq!((history.on_card, history.off_card, history.url), (2, 0, None));
    let on_card = history.on_card;
    encoded[7] = 1;
    assert_eq!(
        KeyHistory::read(&encoded, ContainerEncoding::Container),
        Err(Error::Invalid)
    );

    let group = BitGroup::read(&[0x7f, 0x61, 3, 2, 1, 0])?;
    assert!(group.templates().is_empty());
    println!(
        "{} PIV, {} Legacy, {} NEXGEN, {on_card} on card",
        Catalog::Piv.len(), Catalog::TwicLegacy.len(), Catalog::TwicNexgen.len()
    );
    Ok(())
}
```

The first three numbers count catalog entries. The last number counts
retired key management keys whose certificates remain on the card.
Changing the value of `C2` from zero to one claims that one certificate
is held off the card. That requires a URL, so the reader rejects this
changed record. If a URL is present, check its source and your retrieval
policy before using it.

The final zero in the BIT group is the template count. A valid group
can be empty. When templates are present, `templates()` returns their
contents in card order. These slices and any Key History URL borrow the
response. Finish using them before reusing its buffer.

## Use the installed host library

In the [standalone Rust client](/rust/operations/), select both
application and profile with
`Catalog::new(PivApplication::Piv, CardProfile::Piv)` in `piv_objects`.
Call `find(tag)?` to distinguish an absent entry from a native error.
Use `entry.tag()` for its encoded bytes. The host CCC and Key History
readers take `wrapped: bool` as their second argument. Pass `true` for a
complete `53` object and `false` for its contents.

## Read from a live card

Build a link with your `Transport`, `LinkWorkspace`, command scratch and
a transmission budget. Select `piv-select` and `piv-get-data` or their
TWIC counterparts. Supply separate response storage for data that must
survive a later command.

A `CardError::Status` carries a response from the card. A transport error
can leave command delivery uncertain. Preserve that distinction before
deciding whether another exchange is safe. Dropping the link clears its
command scratch.
