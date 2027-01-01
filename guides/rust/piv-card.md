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
  "piv-object-certificate-slot-read", "twic-object-certificate-decode",
  "piv-certificate-profile", "der-oid",
  "piv-object-discovery", "twic-object-discovery",
  "piv-object-cbeff", "piv-object-cbeff-metadata", "piv-object-cbeff-format",
  "piv-object-fingerprint", "piv-object-face", "twic-object-face",
  "piv-object-discovery-pin-reference",
  "piv-object-printed", "twic-object-printed", "piv-object-chuid",
  "x509-time-compare", "x509-time-check",
  "piv-catalog", "twic-catalog-legacy", "twic-catalog-nexgen",
  "piv-object-ccc", "piv-object-key-history", "piv-object-bit-group",
]
```

Copy each program into `src/main.rs` in turn and run it with the same
configuration.

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run
```

## Read the identifier and expiration

This synthetic Cardholder Unique Identifier (CHUID) has a 25-byte
Federal Agency Smart Credential Number (FASC-N) in tag `30`, a 16-byte
card UUID in `34` and the expiration date in `35`. Its signature field
contains a single placeholder byte. The example shows why successfully
reading a date and authenticating it are separate steps.

```rust
use tiny_crypto_rust::{
    piv::objects::{Chuid, ChuidProfile, ContainerEncoding},
    Error,
};

fn main() -> Result<(), Error> {
    let encoded = [
        0x53, 0x3c, 0x30, 0x19, 0xd0, 0x42, 0x18, 0x58, 0x21, 0x42,
        0x2c, 0x10, 0x87, 0x39, 0xcd, 0x89, 0x6a, 0xd8, 0x21, 0x08,
        0x42, 0x10, 0x84, 0x2d, 0xe0, 0x42, 0x11, 0x4f, 0xeb, 0x34,
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x35, 0x08, 0x32,
        0x30, 0x33, 0x36, 0x30, 0x32, 0x32, 0x39, 0x3e, 0x01, 0x78,
        0xfe, 0x00,
    ];
    let value = Chuid::read(&encoded, ContainerEncoding::Container, ChuidProfile::Piv)?;
    assert_eq!(value.fascn.len(), 25);
    assert_eq!(value.card_uuid.len(), 16);
    assert_eq!(value.signature.ok_or(Error::Invalid)?.cms, b"x");
    assert_eq!(value.expiration, "20360229");
    println!("{}", value.expiration);
    Ok(())
}
```

Expect `20360229`, February 29, 2036. Keep the original bytes intact
for [signature verification](/rust/credential-validation/).

## Read a plain certificate and decompress a TWIC certificate

The two examples below carry the same five bytes in different forms.
Both start with a `53` container. Inside, tag `70` holds the certificate
bytes and `71` tells you how to read them. A value of `00` means plain
bytes. A value of `01` means GZIP.

Choose the profile from the source of the container. A PIV key slot can
carry a legacy identifier called the MSCUID in tag `72`. The TWIC
application can omit the empty `FE` field at the end. A PIV secure
messaging signer's container can include an intermediate
[card-verifiable certificate](/rust/piv-cvc/) in tag `7F21`.

```rust
use tiny_crypto_rust::{
    gzip::{WorkBudget, Workspace},
    piv::objects::certificate::{
        self, DecodeProfile, Der, EncodedCertificate, ReadProfile, RECOMMENDED_ENCODED_BYTES,
    },
    Error,
};

fn main() -> Result<(), Error> {
    let slot = b"\x53\x0f\x70\x05\x30\x03\x02\x01\x05\x71\x01\x00\x72\x01\x42\xfe\x00";
    let twic = b"\x53\x1e\x70\x19\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\x33\x60\
                 \x66\x62\x64\x05\x00\xd5\xf1\x43\x1f\x05\x00\x00\x00\x71\x01\x01";

    let limit = RECOMMENDED_ENCODED_BYTES;
    let container = certificate::read(slot, ReadProfile::PivSlot, limit)?;
    assert_eq!(container.metadata.mscuid, Some(&[0x42][..]));
    assert!(container.metadata.intermediate_cvc.is_none());
    let EncodedCertificate::Plain(plain) = container.certificate else {
        return Err(Error::Invalid);
    };
    assert_eq!(plain, b"\x30\x03\x02\x01\x05");

    let mut scratch = Workspace::new();
    let mut work = WorkBudget::new(100_000);
    let mut output = [0u8; 5];
    let decoded = certificate::decode(
        twic, DecodeProfile::Twic, limit, &mut scratch, &mut work, &mut output,
    )?;
    let Der::Decompressed(der) = decoded.certificate else {
        return Err(Error::Invalid);
    };
    assert_eq!(der, plain);
    assert!(work.remaining() < 100_000);

    let mut short = [0xa5; 4];
    let result = certificate::decode(
        twic, DecodeProfile::Twic, limit, &mut scratch,
        &mut WorkBudget::new(100_000), &mut short,
    );
    assert_eq!(result, Err(Error::Limit));
    assert_eq!(short, [0; 4]);
    println!("Certificate: slot and TWIC agree, {} DER bytes", der.len());
    Ok(())
}
```

The program prints `Certificate: slot and TWIC agree, 5 DER bytes`. The
five bytes encode a [DER sequence](/rust/der/) containing the integer 5.
This teaching fixture demonstrates the framing check. An actual
[X.509 certificate](/rust/x509/) contains many more fields and requires
signature, validity and trust checks. The certificate signature excludes
the MSCUID, so treat that field as unauthenticated.

The example limits three resources independently.

| Resource | Limit in this example |
| --- | --- |
| Encoded tag `70` value | `RECOMMENDED_ENCODED_BYTES` is 1,856 bytes. The GZIP member uses 25. |
| Decoded output | Five bytes fit the entire sequence. Four trigger `Error::Limit` and the decoder clears the destination. |
| Decompression work | Each attempt starts with 100,000 units. Inspect `remaining()` before sharing the budget with another operation. |

`read` borrows the original bytes even when they are compressed. `decode`
returns `Der::Borrowed` for plain data and leaves the output and work
budget untouched. `Der::Decompressed` borrows the output buffer. Both
forms borrow metadata from the input. Finish using each view before
reusing its buffer. You can reuse `scratch` as soon as `decode` returns.

## Recognize a policy and a card identifier

An object identifier (OID) labels a field or a policy. For example, the
FASC-N OID tells a reader that a field carries a Federal Agency Smart
Credential Number. The number itself lives in a separate value.

Use the profile your application expects. The CIV profile recognizes its
content-signing certificate policy. The PIV profile returns `None` for
the very same bytes. That lets you tell a known policy from one your
profile cannot use.

```rust
use tiny_crypto_rust::piv::certificate_profile::{
    civ_content_signing_policy_oid, OidRole, Profile,
};

fn main() {
    let policy = civ_content_signing_policy_oid();
    assert_eq!(
        Profile::Civ.identify_oid(policy),
        Some(OidRole::ContentSigningPolicy)
    );
    assert_eq!(Profile::Piv.identify_oid(policy), None);

    let wrapped = b"\x06\x08\x60\x86\x48\x01\x65\x03\x06\x06";
    let contents = tiny_crypto_rust::der::oid(wrapped).expect("valid DER fixture");
    assert_eq!(Profile::Piv.identify_oid(contents), Some(OidRole::Fascn));
    assert_eq!(Profile::Piv.identify_oid(wrapped), None);
    println!("OID: CIV content signing, PIV FASC-N, wrapped input unknown");
}
```

The program prints `OID: CIV content signing, PIV FASC-N, wrapped input unknown`.
In this fixed example, `06` is the DER tag for an OID and `08` says that
eight bytes follow. Only those eight bytes belong in `identify_oid`.
The [DER reader](/rust/der/) handles longer length encodings too.

A recognized role tells you what the issuer claims. Keep the original
signed bytes and [validate the certificate](/rust/piv-card-check/) before
relying on the claim. An unknown result can mean malformed contents, an
unregistered identifier or a policy outside the chosen profile.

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
    println!("Discovery: 2 application identifiers");
    Ok(())
}
```

The program prints `Discovery: 2 application identifiers`. The TWIC
application uses policy bytes `00 00`. It has no PIN. Check the application
and its policy before interpreting a PIN preference.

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
            assert_eq!(catalog.find(entry.tag()), Some(entry));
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

## Compare the printed date with the CHUID

The same date appears three ways in these examples. The PIV Printed
Information object says `2026SEP10`, the decrypted TWIC fields say
`10SEP2026`, and the CHUID says `20260910`. Choose the profile that
matches the source. Both readers give you a calendar date and keep the
original text as a borrowed string.

The PIV bytes include the `53` wrapper. The TWIC bytes start at the first
field, so pass `Contents`. Look at the two organization fields. The PIV
example omits them (`None`). The TWIC example includes both with zero
length (`Some("")`).

```rust
use tiny_crypto_rust::{
    piv::objects::{
        printed::{ExpirationDate, PrintedInformation, Profile},
        ContainerEncoding,
    },
    x509::UtcTime,
    Error,
};

fn main() -> Result<(), Error> {
    let wrapped = b"\x53\x29\x01\x04TEST\x02\x00\x04\x092026SEP10\
                    \x05\x011\x06\x0f123456789012345\xfe\x00";
    let decrypted = b"\x01\x04TEST\x02\x00\x04\x0910SEP2026\
                      \x05\x0812345678\x06\x0870991234\x07\x00\x08\x00";
    let piv = PrintedInformation::read(wrapped, ContainerEncoding::Container, Profile::Piv)?;
    let twic = PrintedInformation::read(decrypted, ContainerEncoding::Contents, Profile::Twic)?;
    assert!(matches!(
        PrintedInformation::read(decrypted, ContainerEncoding::Contents, Profile::Piv),
        Err(Error::Invalid)
    ));
    assert_eq!(piv.expiration_text, "2026SEP10");
    assert_eq!(twic.expiration_text, "10SEP2026");
    assert_eq!((piv.organization_1, piv.organization_2), (None, None));
    assert_eq!((twic.organization_1, twic.organization_2), (Some(""), Some("")));

    let date = ExpirationDate { year: 2026, month: 9, day: 10 };
    let last = UtcTime::new(2026, 9, 10, 23, 59, 59)?;
    let after = UtcTime::new(2026, 9, 11, 0, 0, 0)?;
    for printed in [piv, twic] {
        assert_eq!(printed.name, "TEST");
        assert_eq!(printed.employee_affiliation, "");
        assert_eq!(printed.expiration, date);
        assert!(printed.check_expiration(b"20260910", last)?.passed());
        assert!(!printed.check_expiration(b"20260910", after)?.passed());
        assert!(!printed.check_expiration(b"20260911", last)?.passed());
    }
    println!(
        "Printed: {:04}-{:02}-{:02}, valid through 23:59:59 UTC",
        date.year, date.month, date.day
    );
    Ok(())
}
```

The program prints `Printed: 2026-09-10, valid through 23:59:59 UTC`.
The date check returns `Verdict::Fail` at the next midnight or when the
two dates disagree. A malformed date returns an error.

Anyone can construct two matching dates. Before relying on them, verify
the CHUID signature and the Security Object covering the printed data.
Keep the original bytes for those checks and use a trusted UTC clock.
See [card validation in Rust](/rust/piv-card-check/).

## Read a fingerprint template and two facial records

A biometric object can contain several layers. Start at the value of tag
`BC`, after the tag and length. The Common Biometric Exchange Formats
Framework (CBEFF) header tells you how long the record is and which
format it declares. Pass the complete value to both `Envelope::read` and
`Metadata::read`. Only the enclosed `record` goes to the fingerprint reader,
once you have checked its format and confirmed it is cleartext.

These synthetic bytes contain an 88-byte header and a 44-byte fingerprint
template. Together they form the 132 bytes covered by the signature. The
last two bytes stand in for a signature. Removing one breaks the length
check. The two facial records start directly at `FAC` and contain only
placeholder JPEG markers.

```rust
use tiny_crypto_rust::{
    piv::objects::{
        biometric::{FaceProfile, FaceRecord, FingerprintRecord},
        cbeff::{Envelope, Format, Metadata},
    },
    Error,
};

fn main() -> Result<(), Error> {
    let bc = b"\
        \x03\x0d\x00\x00\x00\x2c\x00\x02\x00\x1b\x02\x01\x14\x18\x02\x1d\
        \x0c\x1e\x00\x5a\x14\x18\x02\x1d\x0c\x1e\x00\x5a\x14\x18\x02\x1d\
        \x0c\x1e\x00\x5a\x00\x00\x08\x80\xfe\x54\x45\x53\x54\x00\x00\x00\
        \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
        \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
        \x00\x00\x00\x00\x00\x00\x00\x00\x46\x4d\x52\x00\x20\x32\x30\x00\
        \x00\x2c\x00\x01\x00\x02\x80\x01\x01\x00\x01\x00\x00\xc5\x00\xc5\
        \x02\x00\x02\x00\x64\x01\x40\x0a\x00\x14\x5a\x50\x00\x00\x07\x02\
        \x64\x00\x00\x00\x78\x78";
    let frontal = b"\
        \x46\x41\x43\x00\x30\x31\x30\x00\x00\x00\x00\x32\x00\x01\x00\x00\
        \x00\x24\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\
        \x00\x00\x01\x00\x01\xa5\x02\x58\x01\x02\x00\x00\x00\x00\xff\xd8\
        \xff\xd9";
    let basic = b"\
        \x46\x41\x43\x00\x30\x31\x30\x00\x00\x00\x00\x32\x00\x01\x00\x00\
        \x00\x24\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
        \x00\x00\x00\x00\x01\x12\x02\x58\x01\x02\x00\x00\x00\x00\xff\xd8\
        \xff\xd9";

    let envelope = Envelope::read(bc)?;
    assert_eq!(envelope.signed_content.len(), 132);
    assert_eq!(envelope.signature.len(), 2);
    assert!(matches!(Envelope::read(&bc[..bc.len() - 1]), Err(Error::Invalid)));

    let metadata = Metadata::read(bc)?;
    assert_eq!(metadata.creator, "TEST");
    assert_eq!(metadata.quality, -2);
    if metadata.encrypted || metadata.format.classify() != Format::FingerprintTemplate {
        return Err(Error::Invalid);
    }
    let template = FingerprintRecord::read(envelope.record)?;
    assert_eq!(template.view_count, 2);
    assert_eq!((template.width, template.height), (256, 256));

    let piv = FaceRecord::read(frontal, FaceProfile::Piv)?;
    let twic = FaceRecord::read(basic, FaceProfile::Twic)?;
    assert_eq!((piv.image_count(), twic.image_count()), (1, 1));
    let first = piv.image(0)?;
    let second = twic.image(0)?;
    assert_eq!((first.width, second.width), (421, 274));
    assert!(matches!(
        FaceRecord::read(basic, FaceProfile::Piv),
        Err(Error::Invalid)
    ));
    println!(
        "Biometric records: {} views, widths {} and {}",
        template.view_count, first.width, second.width
    );
    Ok(())
}
```

The program prints `Biometric records: 2 views, widths 421 and 274`.
The first image meets the PIV Full Frontal minimum width of 421 pixels.
The second uses the TWIC Basic format. Select the profile from the source
of the record. Retrying a failed PIV check under TWIC rules would accept
a record that fails the PIV requirements.

These checks establish the structure of the records. Signature verification
and biometric matching are separate tasks. Keep records, identifiers and
image bytes out of logs. The returned slices borrow your input, so keep it
alive until you finish reading them.

## Use the installed host library

In the [standalone Rust client](/rust/operations/), select both
application and profile with
`Catalog::new(PivApplication::Piv, CardProfile::Piv)` in `piv_objects`.
Call `find(tag)?` to distinguish an absent entry from a native error.
Use `entry.tag()` for its encoded bytes. The host CCC and Key History
readers take `wrapped: bool` as their second argument. Pass `true` for a
complete `53` object and `false` for its contents.

For Discovery and Printed Information, select `ObjectProfile::Piv` or
`ObjectProfile::Twic`. Pass `ContainerEncoding` to `PrintedInformation::read`
and call `printed.expiration.check_expiration(chuid_date, at)?` on the
returned date. The input must outlive the borrowed text and AID.

The host module `piv_objects::biometric` groups the CBEFF and record
readers. Use `metadata.format.classify()?` to propagate native errors and
pass `ObjectProfile` to `FaceRecord::read`. Each `image(index)` call
rechecks the record before returning a borrowed image.

Use `piv_objects::civ_content_signing_policy_oid()?` for the CIV policy
bytes and `OidProfile::Civ.identify_oid(&policy)?` for its role. An
unrecognized identifier gives `Ok(None)`. If the installed library lacks
the classifier, the call returns an error.

The host `piv_objects::certificate` module uses one `Profile` for both
`read` and `decode`. The host supplies the GZIP scratch space. Pass a
mutable `usize` for the remaining work and a writable byte slice for the
decoded output.

## Read from a live card

Build a link with your `Transport`, `LinkWorkspace`, command scratch and
a transmission budget. Select `piv-select` and `piv-get-data` or their
TWIC counterparts. Supply separate response storage for data that must
survive a later command.

A `CardError::Status` carries a response from the card. A transport error
can leave command delivery uncertain. Preserve that distinction before
deciding whether another exchange is safe. Dropping the link clears its
command scratch.
