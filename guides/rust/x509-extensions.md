<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read X.509 certificate extensions in Rust

Can a certificate authority (CA) issue a certificate directly to a
server if its path length limit is zero? Yes, as far as that limit is
concerned. The limit counts non-self-issued intermediate CA certificates
below this CA. The server certificate does not count toward it.
[RFC 5280 §4.2.1.9](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.9)
defines the rule.

The example below decodes seven kinds of extension using **separate
synthetic values**. You can inspect what a certificate says this way.
Use [certificate path validation](/rust/x509-path/) to decide whether
your application should trust it.

## Choose the right input bytes

Each extension has an identifier, an optional critical flag and an
OCTET STRING named `extnValue`. Pass the bytes **inside** that OCTET
STRING to the reader for this extension. Those bytes are themselves
[DER](/rust/der/).

For example, a subject key identifier might appear as
`04 05 04 03 AA BB CC`. The outer `04 05` introduces five bytes.
Pass those five bytes, `04 03 AA BB CC`, to `subject_key_identifier`.
It reads the inner OCTET STRING and returns the three identifier bytes
`AA BB CC` borrowed from your input.

## Enable the seven readers

From the directory containing your `tiny-crypto-c` checkout, create a
sibling project.

```sh
cargo new read-extensions
cd read-extensions
cargo add --path ../tiny-crypto-c/bindings/rust/safe
```

Save this file as `crypto.toml` beside `Cargo.toml`. Select just the
readers your application will call.

```toml
schema = 1
select = [
  "x509-extension-basic-constraints", "x509-extension-key-usage",
  "x509-extension-subject-key-id", "x509-extension-authority-key-id",
  "x509-extension-extended-key-usage", "x509-extension-policy-constraints",
  "x509-extension-name-constraints",
  "x509-name-distinguished-read", "x509-extension-iterate",
  "x509-extension-policies", "x509-extension-policy-qualifiers",
  "x509-extension-policy-mappings", "x509-name-general-read",
  "x509-name-general-contents-read", "x509-name-subtree-read",
]
```

## Compare an explicit zero with an absent field

Save the program in `src/main.rs`. The first two inputs show why
`path_length` is an `Option`. The CA explicitly sets `Some(0)`.
The end-entity certificate omits the limit and gets `None`. A third
input supplies a limit without setting the CA flag, which the reader
rejects.

```rust
use tiny_crypto_rust::{
    tlv::Limits,
    x509::extension::{self, KeyPurpose, OidWorkspace},
    Error,
};

fn main() -> Result<(), Error> {
    let limits = Limits {
        max_input: 64,
        max_value: 64,
        max_elements: 16,
        max_depth: 8,
    };

    let ca = extension::basic_constraints(&[0x30, 6, 1, 1, 0xff, 2, 1, 0], limits)?;
    assert!(ca.ca);
    assert_eq!(ca.path_length, Some(0));
    let leaf = extension::basic_constraints(&[0x30, 0], limits)?;
    assert!(!leaf.ca);
    assert_eq!(leaf.path_length, None);
    assert_eq!(
        extension::basic_constraints(&[0x30, 3, 2, 1, 0], limits),
        Err(Error::Invalid)
    );

    let usage = extension::key_usage(&[3, 2, 1, 6], limits)?;
    assert!(usage.contains(KeyPurpose::CertificateSigning));
    assert!(usage.contains(KeyPurpose::CrlSigning));
    assert_eq!(usage.bits(), 96);

    let subject = extension::subject_key_identifier(&[4, 3, 0xaa, 0xbb, 0xcc], limits)?;
    let authority = extension::authority_key_identifier(
        &[0x30, 5, 0x80, 3, 0xaa, 0xbb, 0xcc], limits,
    )?;
    assert_eq!(subject, &[0xaa, 0xbb, 0xcc]);
    assert_eq!(authority.key_identifier, Some(subject));
    assert_eq!(authority.certificate, None);

    let encoded = [
        0x30, 0x0f, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1, 6, 3, 0x2a, 3, 4,
    ];
    let mut slots = OidWorkspace::<2>::new();
    let purposes = extension::extended_key_usage(&encoded, limits, &mut slots)?;
    let mut identifiers = purposes.iter();
    assert_eq!(identifiers.next().transpose()?, Some(&encoded[4..12]));
    assert_eq!(identifiers.next().transpose()?, Some(&encoded[14..]));
    assert!(identifiers.next().is_none());

    let subtrees = b"\x30\x0f\xa0\x0d\x30\x0b\x82\x09.test.org";
    let names = extension::name_constraints(subtrees, limits)?;
    assert_eq!(names.permitted, Some(&subtrees[4..]));
    assert_eq!(names.excluded, None);

    let policy = extension::policy_constraints(&[0x30, 3, 0x80, 1, 0], limits)?;
    assert_eq!(policy.require_explicit_policy, Some(0));
    assert_eq!(policy.inhibit_policy_mapping, None);
    println!(
        "CA path {}, usage {}, {} purposes",
        ca.path_length.ok_or(Error::Invalid)?, usage.bits(), purposes.iter().len()
    );
    Ok(())
}
```

Run the example from the project directory.

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run
```

The program prints `CA path 0, usage 96, 2 purposes`.

## Interpret the results

**Key usage.** `contains` checks an individual signing permission.
`bits()` returns the library's numeric mask. Certificate signing contributes
32 and signing certificate revocation lists contributes 64. Their sum
is 96. The DER bit string uses a different bit order, so comparing
the last input byte directly with 96 would fail.

**Issuer selection.** Compare the authority key identifier of the
certificate under examination with the subject key identifier of a
possible issuer. A match gives you a candidate. You still need to
check its signature and certification path. An authority can also be
identified by issuer names and a serial number in `authority.certificate`.

**Extended key usage.** The first object identifier (OID) designates
TLS server authentication. The second, `1.2.3.4`, is an unfamiliar
purpose that the reader preserves. The iterator yields the OID contents
in order. It borrows the workspace and the returned bytes borrow the
input. Try changing `OidWorkspace::<2>` to `OidWorkspace::<1>`. The
reader returns `Error::Limit` because both purposes must fit.

**Name and policy constraints.** The permitted list includes a DNS
subtree for `.test.org`. Its slice still contains the subtree's DER
structure. A path validator applies the restriction to certificate names.
For policy constraints, `Some(0)` calls for explicit policy immediately.
`None` means this extension supplied no counter for policy mapping.

## Read a name, a critical extension and policy lists

The previous program started inside an extension. This one starts one
level earlier, with the list of extensions. It also reads a common name,
a DNS name and the policy fields from separate synthetic examples.

When moving between readers, check which bytes the first reader returns.
For instance, an attribute's value retains its tag and length. The common
name A appears as `0C 01 41`, where `0C` means UTF8String and `01` is the
length. An extension's value has already shed its outer OCTET STRING, so
you can pass it directly to `basic_constraints`.

| Starting bytes | Reader |
| --- | --- |
| Complete Name sequence | `DistinguishedName::new` returns relative distinguished names (RDNs). Use `rdn.attributes` for the fields inside each SET. |
| Complete GeneralNames sequence | `GeneralNames::new` reads the sequence header and all its names. |
| GeneralNames fields without that header | `GeneralNames::from_contents` starts at the first name. |
| One permitted or excluded list from `name_constraints` | `GeneralSubtrees::from_contents` reads the individual subtree sequences. |

Replace `src/main.rs` with this program and run the same Cargo command.
Each valid list here has exactly one entry. The `only` helper checks for
an error on the next read before returning the first entry. For lists
of arbitrary length, use `collect::<Result<Vec<_>, Error>>()?` to
propagate errors from any position.

```rust
use tiny_crypto_rust::{
    tlv::{Frames, Limits},
    x509::{
        extension::{
            basic_constraints, Extensions, OidWorkspace, Policies,
            PolicyMappings, PolicyQualifiers,
        },
        name::{DistinguishedName, GeneralNameKind, GeneralNames, GeneralSubtrees},
    },
    Error,
};

fn only<T>(mut items: impl Iterator<Item = Result<T, Error>>) -> Result<T, Error> {
    let first = items.next().transpose()?.ok_or(Error::Invalid)?;
    if items.next().transpose()?.is_some() {
        return Err(Error::Invalid);
    }
    Ok(first)
}

fn main() -> Result<(), Error> {
    let limits = Limits {
        max_input: 64,
        max_value: 64,
        max_elements: 16,
        max_depth: 8,
    };

    let name = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";
    let rdn = only(DistinguishedName::new(name, limits)?)?;
    assert_eq!(rdn.contents(), &name[4..]);
    let cn = only(rdn.attributes(limits)?)?;
    assert_eq!(cn.oid, &[0x55, 4, 3]);
    assert_eq!(cn.value, b"\x0c\x01A");

    let encoded = [
        0x30, 0x11, 0x30, 0x0f, 6, 3, 0x55, 0x1d, 0x13,
        1, 1, 0xff, 4, 5, 0x30, 3, 1, 1, 0xff,
    ];
    let extension = only(Extensions::new(Some(&encoded), limits)?)?;
    assert_eq!(extension.oid, &[0x55, 0x1d, 0x13]);
    assert!(extension.critical);
    assert!(basic_constraints(extension.value, limits)?.ca);

    let policy_list = [
        0x30, 0x0f, 0x30, 0x0d, 6, 2, 0x2a, 3,
        0x30, 7, 0x30, 5, 6, 1, 0x2a, 5, 0,
    ];
    let mut slots = OidWorkspace::<2>::new();
    let policy = only(Policies::new(&policy_list, limits, &mut slots)?)?;
    assert_eq!(policy.oid, &[0x2a, 3]);
    let qualifier = only(PolicyQualifiers::new(policy.qualifiers, limits)?)?;
    assert_eq!(qualifier.oid, &[0x2a]);
    assert_eq!(qualifier.value, &[5, 0]);

    let mappings = [0x30, 10, 0x30, 8, 6, 2, 0x2a, 3, 6, 2, 0x2a, 4];
    let mapping = only(PolicyMappings::new(&mappings, limits)?)?;
    assert_eq!(mapping.issuer_policy, policy.oid);
    assert_eq!(mapping.subject_policy, &[0x2a, 4]);

    let duplicate = [0x30, 12, 0x30, 4, 6, 2, 42, 3, 0x30, 4, 6, 2, 42, 3];
    let mut repeated = Policies::new(&duplicate, limits, &mut slots)?;
    assert_eq!(repeated.next().transpose()?.ok_or(Error::Invalid)?.oid, policy.oid);
    assert_eq!(repeated.next(), Some(Err(Error::Invalid)));

    let mut frames = Frames::<8>::new();
    let names = b"\x30\x08\x82\x06a.test";
    let dns = only(GeneralNames::new(names, limits, &mut frames)?)?;
    assert_eq!(dns.value.kind, GeneralNameKind::DnsName);
    assert_eq!(dns.value.contents, b"a.test");
    let bare = only(GeneralNames::from_contents(&names[2..], limits, &mut frames)?)?;
    assert_eq!(bare, dns);

    let permitted = b"\x30\x0b\x82\x09.test.org";
    let subtree = only(GeneralSubtrees::from_contents(permitted, limits, &mut frames)?)?;
    assert_eq!(subtree.value.base.kind, GeneralNameKind::DnsName);
    assert_eq!(subtree.value.base.contents, b".test.org");
    assert_eq!(subtree.value.minimum, 0);
    assert_eq!(subtree.value.maximum, None);

    println!("CN A, critical CA, 1 policy, DNS a.test");
    Ok(())
}
```

The qualifier value `05 00` is DER NULL. Its tag is part of the value.
The mapping relates the issuer's policy `1.2.3` to the subject's policy
`1.2.4`. The duplicate example repeats `1.2.3`. The first read succeeds
and the second fails. Discard the first result too. A parser that stops
after the first match would miss the duplicate.

The example uses `&names[2..]` because this particular sequence has a
two-byte header. In an application, use the contents supplied by the
enclosing reader. A longer sequence can have a longer header. The DNS
name and permitted subtree here are separate fixtures. Parsing them
does not decide whether a name falls inside a permitted subtree.

## Use the installed host library

The [standalone Rust client](/rust/operations/) provides the same seven
reader names in `x509_extensions`. Supply `ParseLimits` with the four
bounds above and `work: 0`. The host version of `extended_key_usage`
takes the input and limits, allocates temporary storage within those
bounds and returns a `Vec<&[u8]>` of borrowed OID contents.


For the second program the host provides `rdns`, `attributes`,
`extensions`, `policies`, `policy_qualifiers`, `policy_mappings`,
`general_names`, `general_names_contents` and `general_subtrees`.
Each call checks the complete list before returning a vector of entries
that borrow the input. Pass `None` for absent extensions or qualifiers.
