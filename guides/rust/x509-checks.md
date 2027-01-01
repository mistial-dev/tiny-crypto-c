<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check X.509 names and validity dates in Rust

Suppose an issuer permits DNS names under `test.org`. The names
`test.org` and `www.test.org` pass that rule. The name `nottest.org` fails
because a match starts at a label boundary. What happens if the
certificate contains **no DNS name**? The rule passes. It only restricts
names of that type.

Try that last case with the synthetic NEXGEN card certificate in the
repository. Its subject has the common name (CN) `Synthetic NEXGEN card`.
A second rule excludes that directory name, so the same certificate fails.

## Set up the example

Start in the directory containing your `tiny-crypto-c` checkout. The program
reads the public test certificate from that checkout at compile time.

```sh
cargo new check-names
cd check-names
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

## Compare the names and check the last valid second

A directory name is an ordered sequence of groups of attributes. In the
first comparison, `CN=A` and `CN=a` compare equal. Adding a second group,
`CN=B`, makes a longer name that still lies under the first one. Use
`within` to check this prefix in encoded order.

For DNS names, `from_contents` reads the items inside a list. Here each
fixture contains one item, so `only` rejects empty lists and extra items.
The two string buffers and the attribute flags in `NameWorkspace` support
directory comparisons. The DNS-only calls can take `None` for that scratch
space. The name checks share one work budget.

Replace `src/main.rs` with the following program.

```rust
use std::cmp::Ordering;
use tiny_crypto_rust::{
    tlv::{Frames, Limits},
    x509::{
        extension::name_constraints,
        name::{self, GeneralNames, GeneralSubtrees, NameWorkspace},
        read_certificate, CertificateWorkspace, UtcTime,
    },
    Error, WorkBudget,
};

fn only<T>(mut items: impl Iterator<Item = Result<T, Error>>) -> Result<T, Error> {
    let item = items.next().transpose()?.ok_or(Error::Invalid)?;
    if items.next().transpose()?.is_some() {
        return Err(Error::Invalid);
    }
    Ok(item)
}

fn main() -> Result<(), Error> {
    let limits = Limits {
        max_input: 4096,
        max_value: 4096,
        max_elements: 512,
        max_depth: 24,
    };
    let mut work = WorkBudget::new(200_000);
    let mut frames = Frames::<24>::new();
    let mut left = [0; 256];
    let mut right = [0; 256];
    let mut matched = [0; 32];
    let mut names = NameWorkspace::new(&mut left, &mut right, &mut matched)?;

    let upper = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";
    let lower = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01a";
    let longer = b"\x30\x18\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A\
                  \x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01B";
    assert!(name::equal(upper, lower, limits, &mut names, &mut work)?.passed());
    assert!(name::within(longer, upper, limits, &mut names, &mut work)?.passed());

    let host = only(GeneralNames::from_contents(
        b"\x82\x0cwww.test.org", limits, &mut frames,
    )?)?.value;
    let outside = only(GeneralNames::from_contents(
        b"\x82\x0bnottest.org", limits, &mut frames,
    )?)?.value;
    let subtree = only(GeneralSubtrees::from_contents(
        b"\x30\x0a\x82\x08test.org", limits, &mut frames,
    )?)?.value;
    assert!(name::general_within(host, subtree, limits, None, &mut work)?.passed());
    assert!(!name::general_within(outside, subtree, limits, None, &mut work)?.passed());

    let permit = name_constraints(
        b"\x30\x0e\xa0\x0c\x30\x0a\x82\x08test.org", limits,
    )?.into();
    assert!(name::check_constraints(
        host, permit, limits, &mut frames, None, &mut work,
    )?.passed());

    let der = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tiny-crypto-c/tests/vectors/twic/synthetic/nexgen/card.der"
    ));
    let mut storage = CertificateWorkspace::<24, 32>::new();
    let certificate = read_certificate(der, limits, &mut storage)?;
    assert!(name::check_certificate_names(
        &certificate, permit, limits, &mut frames, &mut names, &mut work,
    )?.passed());
    let exclude = name_constraints(
        b"\x30\x28\xa1\x26\x30\x24\xa4\x22\x30\x20\x31\x1e\x30\x1c\
          \x06\x03\x55\x04\x03\x0c\x15Synthetic NEXGEN card", limits,
    )?.into();
    assert!(!name::check_certificate_names(
        &certificate, exclude, limits, &mut frames, &mut names, &mut work,
    )?.passed());

    let last = UtcTime::new(2028, 1, 1, 0, 0, 0)?;
    let after = UtcTime::new(2028, 1, 1, 0, 0, 1)?;
    assert_eq!(last.cmp(&after), Ordering::Less);
    assert!(certificate.valid_at(last)?.passed());
    assert!(!certificate.valid_at(after)?.passed());
    let seconds = last.to_unix_seconds();
    assert_eq!(seconds, 1_830_297_600);
    println!("CN match, DNS permitted, valid through {seconds}");
    Ok(())
}
```

Run `cargo run --quiet`. Expect one line.

```text
CN match, DNS permitted, valid through 1830297600
```

## Interpret the result

The certificate covers midnight UTC on 1 January 2024 through midnight
UTC on 1 January 2028. Both endpoints count under
[RFC 5280 §4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5).
The example prints the last valid second as a Unix timestamp.

In application code, pass a trusted UTC time. These checks return a
`Verdict`. Call `passed()`, handle `false` as a failed check and propagate errors such as malformed input or exhausted
work. A passing DNS constraint still leaves you to verify the identity
you expected. See [X.509 in Rust](/rust/x509/) and
[certificate path validation](/rust/x509-path/) for trust decisions.
