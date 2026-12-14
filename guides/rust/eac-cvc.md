<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read an EAC card-verifiable certificate in Rust

A terminal presents a card-verifiable certificate (CVC) during Extended
Access Control (EAC). To find out what the terminal claims, read its holder
reference, role and permissions. To find the key you need to check that
claim, look up the issuer reference in your certificate chain.

This example uses a 102-byte synthetic certificate. It identifies
`DE00001` as the issuer and `DE00002` as the terminal. You will locate
the signed bytes, compare the signature length with an RSA key and read
one extension. The example runs offline.

## Read the certificate and its extension

From the directory containing the `tiny-crypto-c` checkout, create a
sibling project. The `full` feature includes the certificate, public key,
extension and encoding checks.

```sh
cargo new eac-example
cd eac-example
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Save the program in `src/main.rs` and run `cargo run`. The reader limits
both the input and each value to 256 bytes. It allows 64 elements and
eight levels of nesting. `Frames` supplies the scratch space for those
levels. The parsed fields borrow the input bytes, so you can reuse the
frames for another certificate.

```rust
use tiny_crypto_rust::{
    eac_cvc::{check_encoding, Certificate, Date, Extensions, PublicKey, Role},
    tlv::{Frames, Limits},
    Error,
};

fn main() -> Result<(), Error> {
    let input = b"\
        \x7f\x21\x63\x7f\x4e\x5b\x5f\x29\x01\x00\x42\x07\x44\x45\x30\x30\
        \x30\x30\x31\x7f\x49\x13\x06\x0a\x04\x00\x7f\x00\x07\x02\x02\x02\
        \x01\x01\x81\x02\x0c\xa1\x82\x01\x11\x5f\x20\x07\x44\x45\x30\x30\
        \x30\x30\x32\x7f\x4c\x0e\x06\x09\x04\x00\x7f\x00\x07\x03\x01\x02\
        \x01\x53\x01\x00\x5f\x25\x06\x02\x04\x00\x02\x02\x09\x5f\x24\x06\
        \x02\x09\x00\x01\x00\x01\x65\x09\x73\x07\x06\x02\x2a\x03\x80\x01\
        \x2a\x5f\x37\x02\x78\x78";
    let limits = Limits {
        max_input: 256,
        max_value: 256,
        max_elements: 64,
        max_depth: 8,
    };
    let mut frames = Frames::<8>::new();
    let cert = Certificate::read(input, limits, &mut frames)?;
    assert_eq!(cert.issuer, b"DE00001");
    assert_eq!(cert.holder, b"DE00002");
    assert_eq!(cert.role, Role::Terminal);
    assert_eq!(cert.effective, Date { year: 2024, month: 2, day: 29 });
    assert_eq!(cert.expiration, Date { year: 2029, month: 1, day: 1 });
    assert_eq!(cert.signed_data.len(), 94);
    assert_eq!(cert.signature.len(), 2);

    // The fixture reuses the same toy key for the terminal and issuer.
    let issuer = PublicKey::read(&input[19..41], limits)?;
    check_encoding(&cert.public_key, cert.signature, &issuer, None)?;
    assert_eq!(
        check_encoding(&cert.public_key, &cert.signature[..1], &issuer, None),
        Err(Error::Invalid)
    );

    let mut extensions = Extensions::new(cert.extension_template, limits)?;
    let item = extensions.next().transpose()?.ok_or(Error::Invalid)?;
    assert_eq!(item.oid, &[0x2a, 0x03]);
    assert_eq!(item.fields, &[0x80, 0x01, 0x2a]);
    assert!(extensions.next().is_none());

    let tight = Limits { max_elements: 2, ..limits };
    let mut limited = Extensions::new(cert.extension_template, tight)?;
    assert_eq!(limited.next(), Some(Err(Error::Limit)));
    assert!(matches!(
        Certificate::read(&input[..input.len() - 1], limits, &mut frames),
        Err(Error::Invalid)
    ));

    let holder = core::str::from_utf8(cert.holder).map_err(|_| Error::Invalid)?;
    println!("EAC: {holder}, {} signed bytes, 1 extension", cert.signed_data.len());
    Ok(())
}
```

You should see `EAC: DE00002, 94 signed bytes, 1 extension`.

## Distinguish truncation from an exhausted budget

The [tag and length](/rust/tlv/) at the start of the certificate promise
99 more bytes. Truncating the input leaves only 98, so `Certificate::read`
returns `Error::Invalid`. The complete extension needs three elements
for its template, object identifier and field. With a budget of two,
`Extensions::new` opens the outer container but `next()` returns
`Error::Limit` when it reaches the field.

In `item.fields`, `80` is the field tag, `01` is the length and `2a` is
the one-byte value. Interpret those bytes according to the extension's
object identifier. The iterator preserves the original field encoding.

## Check what the signature covers

The 94 bytes in `signed_data` include the certificate body tag `7F 4E`
and its length. Keep that exact slice for verification. The issuer key in
this exercise has a two-byte RSA modulus, so `check_encoding` accepts the
two placeholder bytes and rejects a one-byte signature. Any two bytes
would pass this width check.

Use the issuer's independently validated key for [signature verification](/rust/rsa/).
The toy key and dummy signature here serve only to exercise the parser.
Check the chain, validity dates and allowed permissions before acting on
the terminal's request.

For an elliptic-curve subject that omits its domain parameters, pass the
resolved `EcDomain` as the last argument to `check_encoding`. The prime
determines the width of the subject's point. The issuer's group order
determines the width of each ECDSA signature component.

## Use the installed host library

The [standalone Rust client](/rust/operations/) exposes the same fields
in `eac_cvc`. Pass `ParseLimits` to `Certificate::read` and `PublicKey::read`.
The host supplies the frames internally. For this RSA example, call
`cert.check_encoding(&issuer, None)?`. For a subject that inherits its EC domain,
supply the inherited prime. The host function `extensions` validates the
whole template before returning a vector of borrowed extension views.
