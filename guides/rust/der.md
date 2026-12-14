<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

## Inspect the two results in Rust

The Rust reader borrows the input slice, so keep the array in scope while
you use the result. If the array holds several fields, use a
[TLV cursor](/rust/tlv/) to find the boundaries of the one you want.

From the directory containing `tiny-crypto-c`, create a sibling application.
The `full` feature enables all three examples. If you only need the first
reader, select `der-algorithm-identifier` in your
[application manifest](/rust-reference/#application-builds).

```sh
cargo new check-der
cd check-der
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Save each program in turn as `src/main.rs` and run `cargo run`. The first
reads the SHA-256 OID `2.16.840.1.101.3.4.2.1` with absent parameters
and with an explicit NULL. It also checks for trailing bytes and a
truncated value.

```rust
use tiny_crypto_rust::{der, Error};

fn main() -> Result<(), Error> {
    let encoded = [
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
        0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    let algorithm = der::algorithm_identifier(&encoded)?;
    assert_eq!(algorithm.oid, &encoded[4..]);
    assert_eq!(algorithm.parameters, None);

    let mut with_null = [0u8; 15];
    with_null[..13].copy_from_slice(&encoded);
    with_null[13..].copy_from_slice(&[0x05, 0]);
    assert_eq!(der::algorithm_identifier(&with_null), Err(Error::Invalid));
    with_null[1] = 0x0d;
    let explicit = der::algorithm_identifier(&with_null)?;
    assert_eq!(explicit.oid, algorithm.oid);
    assert_eq!(explicit.parameters, Some(&[0x05, 0][..]));
    assert_eq!(der::algorithm_identifier(&encoded[..12]), Err(Error::Invalid));
    println!("SHA-256, absent and NULL, truncation rejected");
    Ok(())
}
```

Expect `SHA-256, absent and NULL, truncation rejected`.

Appending `05 00` to `with_null` leaves the old length in place. The
reader sees two bytes after the end of the sequence and returns
`Error::Invalid`. Once you change the length to `0x0d`, the same reader
returns `Some(&[0x05, 0x00][..])` for the parameters. The first row gave
you `None`.

## Read 128 and see why the leading zero matters

The sequence `30 04 02 02 00 80` holds one INTEGER. The sequence reader
returns the four bytes `02 02 00 80`. The integer reader then gives you
the two contents bytes `00 80`. The first byte keeps the sign positive.
Without it, the high bit of `80` marks the value as negative.

Use `integer` when the sign matters. Use `positive_integer` for a positive
magnitude such as an ECDSA signature component. It removes the sign byte.
For a nonnegative number that must fit in a `u32`, use `uint32`. It
rejects negative values and reports `Error::Limit` on overflow.

```rust
use tiny_crypto_rust::{der, Error};

fn main() -> Result<(), Error> {
    let child = der::sequence(b"\x30\x04\x02\x02\x00\x80")?;
    let signed = der::integer(child)?;
    assert!(!signed.is_negative());
    let contents = signed.twos_complement();
    assert_eq!(contents, &[0x00, 0x80]);
    der::validate_integer_contents(contents)?;
    assert_eq!(der::positive_integer(child)?, &[0x80]);
    let number = der::uint32(child)?;
    assert_eq!(number, 128);
    assert_eq!(der::uint32_contents(contents)?, number);

    let negative = b"\x02\x01\x80";
    assert!(der::integer(negative)?.is_negative());
    assert_eq!(der::uint32(negative), Err(Error::Invalid));

    let member = der::set(b"\x31\x03\x01\x01\xff")?;
    let flag = der::boolean(member)?;
    assert!(flag);
    let arcs = der::oid(b"\x06\x03\x2a\x03\x04")?;
    der::validate_oid_contents(arcs)?;
    assert_eq!(arcs, &[0x2a, 3, 4]);
    der::null(b"\x05\x00")?;

    let bits = der::bit_string(b"\x03\x02\x03\xa0")?;
    assert_eq!(bits.bytes(), &[0xa0]);
    let count = bits.bytes().len() * 8 - usize::from(bits.unused_bits());
    assert_eq!(count, 5);
    let signature = der::ecdsa_signature(b"\x30\x07\x02\x02\x00\x80\x02\x01\x03")?;
    assert_eq!(signature.r, &[128]);
    assert_eq!(signature.s, &[3]);
    println!(
        "{number}, {flag}, 1.2.3.4, {count} bits, r={} s={}",
        signature.r[0], signature.s[0]
    );
    Ok(())
}
```

Expect `128, true, 1.2.3.4, 5 bits, r=128 s=3`.

The OID reader returns the encoded arcs. Here `2a` is decimal 42,
which packs the first two arcs as `40 × 1 + 2`. The next two bytes
supply arcs 3 and 4. The BIT STRING has three unused low bits in its
last byte, so only the first five bits of `a0` count.

A function ending in `_contents` takes the bytes inside a field. This is
useful when an IMPLICIT tag replaces the usual tag. Check the enclosing
tag and length before passing its contents to the reader. A successful
signature parse gives you `r` and `s`. Use the [EC verifier](/rust/ec/)
to check the signature against a public key.

## Compare the public fields in two RSA containers

A SubjectPublicKeyInfo (SPKI) stores the RSA public key in a BIT STRING.
A PKCS #8 PrivateKeyInfo stores the private key in an OCTET STRING.
Both carry an algorithm identifier. Check the `rsaEncryption` OID
(`1.2.840.113549.1.1.1`) in each before interpreting its payload as
a PKCS #1 structure.

The toy modulus here is only 3233. These small numbers let you check
the fields by hand. Use them only for parsing practice.

```rust
use tiny_crypto_rust::{der, Error};

fn main() -> Result<(), Error> {
    let spki = b"\x30\x1b\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\
                 \x05\x00\x03\x0a\x00\x30\x07\x02\x02\x0c\xa1\x02\x01\x11";
    let pkcs8 = b"\x30\x33\x02\x01\x00\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\
                  \x01\x01\x01\x05\x00\x04\x1f\x30\x1d\x02\x01\x00\x02\x02\x0c\
                  \xa1\x02\x01\x11\x02\x02\x0a\xc1\x02\x01\x3d\x02\x01\x35\
                  \x02\x01\x35\x02\x01\x31\x02\x01\x26";
    let rsa_encryption = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    let public_info = der::subject_public_key(spki)?;
    let private_info = der::private_key_info(pkcs8)?;
    for algorithm in [public_info.algorithm, private_info.algorithm] {
        if algorithm.oid != rsa_encryption {
            return Err(Error::Invalid);
        }
        der::null(algorithm.parameters.ok_or(Error::Invalid)?)?;
    }

    // Byte 19 counts the unused bits in this particular SPKI.
    let mut unaligned = *spki;
    unaligned[19] = 1;
    unaligned[28] &= 0xfe;
    assert_eq!(der::subject_public_key(&unaligned), Err(Error::Invalid));

    let public = der::rsa_public_key(public_info.key)?;
    let private = der::rsa_private_key(private_info.key)?;
    assert_eq!(public.modulus, private.modulus);
    assert_eq!(public.exponent, private.public_exponent);
    assert_eq!(public.modulus, &3233u16.to_be_bytes());
    assert_eq!(public.exponent, &[17]);
    println!("Matching public fields, n=3233 e=17");
    Ok(())
}
```

Expect `Matching public fields, n=3233 e=17`.

The SPKI reader requires whole bytes. Changing the unused-bit count to
one makes the reader reject the key even after you clear the last bit
as DER requires. The offsets in that check belong to this fixture.

The two public fields agree. Validating the private key mathematics and
deciding whether to trust the public key are separate steps. With a real
private key, keep the input out of logs and clear its storage after the
last borrowed slice goes out of scope. See [RSA verification](/rust/rsa/) for a complete
signature check.

## Run the reader tests

```sh
cargo test --locked -p tiny-crypto-rust --features full --test der
```
