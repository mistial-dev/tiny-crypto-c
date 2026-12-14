<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `tiny_crypto_rust::der` for typed ASN.1 values. Each reader takes exactly one encoded value. Use the [TLV cursor](/rust/tlv/) first when several fields share an input buffer. The DER reader borrows the supplied bytes and needs no parsing arena.

## Read a SHA-256 AlgorithmIdentifier

From the directory containing `tiny-crypto-c`, create a sibling application. The example uses `full`. To expose only this reader, select `der-algorithm-identifier` in your [application manifest](/rust-reference/#application-builds).

```sh
cargo new check-der
cd check-der
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Save the program as `src/main.rs` and run `cargo run`. It reads the SHA-256 OID `2.16.840.1.101.3.4.2.1` with absent parameters and with an explicit NULL, then rejects a truncated value and trailing data.

```rust
use tiny_crypto_rust::{der::algorithm_identifier, Error};

fn main() -> Result<(), Error> {
    let encoded = [
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
        0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    let algorithm = algorithm_identifier(&encoded)?;
    assert_eq!(algorithm.oid, &encoded[4..]);
    assert_eq!(algorithm.parameters, None);

    let mut with_null = [0u8; 15];
    with_null[..13].copy_from_slice(&encoded);
    with_null[13..].copy_from_slice(&[0x05, 0]);
    assert_eq!(algorithm_identifier(&with_null), Err(Error::Invalid));
    with_null[1] = 0x0d;
    let explicit = algorithm_identifier(&with_null)?;
    assert_eq!(explicit.oid, algorithm.oid);
    assert_eq!(explicit.parameters, Some(&[0x05, 0][..]));
    assert_eq!(algorithm_identifier(&encoded[..12]), Err(Error::Invalid));
    Ok(())
}
```

The first two added bytes initially lie outside the SEQUENCE. Increasing the length from `0b` to `0d` brings them inside it. `oid` contains only the OID contents. `parameters` includes its own tag and length when present. Apply the parameter rules for the specific algorithm and preserve the original encoding for signature checks.

## Choose the value reader

| Input | Rust reader | Returned value |
| --- | --- | --- |
| Signed integer or positive magnitude | `integer`, `positive_integer` | Two's-complement bytes with sign information, or magnitude without the sign octet |
| Unsigned integer | `uint32` | A `u32` or `Error::Limit` when the value is too large |
| BIT STRING or OBJECT IDENTIFIER | `bit_string`, `oid` | Borrowed payload with unused-bit count, or encoded OID arcs |
| SEQUENCE or SET | `sequence`, `set` | Borrowed contents. Apply the schema to the children separately. |
| SubjectPublicKeyInfo | `subject_public_key` | Algorithm identifier and aligned public key bytes |
| PKCS #1 or PKCS #8 | `rsa_public_key`, `rsa_private_key`, `private_key_info` | Borrowed components or key container fields |
| ECDSA signature | `ecdsa_signature` | The two integer magnitudes |

For an IMPLICIT tag, validate its context and length first and choose the corresponding `-contents` capability. A truncated input, a wrong tag or leftover bytes returns `Error::Invalid`. Keep private-key storage under your control until the last borrow ends, then clear it. Verify imported key mathematics and usage restrictions before use.

## Run the reader tests

```sh
cargo test --locked -p tiny-crypto-rust --features full --test der
```
