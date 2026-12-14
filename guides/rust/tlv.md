<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Choose a `tiny_crypto_rust::tlv` encoding according to your protocol. `Iso7816` handles card objects. `Der` and `Ber` handle ASN.1 framing. A typed [DER reader](/rust/der/) can check the contents after framing.

## Write and read one card object

From the directory containing `tiny-crypto-c`, create a sibling application.

```sh
cargo new card-object
cd card-object
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Save the program as `src/main.rs` and run `cargo run`. A three-byte destination is too short for the encoded object. The retry produces `53 02 01 02`. The tag is `53`, the length is `02`, and `01 02` is the two-byte value. The encoder leaves the unused capacity untouched.

```rust
use tiny_crypto_rust::{
    tlv::{Iso7816, Limits},
    Error,
};

fn main() -> Result<(), Error> {
    let tag = &[0x53];
    let value = &[0x01, 0x02];
    let required = Iso7816::encoded_len(tag, value.len())?;
    assert_eq!(required, 4);
    let mut output = [0xa5; 8];
    assert_eq!(
        Iso7816::encode(tag, value, &mut output[..3]),
        Err(Error::Limit)
    );
    assert_eq!(output, [0xa5; 8]);

    let encoded = Iso7816::encode(tag, value, &mut output)?;
    assert_eq!(encoded, &[0x53, 0x02, 0x01, 0x02]);
    let limits = Limits {
        max_input: 8,
        max_value: 2,
        max_elements: 1,
        max_depth: 1,
    };
    let element = Iso7816::read(encoded, limits)?;
    assert_eq!(element.encoded(), encoded);
    assert_eq!(element.value(), value);
    assert_eq!(&output[required..], &[0xa5; 4]);
    Ok(())
}
```

For a smaller [application build](/rust-reference/#application-builds), select `tlv-encode-iso7816` and `tlv-read-iso7816`. Give the encoder the complete tag and the unframed value. For a constructed element, encode the children first and pass their concatenated bytes as the value. Send only the returned prefix.

## Choose a traversal

| Task | Reader | Lifetime or limit |
| --- | --- | --- |
| Inspect a prefix | `read_header` | Read the tag and length before allocating a destination. |
| Read a single definite-length object | `read` | The element borrows the input. Require its encoded length to match the full input if trailing siblings are forbidden. |
| Visit siblings | `cursor` | Check each returned element and propagate errors through the last sibling. |
| Traverse nested values | `read_tree` or a walk | Supply `Frames<N>` for nesting scratch. |
| Process chunks | Stream decoder | Event bytes are borrowed for one callback. Wait for `finish` before using the collected result. |

The profile and operation are selected independently. For example, choose `tlv-tree-ber` for nested BER or `tlv-cursor-iso7816-zero-ff` for padded card data. Indefinite BER lengths require tree, walk or stream support. The padded ISO profiles skip padding between root elements.

## Set limits and check failure

Set `Limits` independently for input bytes, value bytes, element count and depth. A zero limit allows zero units. Propagate `Error::Limit` when the selected budget is exhausted. An invalid tag can return `Error::Invalid` even with sufficient output capacity. Complete framing still leaves schema, signature and trust checks to the application.

## Run the framing tests

```sh
cargo test --locked -p tiny-crypto-rust --features full --test tlv
```
