<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use RFC 5869 HKDF to derive a key of a chosen length from input keying material. The Rust API offers a combined derivation, separate extraction and expansion, and multipart input. Choose the digest specified by your protocol.

## Select features

Combine `hkdf-`, the digest (`sha1`, `sha224`, `sha256`, `sha384` or `sha512`), and the operation (`derive`, `extract` or `expand`). For one key, `hkdf-sha256-derive` is sufficient. The example uses all three operations to compare their results.

From the directory containing your `tiny-crypto-c` checkout, create a sibling project.

```sh
cargo new derive-keys
cd derive-keys
cargo add --path ../tiny-crypto-c/bindings/rust/safe   --features hkdf-sha256-derive,hkdf-sha256-extract,hkdf-sha256-expand
```

## Run the RFC 5869 example

Save this program as `src/main.rs` and run `cargo run`. It checks the 42-byte output from appendix A.1 using a single slice and two borrowed input parts. A separate extraction and expansion must produce the same result.

```rust
use tiny_crypto_rust::{
    kdf::hkdf::{InputPart, Sha256},
    Error,
};

fn main() -> Result<(), Error> {
    let ikm = [0x0b; 22];
    let salt = core::array::from_fn::<_, 13, _>(|i| i as u8);
    let info = core::array::from_fn::<_, 10, _>(|i| 0xf0 + i as u8);
    let expected = [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43,
        0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90,
        0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4,
        0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
        0x58, 0x65,
    ];
    let mut output = [0u8; 42];
    Sha256::derive_into(&salt, &ikm, &info, &mut output)?;
    assert_eq!(output, expected);

    let parts = [InputPart::new(&ikm[..11]), InputPart::new(&ikm[11..])];
    let mut split = [0u8; 42];
    Sha256::derive_parts_into(&salt, &parts, &info, &mut split)?;
    assert_eq!(split, expected);

    let prk = Sha256::extract(&salt, &ikm)?;
    let mut expanded = [0u8; 42];
    Sha256::expand_into(prk.as_bytes(), &info, &mut expanded)?;
    assert_eq!(expanded, expected);
    assert_eq!(
        Sha256::expand_into(&[0; 31], &info, &mut expanded),
        Err(Error::Argument)
    );
    assert_eq!(expanded, expected);
    Ok(())
}
```

## Choose inputs and outputs

Extraction produces a pseudorandom key (PRK). Expansion uses that PRK and the context bytes in `info` to produce the requested key. An empty salt selects the RFC's all-zero salt. For a single 32-byte session key, pass a `[0u8; 32]` destination and the protocol's context as `info`. For separate keys, extract once and call `expand_into` with a distinct label and context for each purpose.

`InputPart` borrows a slice. The library reads the parts in order as a concatenation. For SP 800-56C revision 2 hybrid input `Z || T`, provide `Z` and `T` separately and pass the protocol's encoded `FixedInfo` as `info`. The application controls this encoding.

## Limits and secret lifetimes

The mutable destination sets the result length. The accepted range is 1 through `255 * HashLen` bytes. For SHA-256, `Sha256::MAX_OUTPUT_BYTES` is 8160 and `Sha256::PRK_BYTES` is 32. An out-of-range output length returns `Error::Limit`. A short pseudorandom key returns `Error::Argument`. These checks leave the destination unchanged. Propagate failures before using its contents.

The `Prk` returned by `extract` wipes its own bytes on drop. The caller owns and clears the original secret and derived key buffers. Borrow separate storage for inputs and output.

## Check the binding

Run the SHA-256 derivation tests and the 255-block boundary case from the repository root.

```sh
cargo test --locked -p tiny-crypto-rust   --features hkdf-sha256-derive,hkdf-sha256-extract,hkdf-sha256-expand   --test known_answers hkdf
```
