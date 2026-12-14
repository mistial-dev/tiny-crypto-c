<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use the safe `tiny-crypto-rust` crate to call the C library from a `no_std` application. Cargo features determine which operations are available at compile time. The `sha256` feature enables both one-shot and streaming hashes.

## Return a fixed-size digest

`[u8; 32]` holds the entire SHA-256 digest. Rust returns the array by value, so the caller can discard the input once `digest` returns. The `?` operator returns an error to the caller if hashing fails.

```rust
fn example() -> Result<[u8; 32], tiny_crypto_rust::Error> {
    let digest = tiny_crypto_rust::hash::Sha256::digest(b"abc")?;
    Ok(digest)
}
```

For a streaming hash, construct `Sha256::new()?`, call `update` for each slice and consume the state with `finalize`. A finalized state cannot accept another chunk.

## Know which buffers to keep

Parsers often borrow their input. Keep it alive for the lifetime of the returned view. Operations ending in `_into` write into your mutable slice. For a variable-length result, read only the slice the operation returns. The rest of the buffer may still contain bytes from an earlier call. Signature verification may also need separate scratch space and a work budget.

Use the [application manifest](/rust-reference/#application-builds) to select just `sha256-oneshot` or `sha256-stream` and inspect the resolved feature list with `cargo tree -e features`.
