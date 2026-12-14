<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Start with an application beside your `tiny-crypto-c` checkout. The safe crate builds the selected native sources through Cargo.

```sh
cargo new digest-example
cd digest-example
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features sha256
```

## Check SHA-256

Replace `src/main.rs` with this program and run `cargo run`. It compares a one-shot digest with the same input split across two updates.

```rust
use tiny_crypto_rust::{hash::Sha256, Error};

fn main() -> Result<(), Error> {
    let digest = tiny_crypto_rust::hash::Sha256::digest(b"abc")?;
    let mut stream = Sha256::new()?;
    stream.update(b"a")?;
    stream.update(b"bc")?;
    assert_eq!(stream.finalize()?, digest);
    Ok(())
}
```

A successful run exits quietly. The two updates hash `abc` because `update` adds no separator. If your input comes from a file, hash only the bytes returned by each read, especially the last short read.

## Try a protocol example

The [AN10922 worked example](/rust/an10922/) derives an AES key and checks that invalid input preserves the output. The [P-256 verification example](/rust/ec/) tests a modified payload. For a device build, follow the [Pico instructions](/rust-testing/#run-aes-128-on-pico-or-pico-2).
