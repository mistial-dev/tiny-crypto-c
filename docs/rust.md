<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# tiny-crypto-rust

Check a file against a known SHA-256 digest, verify a firmware signature, or
seal a packet without a heap. `tiny-crypto-rust` is the `no_std` Rust API for
tiny-crypto-c. For an RP2040 doing AES-128 block encryption, the single
`aes128-block-encrypt` feature is enough.

## Quick start

Install Rust 1.85 or newer, CMake 3.24 or newer, a C compiler, and libclang.
Cargo builds the C archive and runs bindgen. Set `LIBCLANG_PATH` if bindgen
cannot find the shared library. [Bindgen setup](https://rust-lang.github.io/rust-bindgen/requirements.html)

Add this dependency to an application beside your `tiny-crypto-c` checkout.
The default feature set is empty, so the example requests SHA-256 explicitly.

```toml
[dependencies]
tiny-crypto-rust = { path = "../tiny-crypto-c/bindings/rust/safe", features = ["sha256"] }
```

Save this as `src/main.rs` and run `cargo run`.

```rust
use tiny_crypto_rust::{hash::Sha256, Error};

fn main() -> Result<(), Error> {
    let digest = Sha256::digest(b"abc")?;
    assert_eq!(digest[..4], [0xba, 0x78, 0x16, 0xbf]);
    Ok(())
}
```

## Select an application profile

Use Cargo features for operations a dependency always needs. Use an application
manifest when the final application owns the choice or needs an operation marked
`cargo = false` in the [selector registry](https://github.com/mistial-dev/tiny-crypto-c/blob/master/bindings/rust/sys/capabilities.toml). Cargo combines selections
from the manifest and dependency tree. `allow` rejects any operation outside
your list, including requests from a dependency. Both lists expand shortcuts.

Save this manifest as `crypto.toml` beside the SHA-256 example. It keeps
SHA-256 and adds AES-128 block encryption and RSA-3072 signature verification.

```toml
schema = 1
select = ["aes128-block-encrypt", "rsa3072-pkcs1v15-verify-prepared-sha384"]
allow = ["sha256", "aes128-block-encrypt", "rsa3072-pkcs1v15-verify-prepared-sha384"]

[limits]
flash_bytes = 32768
static_ram_bytes = 2048
```

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo check
```

`cargo tree -e features` shows which dependencies request each Cargo feature.
Read `BUILD_REPORT` for the resolved operations, target and build fingerprint.
To enforce the two limits above, pass your final ELF and the sys crate's
`out/build-report.json` to [`check_rust_image.py`](https://github.com/mistial-dev/tiny-crypto-c/blob/master/tools/check_rust_image.py). The ELF includes
your application and runtime. Use `full` for host testing.

## Find the operation you need

- **Protect a packet.** Use a seal or open feature for your protocol's AES
  mode and key size. [Authenticated encryption](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#authenticated-encryption)
- **Verify a signature.** Choose verification by key size, padding and hash
  for RSA, or by curve for ECDSA. Key generation is separate. [RSA](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#rsa) · [ECDSA](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#elliptic-curves)
- **Read a card or certificate.** Start with the card transport, certificate
  parser or trust policy your application needs. Parsed fields borrow the
  encoded bytes. [Cards and certificates](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#cards-certificates-and-wire-formats)
- **Build for Pico.** The AES-128 example builds for RP2040 and both RP2350
  cores. It includes a known-answer check you can run on the board.
  [Build and flash the example](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-testing.md#run-aes-128-on-pico-or-pico-2)

See the [module and selector reference](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md) for hashes, MACs, KDFs,
random generation and legacy formats. Use the [test guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-testing.md) to run
the routine checks, replay the corpora or measure an embedded probe.
