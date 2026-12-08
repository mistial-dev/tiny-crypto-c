<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# tiny-crypto-rust

`tiny-crypto-rust` is the `no_std` Rust API for tiny-crypto-c. Verify a signed
firmware image with a provisioned public key, or encrypt and authenticate
packets in the buffers you already have. Cargo builds the bundled C code
for the target and starts with an empty feature set.

## Quick start

Install Rust 1.85 or newer, CMake 3.24 or newer, a C compiler, and libclang.
Cargo builds the C archive and runs bindgen. Set `LIBCLANG_PATH` if bindgen
cannot find the shared library. [Bindgen setup](https://rust-lang.github.io/rust-bindgen/requirements.html)

From a Cargo application beside your `tiny-crypto-c` checkout, add SHA-256
to try the toolchain.

```sh
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features sha256
```

Save this as `src/main.rs` and run `cargo run`.

```rust
use tiny_crypto_rust::{hash::Sha256, Error};

fn main() -> Result<(), Error> {
    let digest = Sha256::digest(b"abc")?;
    for byte in digest {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}
```

Expected output is `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.

## Find the operation you need

Use the curve, cipher mode, key width, and format your protocol expects. Pass
the features you need to `cargo add --features` or list them in `Cargo.toml`.

| If your device needs to…                        | Start with                                                                                                                                                                                                                         |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Verify a P-256 signature on an update           | `sha256` and `p256-ecdsa-verify-prehashed`. The device only needs the verification key. [Run the verification example](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#elliptic-curves)            |
| Send or receive AES-128-GCM records             | `aes128-gcm-seal` to send, `aes128-gcm-open` to receive. Use a unique nonce per record under the same key. [GCM and CCM](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#authenticated-encryption) |
| Check a command authenticated with a shared key | `hmac-sha256-verify` for HMAC-SHA-256. [Message authentication](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#message-authentication)                                                            |

For OSDP readers and controllers, enable `osdp-sc` for both secure-channel
roles and caller-owned session storage. [OSDP Secure Channel](osdp-sc.md)

For an RP2040 that only calls AES-128 block encryption, select
`aes128-block-encrypt`. The same example builds for Pico 2 on Arm or Hazard3.
[Build and flash the AES example](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-testing.md#run-aes-128-on-pico-or-pico-2)

## Select an application profile

Cargo features cover the usual dependency setup. If the final firmware needs
to reject extra features requested by dependencies, add a `crypto.toml`
manifest with an `allow` list. The manifest also exposes narrower choices,
such as GCM one-shot sealing without the streaming sealer.
[Set up a manifest and check the linked image](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#application-builds)

[API and selector reference](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md) ·
[Tests and measurements](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-testing.md)
