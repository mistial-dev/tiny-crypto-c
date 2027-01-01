<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Building Tiny-Crypto-Rust with Cargo

[Tiny-Crypto-Rust](../bindings/rust/README.md) gives `no_std` applications a safe
API for [Tiny-Crypto-C](README-C.md). Cargo compiles the bundled C sources for
your target. Both crates start with an empty feature set, so select the
operations your application calls.

The [safe package](../bindings/rust/safe/Cargo.toml) imports as `tiny_crypto_rust`.
Its [native dependency](../Cargo.toml), `tiny-crypto-c-sys`, imports as
`tiny_crypto_c_sys` and supplies raw C bindings. Both crates follow the C library release
version. The safe crate pins that exact native dependency.
To load a shared host library instead, use the [Rust host ABI](ffi.md#rust-host-abi).

## Quick start

Follow the [safe crate quick start](../bindings/rust/README.md#quick-start). It covers the toolchain,
`cargo add` and a SHA-256 program.

## Footguns

Dangerous operations need a `footgun-` Cargo feature. [Footguns in safe Rust](footguns-rust.md)
shows each one.

## Find the operation you need

Use the curve, cipher mode, key width, and format your protocol expects. Pass
the features you need to `cargo add --features` or list them in `Cargo.toml`.

| If your device needs to…                        | Start with                                                                                                                                                           |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Verify a P-256 signature on an update           | `sha256` and `p256-ecdsa-verify-prehashed`. The device only needs the verification key. [Run the verification example](rust-reference.md#elliptic-curves)            |
| Send or receive AES-128-GCM records             | `aes128-gcm-seal` to send, `aes128-gcm-open` to receive. Use a unique nonce per record under the same key. [GCM and CCM](rust-reference.md#authenticated-encryption) |
| Check a command authenticated with a shared key | `hmac-sha256-verify` for HMAC-SHA-256. [Message authentication](rust-reference.md#message-authentication)                                                            |

## Card, certificate and secure-channel examples

Each program reads the public vectors of a repository checkout, or takes another
vector directory as its argument. Run them from the repository root.

| Task                                          | Example                                                          | Command                                                                  |
| --------------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Validate a certification path with CRLs       | [x509-path](../bindings/rust/safe/examples/x509-path.rs)         | `cargo run -p tiny-crypto-rust --features full --example x509-path`      |
| Check a CMS signer and build its path         | [cms-signer](../bindings/rust/safe/examples/cms-signer.rs)       | `cargo run -p tiny-crypto-rust --features full --example cms-signer`     |
| Authenticate a card certificate and its CHUID | [piv-chuid](../bindings/rust/safe/examples/piv-chuid.rs)         | `cargo run -p tiny-crypto-rust --features full --example piv-chuid`      |
| Open an SCP03 secure channel                  | [scp03-session](../bindings/rust/safe/examples/scp03-session.rs) | `cargo run -p tiny-crypto-rust --features scp03 --example scp03-session` |

For OSDP readers and controllers, enable `osdp-sc` for both secure-channel
roles and caller-owned session storage. [OSDP Secure Channel](osdp-sc.md)

For an RP2040 that only calls AES-128 block encryption, select
`aes128-block-encrypt`. The same example builds for Pico 2 on Arm or Hazard3.
[Build and flash the AES example](rust-testing.md#run-aes-128-on-pico-or-pico-2)

## Select an application profile

To reject extra features requested by dependencies, add an `allow` list to
your application's `crypto.toml`. The manifest can also narrow the selection
to a single operation, such as one-shot GCM sealing.
[Set up a manifest and check the linked image](rust-reference.md#application-builds)

[API and selector reference](rust-reference.md) ·
[Tests and measurements](rust-testing.md)
