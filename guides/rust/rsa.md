<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Enable `rsa2048-pkcs1v15-verify-sha256` for RSA-2048 verification of a precomputed SHA-256 digest. Use a trusted public key, a 32-byte digest and a 256-byte signature. Preserve the signature's leading zero bytes.

## Verify one signature

Allocate the caller-owned scratch words and work budget for this verification mode. The call propagates a verification error with `?`. Only a successful return permits the application to use the signed data.

```rust
tiny_crypto_rust::rsa::rsa2048::pkcs1v15::Sha256::verify(
    &key, &digest, &signature, &mut scratch, &mut work,
)?;
```

## Reuse a public key

Choose `rsa2048-pkcs1v15-verify-prepared-sha256` for repeated checks. `PreparedPublicKey::prepare` borrows your cache and key bytes through the last use of the prepared key. Call `Sha256::verify_prepared` with the prepared mode's scratch and work sizes. Scratch can be reused immediately after verification.

Run the prepared-key rejection example from the repository root.

```sh
cargo run --locked -p tiny-crypto-rust --features rsa2048-pkcs1v15-verify-prepared-sha256 --example rsa-v15-prepared-link
```
