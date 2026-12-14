<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Enable `rsa2048-pkcs1v15-verify-sha256` for RSA-2048 verification of a precomputed SHA-256 digest. Use a trusted public key, a 32-byte digest and a 256-byte signature. The signature length follows the key width (2048 bits divided by eight). Preserve the signature's leading zero bytes.

## Verify one signature

Compute the digest over the original signed bytes. Passing a second hash of that digest changes the input to the verifier. Allocate temporary storage and a work budget for PKCS #1 v1.5. The `?` operator returns any verification error to the caller.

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
