<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Enable `p256-ecdsa-verify-prehashed` for P-256 verification. Add `sha256` when the application also computes the digest. Hash exactly the bytes covered by your signed format.

## Verify a fixed-width signature

Use a provisioned, uncompressed SEC 1 public key. The 64-byte signature contains two unsigned integers, `r` followed by `s`, each in 32-byte big-endian form. If your protocol supplies a DER sequence, decode its two integers and convert each to that fixed width before calling the verifier. Allocate a `VerificationWorkspace` and a `WorkBudget` sized using the curve's `work_units`.

```rust
tiny_crypto_rust::ec::p256::verify_prehashed(
    &key, &digest, &signature, &mut workspace, &mut budget,
)?;
```

A successful check ties this digest to the supplied public key. Your application decides which keys may sign this payload. Propagate invalid inputs, signature mismatches and exhausted budgets. The caller can reuse the workspace after the call.

## Run the signed payload example

From the repository root, run the example that accepts the original payload and rejects a one-byte change.

```sh
cargo run --locked -p tiny-crypto-rust --features sha256,p256-ecdsa-verify-prehashed --example p256-verify-link
```

For point addition and multiplication, select `p256-point-ops`. The full point is held in a `Secret`. Borrow it with `as_bytes()` while the owner remains alive.
