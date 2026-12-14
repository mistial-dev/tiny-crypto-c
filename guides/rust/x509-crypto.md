<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `x509::verify_certificate` with `NativeVerifier` to check the signature over the original `TBSCertificate` bytes, the part of the certificate that the issuer signed. Pass the issuer's public key. A matching signature ties the certificate to that key. To trust the certificate, also check its path, validity period, permitted uses and revocation status.

## Set up the certificates

From the directory containing a full `tiny-crypto-c` checkout, create a sibling application. The two DER files are synthetic test certificates. Copy them into the example so `include_bytes!` can embed them at build time.

```sh
cargo new verify-certificate
cd verify-certificate
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
fixtures=../tiny-crypto-c/tests/vectors/twic/synthetic/nexgen
cp "$fixtures/issuer.der" "$fixtures/card.der" src/
```

## Verify the issuer signature and reject a changed signature

Save this program as `src/main.rs` and run `cargo run`. The second check changes the last byte of the RSA signature while preserving the rest of the DER. Parsing succeeds both times. Only the unmodified certificate verifies.

```rust
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        read_certificate, verify_certificate, CertificateWorkspace,
        NativeVerifier, SignatureBudget,
    },
    Error,
};

fn main() -> Result<(), Error> {
    let limits = Limits {
        max_input: 8192,
        max_value: 8192,
        max_elements: 256,
        max_depth: 24,
    };
    let mut parser = CertificateWorkspace::<24, 32>::new();
    let issuer = read_certificate(include_bytes!("issuer.der"), limits, &mut parser)?;
    let issuer_key = issuer.public_key();
    let mut provider = NativeVerifier::default();
    let mut budget = SignatureBudget::new(10_000_000);
    let mut verify = |der: &[u8]| {
        let certificate = read_certificate(der, limits, &mut parser)?;
        verify_certificate(&certificate, &issuer_key, &mut budget, |message, key, work| {
            provider.verify_message(message, key, work)
        })
    };

    let original = include_bytes!("card.der");
    verify(original)?;
    let mut changed = *original;
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_eq!(verify(&changed), Err(Error::Invalid));
    Ok(())
}
```

## Select algorithms and bound work

The example uses `full` for convenience. A smaller [application profile](/rust-reference/#application-builds) needs `x509-certificate-read`, `x509-signature-certificate`, `x509-signature-native-message`, `sha256` and `rsa2048-pkcs1v15-verify-sha256` for these certificates. For other issuers, enable their actual key width, scheme and digest.

`CertificateWorkspace<24, 32>` provides parsing scratch for 24 nesting frames and 32 extension OIDs. The parsed issuer borrows its original bytes, so the same workspace can parse the leaf. `NativeVerifier` owns reusable cryptographic scratch. The closure forwards the remaining signature budget to the provider on each call.

## Handle the result

Only `Ok(())` establishes signature validity. Reject a mismatch (`Error::Invalid`), a missing algorithm (`Error::Unsupported`) or an exhausted budget (`Error::Limit`). A custom provider must enforce the accepted algorithm and key restrictions and charge its work to the supplied budget.

For a precomputed digest, select `x509-signature-digest` and `x509-signature-native-digest`. Preserve the digest, mask generation function and salt parameters for RSA-PSS. For a complete chain, pass the same message verifier to [path validation](/rust/x509-path/) and [check revocation](/rust/x509-revocation/) before accepting the credential.

## Run the native verifier tests

From the repository root, exercise the Rust provider against the built-in known answers.

```sh
cargo test --locked -p tiny-crypto-rust --features full --test x509_native
```
