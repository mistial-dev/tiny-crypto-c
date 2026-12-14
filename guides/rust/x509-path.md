<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Select `x509-path-validate` when the issuer order is known. Place the certificate issued by the trust anchor first and the target last. Pass the trusted anchor separately from the chain.

## Validate the synthetic chain

Start from the `verify-certificate` application above. Copy the fixture's anchor list into the same directory as `issuer.der` and `card.der`.

```sh
cp ../tiny-crypto-c/tests/vectors/twic/synthetic/nexgen/trust-anchors.der src/
```

Replace `src/main.rs` with the following program and run `cargo run`. The fixed time belongs to this synthetic fixture. A deployed application supplies a trusted clock and an independently authorized anchor list.

```rust
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        path::{validate, CertificateDer, PathCapacity, PathOptions, PathStorage, PathWorkspace},
        trust_anchor::TrustAnchors,
        CertificateWorkspace, NativeVerifier, PublicKeyKind, UtcTime,
    },
    Error,
};

fn main() -> Result<(), Error> {
    let limits = Limits {
        max_input: 8192, max_value: 8192, max_elements: 256, max_depth: 24,
    };
    let mut parser = CertificateWorkspace::<24, 32>::new();
    let mut anchors = TrustAnchors::new(
        include_bytes!("trust-anchors.der"), limits, &mut parser,
    )?;
    let anchor = anchors.next().ok_or(Error::Invalid)??;
    assert!(anchors.next().is_none());

    let capacity = PathCapacity {
        frames: 24, extension_oids: 32,
        name_scalars: 128, name_attributes: 16,
        policy_nodes: 64, policy_edges: 128, policy_expected: 128,
        policy_mappings: 16, policies: 32, certificates: 2,
    };
    let mut arena: Vec<_> = (0..capacity.storage_len()?)
        .map(|_| PathStorage::new())
        .collect();
    let mut scratch = PathWorkspace::new(capacity, &mut arena)?;
    let at = UtcTime::new(2026, 1, 1, 0, 0, 0)?;
    let options = PathOptions::new(at, limits, 2, 8192, 10_000_000);
    let issuer = CertificateDer::new(include_bytes!("issuer.der"));
    let card = CertificateDer::new(include_bytes!("card.der"));
    let mut chain = [issuer, card];
    let mut provider = NativeVerifier::default();
    let report = validate(&chain, anchor, &options, &mut scratch, |message, key, work| {
        provider.verify_message(message, key, work)
    })?;
    assert!(matches!(report.public_key.kind, PublicKeyKind::Rsa { .. }));

    chain.reverse();
    let result = validate(&chain, anchor, &options, &mut scratch, |message, key, work| {
        provider.verify_message(message, key, work)
    });
    assert!(matches!(result, Err(Error::Invalid)));
    Ok(())
}
```

The two `?` operators in `ok_or(Error::Invalid)??` handle different failures. The first rejects an empty list. The second propagates an error decoding the first anchor. The assertion checks that the fixture contains exactly one anchor.

## Size the workspace and set policy

`PathCapacity::storage_len` counts aligned `PathStorage` slots. The example uses a vector to reserve them on the host. An embedded application can supply its own aligned arena. Size certificate, name and policy capacities for the paths your application accepts and propagate `Error::Limit` when a bound is exceeded.

A successful path check produces the target's public key. Enforce the intended use and [check revocation](/rust/x509-revocation/) at the same evaluation time. Keep every required source record alive while reading borrowed output.

## Discover an unordered chain

Select `x509-path-discover` when you have candidate certificates and locally approved anchors. Wrap the anchors in `AnchorRecord` values. Pass both slices as a `CandidateSource` with `SearchWorkspace<N>` and the validation arena. Several candidate paths may consume the signature budget. Keep both workspaces and the source alive while reading the discovered path.

## Exercise the chain fixture

From the repository root, run the Rust integration test that checks the ordered chain and path discovery.

```sh
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo test --locked -p tiny-crypto-rust --features full \
  --test x509_path twic_fixture_uses_the_native_signature_provider -- --ignored
```
