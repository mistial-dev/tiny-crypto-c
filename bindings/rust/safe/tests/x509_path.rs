// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_path)]
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        path::{validate, CertificateDer, PathCapacity, PathOptions, PathStorage, PathWorkspace},
        trust_anchor::TrustAnchor,
        AlgorithmIdentifier, PublicKey, PublicKeyKind, UtcTime,
    },
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 8192,
    max_value: 8192,
    max_elements: 256,
    max_depth: 24,
};
const CAPACITY: PathCapacity = PathCapacity {
    frames: 24,
    extension_oids: 32,
    name_scalars: 128,
    name_attributes: 16,
    policy_nodes: 64,
    policy_edges: 128,
    policy_expected: 128,
    policy_mappings: 16,
    policies: 32,
    certificates: 2,
};

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let size = u8::try_from(value.len()).unwrap();
    let mut output = vec![tag];
    if size >= 128 {
        output.push(0x81);
    }
    output.push(size);
    output.extend(value);
    output
}

#[test]
fn explicit_path_checks_the_requested_chain_and_verifier() {
    // Same placeholder RSA key and certificate shape as the native anchor fixture.
    let name = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";
    let rsa = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    let sha256_with_rsa = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";
    let signature_algorithm = der(
        0x30,
        &[der(6, sha256_with_rsa).as_slice(), b"\x05\x00"].concat(),
    );
    let key = b"\x30\x07\x02\x02\x0c\xa1\x02\x01\x11";
    let spki_algorithm = der(0x30, &[der(6, rsa).as_slice(), b"\x05\x00"].concat());
    let spki = der(
        0x30,
        &[
            spki_algorithm.as_slice(),
            &der(3, &[b"\x00", key.as_slice()].concat()),
        ]
        .concat(),
    );
    let validity = b"\x30\x1e\x17\x0d240101000000Z\x17\x0d300101000000Z";
    let tbs = der(
        0x30,
        &[
            b"\xa0\x03\x02\x01\x02\x02\x01\x01".as_slice(),
            &signature_algorithm,
            name,
            validity,
            name,
            &spki,
        ]
        .concat(),
    );
    let target = der(
        0x30,
        &[tbs.as_slice(), &signature_algorithm, b"\x03\x02\x00\x01"].concat(),
    );
    let chain = [CertificateDer::new(&target)];
    let issuer = PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: rsa,
            parameters: Some(b"\x05\x00"),
        },
        kind: PublicKeyKind::Rsa {
            modulus: b"\x0c\xa1",
            exponent: b"\x11",
            pss_only: false,
        },
        encoded_key: key,
        bits: core::num::NonZeroU32::new(12),
    };
    let anchor = TrustAnchor::new(name, issuer);
    let mut options = PathOptions::new(
        UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap(),
        LIMITS,
        2,
        8192,
        100_000,
    );
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut workspace = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let report = validate(
        &chain,
        anchor,
        &options,
        &mut workspace,
        |signed, supplied, budget| {
            assert_eq!(signed.parts[0].as_bytes(), tbs);
            assert_eq!(signed.algorithm.oid, sha256_with_rsa);
            assert_eq!(signed.signature, [1]);
            assert_eq!(*supplied, issuer);
            budget.charge(5)
        },
    )
    .unwrap();
    assert_eq!(report.public_key, issuer);
    assert!(report.work_used > 5);
    assert_eq!(report.policies().count(), 0);
    assert!(matches!(
        validate(&chain, anchor, &options, &mut workspace, |_, _, _| Err(
            Error::Invalid
        )),
        Err(Error::Invalid)
    ));
    options.required_key_usage = Some(1);
    assert!(matches!(
        validate(&chain, anchor, &options, &mut workspace, |_, _, _| Ok(())),
        Err(Error::Invalid)
    ));
    options.required_key_usage = None;
    options.max_work = 1;
    assert!(matches!(
        validate(&chain, anchor, &options, &mut workspace, |_, _, _| Ok(())),
        Err(Error::Limit)
    ));
}

#[cfg(all(
    tc_capability = "x509-trust-anchor-info",
    tc_capability = "x509-signature-native-message",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "sha256"
))]
#[test]
#[ignore = "requires the checked-out TWIC validation chain"]
fn twic_fixture_uses_the_native_signature_provider() {
    use tiny_crypto_rust::x509::{
        trust_anchor::TrustAnchors, CertificateWorkspace, NativeVerifier,
    };

    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT")
        .expect("set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory");
    let fixture = std::path::PathBuf::from(root).join("twic/synthetic/nexgen");
    let read = |file| {
        let path = fixture.join(file);
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    };
    let anchors = read("trust-anchors.der");
    let issuer = read("issuer.der");
    let card = read("card.der");
    let mut parser = CertificateWorkspace::<24, 32>::new();
    let anchor = TrustAnchors::new(&anchors, LIMITS, &mut parser)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let options = PathOptions::new(
        UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap(),
        LIMITS,
        2,
        8192,
        10_000_000,
    );
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut workspace = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut provider = NativeVerifier::default();
    let chain = [CertificateDer::new(&issuer), CertificateDer::new(&card)];
    let report = validate(
        &chain,
        anchor,
        &options,
        &mut workspace,
        |message, key, work| provider.verify_message(message, key, work),
    )
    .unwrap();
    assert!(matches!(report.public_key.kind, PublicKeyKind::Rsa { .. }));
    let reversed = [CertificateDer::new(&card), CertificateDer::new(&issuer)];
    assert!(matches!(
        validate(
            &reversed,
            anchor,
            &options,
            &mut workspace,
            |message, key, work| provider.verify_message(message, key, work)
        ),
        Err(Error::Invalid)
    ));
}
