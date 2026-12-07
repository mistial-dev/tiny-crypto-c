// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-x509-certificates-core",
    tc_capability = "scp11-p256-core"
))]

use tiny_crypto_rust::{
    scp11::certificates::CertificateStore,
    tlv::Limits,
    x509::{
        path::{
            validate, CertificateDer, PathCapacity, PathOptions, PathStorage, PathWorkspace,
            Scp11PeerRole,
        },
        trust_anchor::TrustAnchor,
        AlgorithmIdentifier, NamedCurve, NativeVerifier, PublicKey, PublicKeyKind, UtcTime,
    },
    Error,
};

// Synthetic P-256/SHA-256 certificate issued with OpenSSL. The leaf has an SCP11 OCE policy.
const FIXTURE: &str = "bf218201aa308201a63082014da003020102020102300a06082a8648ce3d040302300f310d300b06035504030c04526f6f74301e170d3236313230373130333034395a170d3336313230343130333034395a300f310d300b06035504030c04506565723059301306072a8648ce3d020106082a8648ce3d030107034200046f09b887ca06d4f7c2537868fb7be8c6fa5953dce6dc6e7246065a484ae9867e8d85cc8e3b788825a80e37feda38f6df8efb45921b5266ec58ff62b9c5a3b501a38199308196300c0603551d130101ff04023000300e0603551d0f0101ff040403020308301c0603551d200101ff04123010300e060c2a864886fc6b64000a0201003018060c2a864886fc6b64000a0200020101ff04050403112233301d0603551d0e041604149630c8e2a900e4a2bc1c5a33b45b6175a20a65e4301f0603551d230418301680146acdfa9e72eaad9fbdb09e899df9dfd616579db4300a06082a8648ce3d040302034700304402207e68ad77bb4ca365016aebb8cf7e5a22f9e4ef47e17638a652d652104e45a675022002066ee51a99276ecbaa5080b418d041d066497a5c821c82e2aee841e7affbb6";
const ROOT_POINT: &str = "04d9f126cccbc6028105ec768d01720a53246653366d5a5c7faa7e0b17bca06be03f55d6a062a740d986845cb08a3fba4dcc0adbb1a98d9de00e23dfdeb1e967fa";
const ROOT_NAME: &str = "300f310d300b06035504030c04526f6f74";
fn decode(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|part| u8::from_str_radix(core::str::from_utf8(part).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn x509_store_requires_the_matching_scp11_peer_role() {
    let fixture = decode(FIXTURE);
    let point = decode(ROOT_POINT);
    let name = decode(ROOT_NAME);
    let store = CertificateStore::parse(&fixture, 1).unwrap();
    assert!(matches!(store.x509_chain(&mut []), Err(Error::Limit)));
    let mut chain = [CertificateDer::new(&[])];
    let chain = store.x509_chain(&mut chain).unwrap();
    assert_eq!(chain[0].as_bytes(), store.leaf());

    check_peer_roles(
        chain,
        &point,
        &name,
        &[
            (Some(Scp11PeerRole::OffCardEntity), Ok(())),
            (Some(Scp11PeerRole::SecurityDomain), Err(Error::Invalid)),
            (None, Err(Error::Unsupported)),
        ],
    );
}

#[test]
fn signed_security_domain_chain_requires_a_hex_sdin() {
    let mut vectors = include_str!("scp11_sd.vectors")
        .lines()
        .filter(|line| !line.starts_with('#'));
    let point = decode(vectors.next().unwrap());
    let name = decode(ROOT_NAME);
    let valid = vectors.next().unwrap();
    let malformed_sdin = vectors.next().unwrap();
    assert!(vectors.next().is_none());
    for (encoded, sd_result, generic_result, change_signature) in [
        (valid, Ok(()), Ok(()), false),
        (malformed_sdin, Err(Error::Invalid), Ok(()), false),
        (valid, Err(Error::Invalid), Err(Error::Invalid), true),
    ] {
        let mut fixture = decode(encoded);
        if change_signature {
            *fixture.last_mut().unwrap() ^= 1;
        }
        let store = CertificateStore::parse(&fixture, 2).unwrap();
        let mut entries = [CertificateDer::new(&[]), CertificateDer::new(&[])];
        let chain = store.x509_chain(&mut entries).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[1].as_bytes(), store.leaf());
        check_peer_roles(
            chain,
            &point,
            &name,
            &[
                (Some(Scp11PeerRole::SecurityDomain), sd_result),
                (Some(Scp11PeerRole::OffCardEntity), Err(Error::Invalid)),
                (None, generic_result),
            ],
        );
    }
}

fn check_peer_roles(
    chain: &[CertificateDer<'_>],
    point: &[u8],
    name: &[u8],
    cases: &[(Option<Scp11PeerRole>, Result<(), Error>)],
) {
    let p256_oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
    let p256_parameters = [6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
    let anchor = TrustAnchor::new(
        name,
        PublicKey {
            algorithm: AlgorithmIdentifier {
                oid: &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1],
                parameters: Some(&p256_parameters),
            },
            kind: PublicKeyKind::Ec {
                curve: Some(NamedCurve::P256),
                curve_oid: &p256_oid,
            },
            encoded_key: point,
            bits: core::num::NonZeroU32::new(256),
        },
    );

    let mut options = PathOptions::new(
        UtcTime::new(2027, 1, 1, 0, 0, 0).unwrap(),
        Limits {
            max_input: 4096,
            max_value: 4096,
            max_elements: 256,
            max_depth: 16,
        },
        chain.len(),
        4096,
        1_000_000,
    );
    let capacity = PathCapacity {
        frames: 24,
        extension_oids: 32,
        name_scalars: 128,
        name_attributes: 16,
        policy_nodes: 64,
        policy_edges: 128,
        policy_expected: 128,
        policy_mappings: 16,
        policies: 32,
        certificates: chain.len(),
    };
    let mut arena: Vec<_> = (0..capacity.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut workspace = PathWorkspace::new(capacity, &mut arena).unwrap();
    let mut verifier = NativeVerifier::new(100_000);
    for &(role, expected) in cases {
        options.scp11_peer = role;
        let result = validate(
            chain,
            anchor,
            &options,
            &mut workspace,
            |message, issuer, budget| verifier.verify_message(message, issuer, budget),
        );
        assert_eq!(
            result.map(|path| {
                assert_eq!(path.public_key.encoded_key.len(), 65);
            }),
            expected
        );
    }
}
