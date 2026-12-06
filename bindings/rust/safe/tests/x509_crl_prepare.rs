// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_crl_prepare)]

#[path = "support/crl.rs"]
mod fixtures;

use fixtures::{crl, LIMITS, NAME};
use tiny_crypto_rust::{
    x509::{
        crl_preparation::{prepare, MatchSlot, PrepareLimits, Scratch, State, Storage, Target},
        name::NameWorkspace,
        CertificateWorkspace,
    },
    DigestAlgorithm, Error,
};

fn limits() -> PrepareLimits {
    PrepareLimits {
        parsing: LIMITS,
        max_input: 256,
        max_read_bytes: 4096,
        max_reads: 4096,
        max_entries: 4,
    }
}

const CASES: &[(bool, u8, DigestAlgorithm, usize)] = &[
    (
        cfg!(tc_capability = "x509-crl-prepare-sha1"),
        5,
        DigestAlgorithm::Sha1,
        20,
    ),
    (
        cfg!(tc_capability = "x509-crl-prepare-sha224"),
        14,
        DigestAlgorithm::Sha224,
        28,
    ),
    (
        cfg!(tc_capability = "x509-crl-prepare-sha256"),
        11,
        DigestAlgorithm::Sha256,
        32,
    ),
    (
        cfg!(tc_capability = "x509-crl-prepare-sha384"),
        12,
        DigestAlgorithm::Sha384,
        48,
    ),
    (
        cfg!(tc_capability = "x509-crl-prepare-sha512"),
        13,
        DigestAlgorithm::Sha512,
        64,
    ),
];

macro_rules! scratch {
    () => {
        Scratch {
            window: &mut [0; 16],
            entry: &mut [0; 128],
            issuer: &mut [0; 64],
            parsing: &mut CertificateWorkspace::<16, 8>::new(),
            names: NameWorkspace::new(&mut [0; 32], &mut [0; 32], &mut [0; 8]).unwrap(),
        }
    };
}

#[test]
fn retained_evidence_outlives_input_and_scratch() {
    let targets = [Target::new(&[7], NAME), Target::new(&[9], NAME)];
    let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
    let mut metadata = [0; 256];
    let mut matches = [MatchSlot::new(), MatchSlot::new()];
    for &(enabled, hash, algorithm, digest_size) in CASES {
        let mut work = 60_000;
        let result = {
            let mut input = crl(hash, false);
            let result = prepare(
                &input,
                &targets,
                limits(),
                Storage {
                    state: &mut state,
                    metadata: &mut metadata,
                    matches: &mut matches,
                },
                &mut scratch!(),
                &mut work,
            );
            // The result cannot borrow the input or the scratch descriptor.
            input.fill(0);
            result
        };
        if !enabled {
            assert!(matches!(result, Err(Error::Unsupported)));
            continue;
        }
        let result = result.unwrap();
        let (digest_algorithm, digest) = result.signed_digest();
        assert_eq!(digest_algorithm, algorithm);
        assert_eq!(digest.len(), digest_size);
        if algorithm == DigestAlgorithm::Sha256 {
            assert_eq!(digest, b"\x43\xa3\x3c\x3b\xe7\xba\xeb\x47\xfb\x5b\x9b\x48\xaf\x5a\xb9\x2a\xc5\x2b\x91\x5f\x2f\xce\x25\x09\xb7\xbd\x3c\x75\x32\xb5\x18\x83");
        }
        assert_eq!(result.issuer(), Ok(NAME));
        let (signature, declared) = result.signature().unwrap();
        assert_eq!(signature, [1]);
        assert_eq!(declared.oid.last(), Some(&hash));
        assert_eq!(result.this_update().unwrap().date(), (2026, 1, 1));
        assert_eq!(result.next_update(), Ok(None));
        let revoked = result.match_target(0).unwrap().unwrap();
        assert_eq!(revoked.revoked_at.date(), (2026, 1, 1));
        assert_eq!(revoked.invalidity_date, None);
        assert_eq!(result.match_target(1), Ok(None));
        assert_eq!(result.match_target(2), Err(Error::Unsupported));
        assert!(work < 60_000);
    }
}

#[test]
fn limits_and_unusable_extension_policy_are_distinct() {
    let targets = [Target::new(&[7], NAME)];
    let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
    let mut metadata = [0; 256];
    let mut matches = [MatchSlot::new()];
    let mut work = 1;
    let data = crl(11, false);
    assert!(matches!(
        prepare(
            &data,
            &targets,
            limits(),
            Storage {
                state: &mut state,
                metadata: &mut metadata,
                matches: &mut matches,
            },
            &mut scratch!(),
            &mut work
        ),
        Err(Error::Limit)
    ));
    assert_eq!(work, 1);
    work = 60_000;
    assert!(matches!(
        prepare(
            &data,
            &targets,
            limits(),
            Storage {
                state: &mut state[..0],
                metadata: &mut metadata,
                matches: &mut matches,
            },
            &mut scratch!(),
            &mut work
        ),
        Err(Error::Limit)
    ));
    assert_eq!(work, 60_000);
    if let Some(&(_, hash, _, _)) = CASES.iter().find(|case| case.0) {
        let result = prepare(
            &crl(hash, true),
            &targets,
            limits(),
            Storage {
                state: &mut state,
                metadata: &mut metadata,
                matches: &mut matches,
            },
            &mut scratch!(),
            &mut work,
        )
        .unwrap();
        assert_eq!(result.extension_policy(), Err(Error::Unsupported));
        assert_eq!(result.match_target(0), Err(Error::Unsupported));
        assert!(!result.signed_digest().1.is_empty());
    }
}

#[cfg(all(
    tc_capability = "x509-crl-verify-prepared",
    tc_capability = "x509-crl-prepare-sha256"
))]
#[test]
fn signature_callback_uses_retained_evidence_without_applying_policy() {
    use tiny_crypto_rust::x509::{
        AlgorithmIdentifier, DigestSignature, PublicKey, PublicKeyKind, SignatureBudget,
    };

    let key = PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",
            parameters: Some(b"\x05\x00"),
        },
        kind: PublicKeyKind::Rsa {
            modulus: b"\x0c\xa1",
            exponent: b"\x11",
            pss_only: false,
        },
        encoded_key: b"\x30\x07\x02\x02\x0c\xa1\x02\x01\x11",
        bits: core::num::NonZeroU32::new(12),
    };
    let targets = [Target::new(&[7], NAME)];
    let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
    let mut metadata = [0; 256];
    let mut matches = [MatchSlot::new()];
    // Both original input and scan scratch expire before signature verification.
    let result = prepare(
        &crl(11, true),
        &targets,
        limits(),
        Storage {
            state: &mut state,
            metadata: &mut metadata,
            matches: &mut matches,
        },
        &mut scratch!(),
        &mut 60_000,
    )
    .unwrap();

    let mut budget = SignatureBudget::new(4096);
    let mut calls = 0;
    result
        .verify_signature(&key, &mut budget, |signed, issuer, budget| {
            calls += 1;
            assert_eq!(*issuer, key);
            assert_eq!(
                signed.algorithm,
                DigestSignature::RsaPkcs1v15 {
                    hash: DigestAlgorithm::Sha256,
                }
            );
            assert_eq!(signed.digest.as_ptr(), result.signed_digest().1.as_ptr());
            assert_eq!(
                signed.signature.as_ptr(),
                result.signature().unwrap().0.as_ptr()
            );
            budget.charge(5)
        })
        .unwrap();
    assert_eq!(calls, 1);
    assert!(budget.remaining() < 4091);
    assert_eq!(result.extension_policy(), Err(Error::Unsupported));
    assert_eq!(result.match_target(0), Err(Error::Unsupported));
    assert_eq!(
        result.verify_signature(&key, &mut budget, |_, _, _| Err(Error::Invalid)),
        Err(Error::Invalid)
    );
    assert_eq!(
        result.verify_signature(&key, &mut SignatureBudget::new(0), |_, _, _| panic!()),
        Err(Error::Limit)
    );
}
