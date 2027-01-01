// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_cvc_verify)]

use std::{fs, path::PathBuf};
use tiny_crypto_rust::{
    ec::KeyWorkspace,
    piv::cvc::{read_signer, Chain, Subject, TrustedSigner, VerificationCurve},
    tlv::Limits,
    x509::CertificateWorkspace,
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 4096,
    max_value: 4096,
    max_elements: 256,
    max_depth: 24,
};
const WORK: usize = 1_000_000;

#[cfg(all(
    tc_capability = "piv-cvc-verify-p256",
    tc_capability = "p384-validate-public-key",
    not(tc_capability = "p256-validate-public-key")
))]
#[test]
fn public_validation_stays_on_its_selected_curve() {
    use tiny_crypto_c_sys as sys;
    use tiny_crypto_rust::ec::{p384, Operation};

    // The raw query proves that the private P-256 CVC backend did not enable
    // the public validation operation for P-256.
    let p256_work = unsafe {
        sys::TC_EC_operation_work(
            sys::TC_EC_curve_TC_EC_P256,
            sys::TC_EC_operation_TC_EC_OPERATION_VALIDATE,
        )
    };
    assert_eq!(p256_work, 0);
    assert_eq!(p384::work_units(Operation::ValidatePublicKey), Some(1));
}

fn fixture(directory: &str, filename: &str) -> Vec<u8> {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root");
    let path = PathBuf::from(root)
        .join("piv/vci_trust_anchors")
        .join(directory)
        .join(filename);
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn direct_cases() -> Vec<(&'static str, VerificationCurve)> {
    vec![
        #[cfg(tc_capability = "piv-cvc-verify-p256")]
        ("card-4-direct", VerificationCurve::P256),
        #[cfg(tc_capability = "piv-cvc-verify-p384")]
        ("card-2-direct", VerificationCurve::P384),
        #[cfg(tc_capability = "piv-cvc-verify-p384")]
        ("card-5-direct", VerificationCurve::P384),
    ]
}

#[test]
#[ignore = "requires the captured PIV CVC chain fixtures"]
fn direct_chain_lends_the_exact_message_and_issuer() {
    for (case, curve) in direct_cases() {
        let card = fixture(case, "secure-messaging-cvc-7f21.bin");
        let signer_der = fixture(case, "content-signing-certificate.der");
        let signer = read_signer(
            &signer_der,
            LIMITS,
            &mut CertificateWorkspace::<24, 32>::new(),
        )
        .unwrap();
        let mut work = tiny_crypto_rust::WorkBudget::new(WORK);
        let mut points = KeyWorkspace::new();
        let mut calls = 0;
        let verified = Chain::direct(&card)
            .verify(
                TrustedSigner::for_validated_certificate(&signer),
                curve,
                LIMITS,
                &mut points,
                &mut work,
                |message, issuer, budget| {
                    // Mock the signature provider here to check the exact borrowed views.
                    calls += 1;
                    assert_eq!(*issuer, signer.public_key());
                    assert!(message.parts[0].as_bytes().starts_with(&[0x5f, 0x29]));
                    let start = card.windows(2).position(|tag| tag == [0x5f, 0x29]).unwrap();
                    assert_eq!(message.parts[0].as_bytes().as_ptr(), card[start..].as_ptr());
                    budget.charge(10)
                },
            )
            .unwrap();
        assert_eq!(calls, 1);
        assert!(work.remaining() < WORK);
        assert!(matches!(verified.certificate().subject, Subject::Card(_)));
        let wrong = [0; 16];
        assert!(matches!(
            Chain::direct(&card).with_expected_uuid(&wrong).verify(
                TrustedSigner::for_validated_certificate(&signer),
                curve,
                LIMITS,
                &mut points,
                &mut work,
                |_, _, _| panic!("UUID mismatch precedes signature verification"),
            ),
            Err(Error::Invalid)
        ));
        work = tiny_crypto_rust::WorkBudget::new(1);
        assert!(matches!(
            Chain::direct(&card).verify(
                TrustedSigner::for_validated_certificate(&signer),
                curve,
                LIMITS,
                &mut points,
                &mut work,
                |_, _, _| panic!("short work precedes signature verification"),
            ),
            Err(Error::Limit)
        ));
    }
}

#[cfg(tc_capability = "piv-cvc-verify-intermediate")]
#[test]
#[ignore = "requires the captured PIV CVC chain fixtures"]
fn intermediate_identity_precedes_verifier_and_lends_both_signing_keys() {
    let cases = [
        #[cfg(tc_capability = "piv-cvc-verify-p256")]
        (
            "card-3-intermediate",
            VerificationCurve::P256,
            b"\x3d\xa6\x48\xb0\x1a\x85\xbb\xdd",
            b"\x22\x54\x1f\xf3\x22\x44\x17\x01",
        ),
        #[cfg(tc_capability = "piv-cvc-verify-p384")]
        (
            "card-16-intermediate",
            VerificationCurve::P384,
            b"\x6f\x8f\xf4\x8f\x42\xb3\xe2\x2e",
            b"\x4b\x36\x09\x68\x5d\xc3\x1c\xfe",
        ),
    ];
    for (case, curve, old, expected) in cases {
        let mut card = fixture(case, "secure-messaging-cvc-7f21.bin");
        let mut intermediate = fixture(case, "intermediate-cvc-7f21.bin");
        let signer_der = fixture(case, "content-signing-certificate.der");
        let signer = read_signer(
            &signer_der,
            LIMITS,
            &mut CertificateWorkspace::<24, 32>::new(),
        )
        .unwrap();
        let mut points = KeyWorkspace::new();
        let rejected = Chain::direct(&card)
            .with_intermediate(&intermediate)
            .verify(
                TrustedSigner::for_validated_certificate(&signer),
                curve,
                LIMITS,
                &mut points,
                &mut tiny_crypto_rust::WorkBudget::new(WORK),
                |_, _, _| panic!("unmatched intermediate identifier precedes signatures"),
            );
        assert!(matches!(rejected, Err(Error::Invalid)));

        // Replacing the captured identifier isolates callback lending. The mock
        // verifier accepts these modified bytes without performing cryptography.
        for record in [&mut card, &mut intermediate] {
            let offset = record
                .windows(old.len())
                .position(|value| value == old)
                .unwrap();
            record[offset..offset + old.len()].copy_from_slice(expected);
        }
        let mut seen = 0;
        let report = Chain::direct(&card)
            .with_intermediate(&intermediate)
            .verify(
                TrustedSigner::for_validated_certificate(&signer),
                curve,
                LIMITS,
                &mut points,
                &mut tiny_crypto_rust::WorkBudget::new(WORK),
                |message, key, budget| {
                    if seen == 0 {
                        assert_eq!(*key, signer.public_key());
                        assert!(intermediate
                            .windows(message.parts[0].as_bytes().len())
                            .any(|span| span == message.parts[0].as_bytes()));
                    } else {
                        assert!(matches!(
                            key.kind,
                            tiny_crypto_rust::x509::PublicKeyKind::Ec { .. }
                        ));
                        assert!(card
                            .windows(message.parts[0].as_bytes().len())
                            .any(|span| span == message.parts[0].as_bytes()));
                    }
                    seen += 1;
                    budget.charge(1)
                },
            )
            .unwrap();
        assert_eq!(seen, 2);
        assert_eq!(report.certificate().issuer, expected);
    }
}

#[cfg(tc_capability = "x509-signature-native-message")]
#[test]
#[ignore = "requires the captured PIV CVC chain fixtures"]
fn verifies_captured_direct_chains_with_native_signatures() {
    use tiny_crypto_rust::x509::NativeVerifier;

    for (case, curve) in direct_cases() {
        let selected = match curve {
            #[cfg(tc_capability = "piv-cvc-verify-p256")]
            VerificationCurve::P256 => {
                cfg!(tc_capability = "p256-ecdsa-verify-prehashed")
                    && cfg!(tc_capability = "sha256")
            }
            #[cfg(tc_capability = "piv-cvc-verify-p384")]
            VerificationCurve::P384 => {
                cfg!(tc_capability = "p384-ecdsa-verify-prehashed")
                    && cfg!(tc_capability = "sha384")
            }
            _ => false,
        };
        if !selected {
            continue;
        }
        let mut card = fixture(case, "secure-messaging-cvc-7f21.bin");
        let signer_der = fixture(case, "content-signing-certificate.der");
        let signer = read_signer(
            &signer_der,
            LIMITS,
            &mut CertificateWorkspace::<24, 32>::new(),
        )
        .unwrap();
        let mut points = KeyWorkspace::new();
        let mut native = NativeVerifier::default();
        Chain::direct(&card)
            .verify(
                TrustedSigner::for_validated_certificate(&signer),
                curve,
                LIMITS,
                &mut points,
                &mut tiny_crypto_rust::WorkBudget::new(WORK),
                |message, issuer, budget| native.verify_message(message, issuer, budget),
            )
            .unwrap();
        *card.last_mut().unwrap() ^= 1;
        assert!(matches!(
            Chain::direct(&card).verify(
                TrustedSigner::for_validated_certificate(&signer),
                curve,
                LIMITS,
                &mut points,
                &mut tiny_crypto_rust::WorkBudget::new(WORK),
                |message, issuer, budget| native.verify_message(message, issuer, budget),
            ),
            Err(Error::Invalid)
        ));
    }
}
