// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "piv-chuid-authenticate")]

#[cfg(all(
    tc_capability = "twic-certificate-profile",
    tc_capability = "twic-object-chuid-signed",
    tc_capability = "piv-cms-twic-oids",
    tc_capability = "x509-trust-anchor-info",
    tc_capability = "x509-path-discover",
    tc_capability = "x509-signature-native-message",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "sha256"
))]
mod twic {
    use tiny_crypto_rust::{
        cms::path::{
            trust::{Options, Scratch as CmsScratch},
            SignerWorkspace,
        },
        piv::{
            certificate_profile::{read, Profile, Usage},
            chuid_authentication::{authenticate, authenticate_card_certificate, Request},
            objects::{ChuidProfile, ContainerEncoding},
        },
        tlv::Limits,
        x509::{
            crl_index::{Index, RecordSlot},
            path::{
                AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions,
                PathStorage, PathWorkspace, SearchWorkspace,
            },
            revocation::{self, DeltaPolicy, OrderPolicy},
            trust::{Context, Evidence, EvidencePolicy, OutcomeFor, Policy, Scratch},
            trust_anchor::TrustAnchors,
            CertificateWorkspace, NativeVerifier, PublicKey, SignatureBudget, SignatureInput,
            UtcTime,
        },
        Error,
    };

    const LIMITS: Limits = Limits {
        max_input: 16384,
        max_value: 16384,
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
        certificates: 3,
    };
    const MAX_WORK: usize = 10_000_000;

    #[test]
    #[ignore = "requires the checked-out TWIC workflow vectors"]
    fn authenticates_the_chuid_under_the_valid_card_and_content_signer() {
        let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root");
        let directory = std::path::PathBuf::from(root).join("twic/synthetic/nexgen");
        let read_file = |name| std::fs::read(directory.join(name)).unwrap();
        let card_der = read_file("card.der");
        let signed_chuid = read_file("signed-chuid.bin");
        let other_card_chuid = read_file("../legacy/signed-chuid.bin");
        let signer_der = read_file("signer.der");
        let issuer_der = read_file("issuer.der");
        let root_der = read_file("root.der");
        let issuer_crl = read_file("issuer-crl.der");
        let root_crl = read_file("root-crl.der");
        let anchors_der = read_file("trust-anchors.der");

        let mut parser = CertificateWorkspace::<24, 32>::new();
        let mut anchor = TrustAnchors::new(&anchors_der, LIMITS, &mut parser)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        anchor.allows_crl_signing = true;
        let anchors = [AnchorRecord::new(anchor)];
        let candidates = [
            CertificateDer::new(&issuer_der),
            CertificateDer::new(&root_der),
        ];
        let source = CandidateSource {
            candidates: &candidates,
            anchors: &anchors,
        };
        let mut parse_work = tiny_crypto_rust::WorkBudget::new(MAX_WORK);
        let mut slots = [RecordSlot::new(), RecordSlot::new()];
        let mut crls = Index::new(&mut slots);
        for crl in [&root_crl, &issuer_crl] {
            crls.push_der(crl, LIMITS, &mut parser, &mut parse_work)
                .unwrap();
        }
        let policy = |at| Policy {
            certificate: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, MAX_WORK),
            revocation: revocation::Options {
                signer_policy: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, MAX_WORK),
                max_candidate_bytes: LIMITS.max_input,
                delta_policy: DeltaPolicy::CompleteOnly,
                order_policy: OrderPolicy::Number,
                clock_skew_seconds: 0,
                max_age_seconds: 0,
                require_no_rev_avail_evidence: false,
            },
            evidence: EvidencePolicy::Required,
            max_candidates: 8,
        };
        let at = UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap();
        let card_trust = Context::new(source, &crls, policy(at)).unwrap();
        let content_trust = Context::new(source, &crls, policy(at)).unwrap();
        let mut explicit = policy(at);
        explicit.certificate.required_eku = Some(b"\x2b\x06\x01\x04\x01\x81\xe3\x52\x06\x07");
        let twic_eku_trust = Context::new(source, &crls, explicit).unwrap();
        let mut forbidden = policy(at);
        // The card-authentication EKU cannot be used for content signing.
        forbidden.certificate.required_eku = Some(b"\x2b\x06\x01\x04\x01\x81\xe3\x52\x06\x08");
        let forbidden_eku_trust = Context::new(source, &crls, forbidden).unwrap();
        let later = UtcTime::new(2026, 1, 2, 0, 0, 0).unwrap();
        let later_trust = Context::new(source, &crls, policy(later)).unwrap();
        let empty = Index::new(&mut []);
        let required_trust = Context::new(source, &empty, policy(at)).unwrap();
        let optional_trust = Context::new(
            source,
            &empty,
            Policy {
                evidence: EvidencePolicy::WhenAvailable,
                ..policy(at)
            },
        )
        .unwrap();
        let identity = read(
            &card_der,
            Profile::TwicNexgen,
            Usage::CardAuthentication,
            LIMITS,
            &mut parser,
            &mut parse_work,
        )
        .unwrap();
        let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
            .map(|_| PathStorage::new())
            .collect();
        let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
        let mut search = SearchWorkspace::<3>::new();
        let mut revocation = revocation::Workspace::<2, 4, 3, 32>::new();
        let mut held_path = [const { CertificateDer::new(&[]) }; 3];
        let mut native = NativeVerifier::default();
        let mut verifier =
            |signed: SignatureInput<'_>, key: &PublicKey<'_>, work: &mut SignatureBudget| {
                match signed {
                    SignatureInput::Message(message) => native.verify_message(message, key, work),
                    SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
                }
            };
        let accepted = authenticate_card_certificate(
            identity,
            &card_trust,
            Scratch {
                validation: &mut validation,
                search: &mut search,
                held_path: &mut held_path,
                revocation: &mut revocation,
            },
            &mut SignatureBudget::new(MAX_WORK),
            &mut verifier,
        )
        .unwrap();
        let OutcomeFor::Accepted(card) = accepted else {
            panic!("9E requires accepted CRL evidence");
        };
        assert_eq!(card.certificate().evidence(), Evidence::Covered);
        assert_eq!(card.identity().not_after().date(), (2028, 1, 1));

        // An unreadable OCSP response must not leave the card accepted.
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        {
            use tiny_crypto_rust::{
                piv::chuid_authentication::authenticate_card_certificate_with_ocsp,
                x509::revocation::{LeafOcspEvidence, OcspResponse},
            };
            let identity = read(
                &card_der,
                Profile::TwicNexgen,
                Usage::CardAuthentication,
                LIMITS,
                &mut parser,
                &mut parse_work,
            )
            .unwrap();
            let mut slots = [const { OcspResponse::new(&[]) }; 1];
            let result = authenticate_card_certificate_with_ocsp(
                identity,
                &card_trust,
                Scratch {
                    validation: &mut validation,
                    search: &mut search,
                    held_path: &mut held_path,
                    revocation: &mut revocation,
                },
                &mut SignatureBudget::new(MAX_WORK),
                LeafOcspEvidence {
                    response: &[0x30, 0x00],
                    slots: &mut slots,
                    max_responses: core::num::NonZeroUsize::new(1).unwrap(),
                    max_certificates: 1,
                },
                &mut verifier,
            );
            assert!(!matches!(result, Ok(OutcomeFor::Accepted(_))));
        }

        let options = Options {
            verification: Default::default(),
            max_candidate_bytes: LIMITS.max_input,
        };
        let mut signer = SignerWorkspace::<8>::new();
        #[cfg(tc_piv_biometric_authentication)]
        let biometrics = [
            #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
            (
                "piv-fingerprint.bin",
                tiny_crypto_rust::piv::biometric_authentication::RecordFormat::FingerprintTemplate,
                true,
            ),
            #[cfg(tc_capability = "piv-biometric-authenticate-face-twic")]
            (
                "piv-face.bin",
                tiny_crypto_rust::piv::biometric_authentication::RecordFormat::TwicFaceImage,
                true,
            ),
            #[cfg(tc_capability = "piv-biometric-authenticate-face-piv")]
            (
                "piv-face.bin",
                tiny_crypto_rust::piv::biometric_authentication::RecordFormat::PivFaceImage,
                false,
            ),
        ]
        .map(|(name, format, valid)| (read_file(name), format, valid));
        #[cfg(all(
            tc_capability = "piv-biometric-authenticate-fingerprint",
            tc_capability = "piv-biometric-embedded-signer"
        ))]
        let embedded_fingerprints = [
            read_file("fingerprint-embedded.bin"),
            read_file("fingerprint-embedded-same-key.bin"),
        ];
        let mut tampered = signed_chuid.clone();
        let expiry = tampered
            .windows(8)
            .position(|bytes| bytes == b"20271231")
            .unwrap();
        // Keep the date syntactically valid and current so only CMS rejects the change.
        tampered[expiry + 7] = b'0';
        enum Expected {
            Covered,
            BadSignature,
            WrongCard,
            WrongTime,
            WrongPurpose,
            MissingEvidence,
            AcceptMissing,
        }
        for (encoded, context, expected) in [
            (&signed_chuid, &content_trust, Expected::Covered),
            (&signed_chuid, &twic_eku_trust, Expected::Covered),
            (&signed_chuid, &forbidden_eku_trust, Expected::WrongPurpose),
            (&tampered, &content_trust, Expected::BadSignature),
            (&other_card_chuid, &content_trust, Expected::WrongCard),
            (&signed_chuid, &later_trust, Expected::WrongTime),
            (&signed_chuid, &required_trust, Expected::MissingEvidence),
            (&signed_chuid, &optional_trust, Expected::AcceptMissing),
        ] {
            let mut attempts = 0;
            let mut budget = SignatureBudget::new(MAX_WORK);
            let result = authenticate(
                Request {
                    encoded,
                    encoding: ContainerEncoding::Container,
                    profile: ChuidProfile::TwicSigned,
                },
                &card,
                context,
                &options,
                CmsScratch {
                    trust: Scratch {
                        validation: &mut validation,
                        search: &mut search,
                        held_path: &mut held_path,
                        revocation: &mut revocation,
                    },
                    signer: &mut signer,
                    signature: &mut [],
                },
                &mut budget,
                |signed, key, work| {
                    attempts += 1;
                    verifier(signed, key, work)
                },
            );
            match expected {
                Expected::Covered | Expected::AcceptMissing => {
                    let Ok(OutcomeFor::Accepted(chuid)) = result else {
                        panic!("expected an authenticated CHUID: {:?}", result.err());
                    };
                    #[cfg(all(
                        tc_capability = "piv-biometric-authenticate-fingerprint",
                        tc_capability = "piv-biometric-embedded-signer"
                    ))]
                    if matches!(expected, Expected::Covered) {
                        use tiny_crypto_rust::piv::biometric_authentication as bio;
                        let [distinct, same_key] = &embedded_fingerprints;
                        for (input, trust, expected_error) in [
                            (distinct, Some(&content_trust), None),
                            (distinct, Some(&required_trust), None),
                            (distinct, Some(&later_trust), Some(Error::Argument)),
                            (distinct, None, Some(Error::Unsupported)),
                            (same_key, Some(&content_trust), Some(Error::Invalid)),
                        ] {
                            let mut request =
                                bio::Request::new(input, bio::RecordFormat::FingerprintTemplate);
                            if let Some(trust) = trust {
                                request = request.with_embedded_signer_trust(trust);
                            }
                            let mut attempts = 0;
                            let result = bio::authenticate(
                                &chuid,
                                request,
                                &options,
                                CmsScratch {
                                    trust: Scratch {
                                        validation: &mut validation,
                                        search: &mut search,
                                        held_path: &mut held_path,
                                        revocation: &mut revocation,
                                    },
                                    signer: &mut signer,
                                    signature: &mut [],
                                },
                                &mut SignatureBudget::new(MAX_WORK),
                                |signed, key, work| {
                                    attempts += 1;
                                    verifier(signed, key, work)
                                },
                            );
                            if let Some(error) = expected_error {
                                assert!(matches!(result, Err(actual) if actual == error));
                                assert_eq!(attempts, 0);
                            } else if core::ptr::eq(trust.unwrap(), &required_trust) {
                                assert!(matches!(
                                    result,
                                    Ok(OutcomeFor::Rejected(
                                        tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                                            certificate_index: 0
                                        }
                                    ))
                                ));
                            } else {
                                let Ok(OutcomeFor::Accepted(accepted)) = result else {
                                    panic!("expected accepted embedded signer: {:?}", result.err());
                                };
                                assert_ne!(accepted.signer().der(), signer_der);
                                assert_eq!(accepted.signer().evidence(), Evidence::Covered);
                            }
                        }
                    }
                    let evidence = match expected {
                        Expected::Covered => Evidence::Covered,
                        _ => Evidence::Missing {
                            certificate_index: 0,
                        },
                    };
                    assert_eq!(chuid.chuid().expiration, "20271231");
                    assert_eq!(chuid.signer().der(), signer_der);
                    assert_eq!(chuid.signer().evidence(), evidence);
                    assert_eq!(chuid.evaluation_time(), at);
                    assert_eq!(chuid.card_not_after().date(), (2028, 1, 1));
                    #[cfg(tc_piv_biometric_authentication)]
                    if matches!(expected, Expected::Covered) {
                        use tiny_crypto_rust::piv::{
                            biometric_authentication as bio, objects::cbeff,
                        };

                        for (object, format, valid) in &biometrics {
                            let encoded = field_value(field_value(object, 0x53), 0xbc);
                            let mut changed = encoded.to_vec();
                            *changed.last_mut().unwrap() ^= 1;
                            let mut changed_header = encoded.to_vec();
                            changed_header[43] ^= 1;
                            let wrong_inputs = [&*changed, &*changed_header];
                            let mut held_path = [const { CertificateDer::new(&[]) }; 3];
                            let mut check = |encoded| {
                                bio::authenticate(
                                    &chuid,
                                    bio::Request::new(encoded, *format),
                                    &options,
                                    CmsScratch {
                                        trust: Scratch {
                                            validation: &mut validation,
                                            search: &mut search,
                                            held_path: &mut held_path,
                                            revocation: &mut revocation,
                                        },
                                        signer: &mut signer,
                                        signature: &mut [],
                                    },
                                    &mut SignatureBudget::new(MAX_WORK),
                                    &mut verifier,
                                )
                            };
                            let result = check(encoded);
                            if *valid {
                                let Ok(OutcomeFor::Accepted(accepted)) = result else {
                                    panic!("expected authenticated {format:?}: {:?}", result.err());
                                };
                                assert_eq!(accepted.format(), *format);
                                assert_eq!(accepted.signer().der(), signer_der);
                                assert_eq!(accepted.signer().evidence(), Evidence::Covered);
                                let original = cbeff::Envelope::read(encoded).unwrap();
                                assert!(core::ptr::eq(
                                    accepted.signed_content(),
                                    original.signed_content
                                ));
                                assert!(core::ptr::eq(accepted.record(), original.record));
                                for changed in wrong_inputs {
                                    assert!(matches!(check(changed), Err(Error::Invalid)));
                                }
                                let mut encrypted = encoded.to_vec();
                                encrypted[1] = 0x0f;
                                assert!(matches!(check(&encrypted), Err(Error::Unsupported)));
                                // The wider settings accept a record that meets the strict ones.
                                let mut held_path = [const { CertificateDer::new(&[]) }; 3];
                                let relaxed = bio::authenticate(
                                    &chuid,
                                    bio::Request::new(encoded, *format)
                                        .with_signature_profile(bio::BiometricSignature::Fips201_1)
                                        .with_validity(bio::Validity::AllowHistorical),
                                    &options,
                                    CmsScratch {
                                        trust: Scratch {
                                            validation: &mut validation,
                                            search: &mut search,
                                            held_path: &mut held_path,
                                            revocation: &mut revocation,
                                        },
                                        signer: &mut signer,
                                        signature: &mut [],
                                    },
                                    &mut SignatureBudget::new(MAX_WORK),
                                    &mut verifier,
                                );
                                assert!(matches!(relaxed, Ok(OutcomeFor::Accepted(_))));
                            } else {
                                assert!(matches!(result, Err(Error::Invalid)));
                            }
                        }
                    }
                }
                Expected::BadSignature => assert!(matches!(result, Err(Error::Invalid))),
                Expected::WrongCard => {
                    assert!(matches!(result, Err(Error::Invalid)));
                    assert_eq!(attempts, 0);
                }
                Expected::WrongPurpose => {
                    assert!(matches!(result, Err(Error::Argument)));
                    assert_eq!(attempts, 0);
                }
                Expected::WrongTime => {
                    assert!(matches!(result, Err(Error::Argument)));
                    assert_eq!(attempts, 0);
                    assert_eq!(budget.remaining(), MAX_WORK);
                }
                Expected::MissingEvidence => assert!(matches!(
                    result,
                    Ok(OutcomeFor::Rejected(
                        tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                            certificate_index: 0
                        }
                    ))
                )),
            }
        }
    }
    #[cfg(tc_piv_biometric_authentication)]
    fn field_value(der: &[u8], tag: u8) -> &[u8] {
        assert_eq!(der[0], tag);
        let first = usize::from(der[1]);
        let (header, length) = if first < 128 {
            (2, first)
        } else {
            let header = 2 + (first & 0x7f);
            let length = der[2..header]
                .iter()
                .fold(0, |length, octet| length * 256 + usize::from(*octet));
            (header, length)
        };
        &der[header..header + length]
    }
}

#[cfg(tc_capability = "piv-certificate-profile")]
#[test]
fn federal_piv_chuid_enforces_its_signer_policy() {
    use core::ptr;
    use tiny_crypto_c_sys as sys;

    let absent = || sys::TC_bytes {
        data: ptr::null(),
        length: 0,
    };
    let at = sys::TC_X509_time {
        year: 2026,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    };
    let expired = b"20251231";
    let mut work = 100;
    // Expiration fails before the helper reads card identifiers.
    let binding = unsafe {
        sys::tc_piv_chuid_binding(
            sys::TC_bytes {
                data: expired.as_ptr(),
                length: expired.len(),
            },
            absent(),
            absent(),
            ptr::null(),
            &at,
            0,
            &mut work,
        )
    };
    assert_eq!(binding, sys::TC_result_TC_RESULT_INVALID);

    let unrelated = b"\x2a\x03"; // 1.2.3
    let policies = [sys::TC_bytes {
        data: unrelated.as_ptr(),
        length: unrelated.len(),
    }];
    // These native descriptors contain only integers and pointers. Policy
    // intersection is checked before any certificate or workspace read.
    let (mut path, workspace): (sys::TC_X509_path_options, sys::TC_X509_path_workspace) =
        unsafe { (core::mem::zeroed(), core::mem::zeroed()) };
    path.initial_policies = policies.as_ptr();
    path.initial_policy_count = policies.len();
    path.parsing.max_elements = policies.len();
    let budget_before = work;
    let policy = unsafe {
        sys::tc_piv_apply_content_signer_policy(
            absent(),
            sys::TC_PIV_card_profile_TC_PIV_CARD,
            &at,
            &mut path,
            &workspace,
            &mut work,
        )
    };
    assert_eq!(policy, sys::TC_result_TC_RESULT_INVALID);
    assert_eq!(work, budget_before - 1 - unrelated.len());
    assert_eq!(path.initial_policies, policies.as_ptr());
}
