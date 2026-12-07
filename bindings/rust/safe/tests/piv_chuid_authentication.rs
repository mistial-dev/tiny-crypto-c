// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "piv-chuid-authenticate")]

#[cfg(all(
    tc_capability = "twic-certificate-profile",
    tc_capability = "twic-object-chuid-signed",
    tc_capability = "piv-cms-twic-oids",
    tc_capability = "x509-trust-anchor-info",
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
        let mut parse_work = MAX_WORK;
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

        let options = Options {
            verification: Default::default(),
            max_candidate_bytes: LIMITS.max_input,
        };
        let mut signer = SignerWorkspace::<8>::new();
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
                    Ok(OutcomeFor::MissingEvidence {
                        certificate_index: 0
                    })
                )),
            }
        }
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
