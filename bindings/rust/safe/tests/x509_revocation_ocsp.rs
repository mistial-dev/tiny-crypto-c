// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "x509-revocation-ocsp",
    any(
        tc_capability = "x509-path-discover",
        tc_capability = "x509-path-discover-source"
    ),
    tc_capability = "x509-trust-anchor-from-certificate",
    tc_capability = "x509-signature-native-message",
    tc_capability = "sha256",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "rsa3072-pkcs1v15-verify-sha256"
))]

use core::num::NonZeroUsize;
#[cfg(tc_capability = "x509-path-discover")]
use tiny_crypto_rust::x509::{
    path::{AnchorRecord, CandidateSource},
    revocation::discover,
};
#[cfg(not(tc_capability = "x509-path-discover"))]
use tiny_crypto_rust::x509::{
    path::{CertificateSource, SourceBudget, SourceError},
    revocation::discover_from_source as discover,
    trust_anchor::TrustAnchor,
};
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        crl_index::{Index, RecordSlot},
        path::{
            CertificateDer, PathCapacity, PathOptions, PathStorage, PathWorkspace, SearchWorkspace,
        },
        revocation::{
            Decision, DeltaPolicy, OcspEvidence, OcspResponse, Options, OrderPolicy, Scratch,
            Workspace,
        },
        trust_anchor::from_certificate_der,
        CertificateWorkspace, NativeVerifier, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 16_384,
    max_value: 16_384,
    max_elements: 512,
    max_depth: 32,
};
const CAPACITY: PathCapacity = PathCapacity {
    frames: 32,
    extension_oids: 32,
    name_scalars: 512,
    name_attributes: 32,
    policy_nodes: 64,
    policy_edges: 128,
    policy_expected: 128,
    policy_mappings: 16,
    policies: 32,
    certificates: 3,
};
const WORK: usize = 20_000_000;

#[cfg(not(tc_capability = "x509-path-discover"))]
struct Source<'a> {
    candidates: &'a [CertificateDer<'a>],
    anchor: TrustAnchor<'a>,
}

#[cfg(not(tc_capability = "x509-path-discover"))]
impl CertificateSource for Source<'_> {
    fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    fn anchor_count(&self) -> usize {
        1
    }

    fn candidate(&self, index: usize, _: &mut SourceBudget<'_>) -> Result<&[u8], SourceError> {
        self.candidates
            .get(index)
            .map(CertificateDer::as_bytes)
            .ok_or(SourceError::Read)
    }

    fn anchor(
        &self,
        index: usize,
        _: &mut SourceBudget<'_>,
    ) -> Result<TrustAnchor<'_>, SourceError> {
        if index == 0 {
            Ok(self.anchor)
        } else {
            Err(SourceError::Read)
        }
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let root = std::path::PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").unwrap());
    let path = root.join("x509").join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn options(at: UtcTime) -> Options<'static> {
    Options {
        signer_policy: PathOptions::new(at, LIMITS, 3, 4 * LIMITS.max_input, WORK),
        max_candidate_bytes: 4 * LIMITS.max_input,
        delta_policy: DeltaPolicy::CompleteOnly,
        order_policy: OrderPolicy::ThisUpdate,
        clock_skew_seconds: 300,
        max_age_seconds: 0,
        require_no_rev_avail_evidence: false,
    }
}

fn arena() -> Vec<PathStorage> {
    (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect()
}

#[test]
#[ignore = "requires the captured SD 33 OCSP evidence"]
fn sd33_covers_each_card_role_from_its_held_path() {
    let issuer = fixture("ocsp/sd33/card01_issuer.der");
    let card_auth = fixture("piv/sd33/card01_card_auth_cert.der");
    let piv_auth = fixture("piv/sd33/card01_piv_auth_cert.der");
    let response = fixture("ocsp/sd33/card01_response.der");
    let wrong = fixture("ocsp/sd33/card02_response.der");
    let mut parser = CertificateWorkspace::<32, 32>::new();
    let anchor = from_certificate_der(&issuer, LIMITS, &mut parser).unwrap();
    #[cfg(tc_capability = "x509-path-discover")]
    let anchors = [AnchorRecord::new(anchor)];
    #[cfg(tc_capability = "x509-path-discover")]
    let source = CandidateSource {
        candidates: &[],
        anchors: &anchors,
    };
    #[cfg(not(tc_capability = "x509-path-discover"))]
    let source = &Source {
        candidates: &[],
        anchor,
    };
    let mut path_arena = arena();
    let mut validation = PathWorkspace::new(CAPACITY, &mut path_arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut storage = [const { CertificateDer::new(&[]) }; 3];
    let mut resource = Workspace::<0, 8, 3, 32>::new();
    let index = Index::new(&mut []);
    let mut verifier = NativeVerifier::default();
    let fresh = UtcTime::new(2026, 9, 29, 18, 0, 0).unwrap();
    let stale = UtcTime::new(2026, 10, 1, 6, 0, 0).unwrap();

    for (target, at, der, maximum, expected) in [
        (&card_auth, fresh, &response, 16, Ok(Decision::Good)),
        (&piv_auth, fresh, &response, 16, Ok(Decision::Good)),
        (&card_auth, fresh, &wrong, 16, Err(Error::Unsupported)),
        (&card_auth, stale, &response, 16, Err(Error::Unsupported)),
        (&card_auth, fresh, &response, 1, Err(Error::Limit)),
    ] {
        let options = options(at);
        #[cfg(tc_capability = "x509-trust-validate")]
        {
            use tiny_crypto_rust::x509::{
                revocation::LeafOcspEvidence,
                trust::{Context, Evidence, EvidencePolicy, Outcome, Policy, Scratch},
            };

            let policy = Policy {
                certificate: options.signer_policy,
                revocation: options,
                evidence: EvidencePolicy::Required,
                max_candidates: 3,
            };
            #[cfg(tc_capability = "x509-path-discover")]
            let context = Context::new(source, &index, policy).unwrap();
            #[cfg(not(tc_capability = "x509-path-discover"))]
            let context = Context::from_source(source, &index, policy).unwrap();
            let mut slots = [OcspResponse::new(&[]), OcspResponse::new(&[])];
            for count in [0, slots.len()] {
                let result = context.authenticate_with_leaf_ocsp(
                    target,
                    Scratch {
                        validation: &mut validation,
                        search: &mut search,
                        held_path: &mut storage,
                        revocation: &mut resource,
                    },
                    &mut SignatureBudget::new(WORK),
                    LeafOcspEvidence {
                        response: der,
                        slots: &mut slots[..count],
                        max_responses: NonZeroUsize::new(maximum).unwrap(),
                        max_certificates: 4,
                    },
                    |input, key, budget| match input {
                        SignatureInput::Message(message) => {
                            verifier.verify_message(message, key, budget)
                        }
                        SignatureInput::Digest(_) => {
                            panic!("DER evidence uses the message callback")
                        }
                    },
                );
                if count == 0 {
                    assert!(matches!(result, Err(Error::Limit)), "{result:?}");
                } else {
                    match (expected, result) {
                        (Ok(Decision::Good), Ok(Outcome::Accepted(accepted))) => {
                            assert_eq!(accepted.evidence(), Evidence::Covered);
                            assert_eq!(accepted.der(), target);
                        }
                        (
                            Err(Error::Unsupported),
                            Ok(Outcome::Rejected(
                                tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                                    certificate_index: 0,
                                },
                            )),
                        )
                        | (Err(Error::Limit), Err(Error::Limit)) => {}
                        (expected, result) => panic!("expected {expected:?}, got {result:?}"),
                    }
                }
            }
        }
        let held = discover(
            target,
            source,
            &options.signer_policy,
            &mut validation,
            &mut search,
            &mut storage,
            |message, key, budget| verifier.verify_message(message, key, budget),
        )
        .unwrap();
        if target == &card_auth && at == fresh {
            assert_eq!(
                held.check_revocation_with_ocsp(
                    &index,
                    &options,
                    OcspEvidence {
                        responses: &[],
                        max_responses: NonZeroUsize::new(16).unwrap(),
                        max_certificates: 4,
                    },
                    Scratch {
                        validation: &mut validation,
                        search: &mut search,
                        revocation: &mut resource,
                    },
                    &mut SignatureBudget::new(WORK),
                    |_, _, _| panic!("slot count is checked before signature verification"),
                ),
                Err(Error::Argument)
            );
        }
        assert_eq!(
            held.check_revocation_with_ocsp(
                &index,
                &options,
                OcspEvidence {
                    responses: &[OcspResponse::new(der)],
                    max_responses: NonZeroUsize::new(maximum).unwrap(),
                    max_certificates: 4,
                },
                Scratch {
                    validation: &mut validation,
                    search: &mut search,
                    revocation: &mut resource,
                },
                &mut SignatureBudget::new(WORK),
                |input, key, budget| match input {
                    SignatureInput::Message(message) =>
                        verifier.verify_message(message, key, budget),
                    SignatureInput::Digest(_) => panic!("DER evidence uses the message callback"),
                },
            ),
            expected,
            "evaluation time {at:?}, max responses {maximum}"
        );
    }
}

#[test]
#[ignore = "requires the captured ICAM OCSP and CRL evidence"]
fn resolves_per_member_coverage_and_delegate_revocation() {
    let root = fixture("ocsp/icam/root.der");
    let issuer = fixture("ocsp/icam/issuer.der");
    let root_crl = fixture("icam/ca/crls/ICAMTestCardRootCA.crl");
    let issuer_crl = fixture("icam/ca/crls/ICAMTestCardGen3SigningCA.crl");
    let mut parser = CertificateWorkspace::<32, 32>::new();
    let anchor = from_certificate_der(&root, LIMITS, &mut parser).unwrap();
    #[cfg(tc_capability = "x509-path-discover")]
    let anchors = [AnchorRecord::new(anchor)];
    let candidates = [CertificateDer::new(&root), CertificateDer::new(&issuer)];
    #[cfg(tc_capability = "x509-path-discover")]
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    #[cfg(not(tc_capability = "x509-path-discover"))]
    let source = &Source {
        candidates: &candidates,
        anchor,
    };
    let mut path_arena = arena();
    let mut validation = PathWorkspace::new(CAPACITY, &mut path_arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut resource = Workspace::<2, 8, 3, 32>::new();
    let mut verifier = NativeVerifier::default();
    let card_at = UtcTime::new(2026, 9, 29, 10, 0, 0).unwrap();
    let content_at = UtcTime::new(2026, 9, 28, 9, 0, 0).unwrap();
    let revoked = Ok(Decision::Revoked {
        certificate_index: 1,
        revoked_at: UtcTime::new(2024, 1, 1, 0, 0, 0).unwrap(),
        invalidity_date: None,
        reason: 0,
    });

    for (target, evidence, at, include_issuer_crl, reverse, expected) in [
        (
            "card43_piv_auth_cert",
            "card43_delegate_nocheck",
            card_at,
            false,
            false,
            Ok(Decision::Good),
        ),
        (
            "card43_piv_auth_cert",
            "card43_delegate_nocheck",
            card_at,
            false,
            true,
            Err(Error::Unsupported),
        ),
        (
            "card44_piv_auth_cert",
            "card44_delegate",
            card_at,
            false,
            false,
            Err(Error::Unsupported),
        ),
        (
            "card44_piv_auth_cert",
            "card44_delegate",
            card_at,
            true,
            false,
            Ok(Decision::Good),
        ),
        (
            "target",
            "content_signer_revoked",
            content_at,
            true,
            false,
            revoked,
        ),
        (
            "target",
            "content_signer_unknown",
            content_at,
            true,
            false,
            Ok(Decision::Good),
        ),
        // Without a CRL for the certificate, "unknown" is its own outcome.
        (
            "target",
            "content_signer_unknown",
            content_at,
            false,
            false,
            Err(Error::RevocationUnknown),
        ),
    ] {
        let der = fixture(&format!("ocsp/icam/{target}.der"));
        let response = fixture(&format!("ocsp/icam/{evidence}.der"));
        let options = options(at);
        let mut held_storage = [const { CertificateDer::new(&[]) }; 3];
        let held = discover(
            &der,
            source,
            &options.signer_policy,
            &mut validation,
            &mut search,
            &mut held_storage,
            |message, key, budget| verifier.verify_message(message, key, budget),
        )
        .unwrap();
        assert_eq!(held.anchor_index(), 0);
        assert_eq!(held.certificates()[0].as_bytes(), issuer);
        assert_eq!(held.certificates()[1].as_bytes(), der);

        let mut records = [RecordSlot::new(), RecordSlot::new()];
        let mut index = Index::new(&mut records);
        index
            .push_der(
                &root_crl,
                LIMITS,
                &mut parser,
                &mut tiny_crypto_rust::WorkBudget::new(WORK),
            )
            .unwrap();
        if include_issuer_crl {
            index
                .push_der(
                    &issuer_crl,
                    LIMITS,
                    &mut parser,
                    &mut tiny_crypto_rust::WorkBudget::new(WORK),
                )
                .unwrap();
        }
        let mut responses = [OcspResponse::new(&[]), OcspResponse::new(&response)];
        if reverse {
            responses.swap(0, 1);
        }
        let result = held.check_revocation_with_ocsp(
            &index,
            &options,
            OcspEvidence {
                responses: &responses,
                max_responses: NonZeroUsize::new(16).unwrap(),
                max_certificates: 4,
            },
            Scratch {
                validation: &mut validation,
                search: &mut search,
                revocation: &mut resource,
            },
            &mut SignatureBudget::new(WORK),
            |input, key, budget| match input {
                SignatureInput::Message(message) => verifier.verify_message(message, key, budget),
                SignatureInput::Digest(_) => panic!("DER evidence uses the message callback"),
            },
        );
        assert_eq!(result, expected, "{target}, {evidence}, reversed {reverse}");

        #[cfg(tc_capability = "x509-trust-validate")]
        if target == "card43_piv_auth_cert" && !reverse {
            use tiny_crypto_rust::x509::{
                revocation::LeafOcspEvidence,
                trust::{Context, Evidence, EvidencePolicy, Outcome, Policy, Scratch},
            };

            let empty_index = Index::new(&mut []);
            for (crls, evidence, expected) in [
                (&index, EvidencePolicy::Required, Some(Evidence::Covered)),
                (&empty_index, EvidencePolicy::Required, None),
                (
                    &empty_index,
                    EvidencePolicy::WhenAvailable,
                    Some(Evidence::Missing {
                        certificate_index: 0,
                    }),
                ),
            ] {
                let policy = Policy {
                    certificate: options.signer_policy,
                    revocation: options,
                    evidence,
                    max_candidates: 3,
                };
                #[cfg(tc_capability = "x509-path-discover")]
                let context = Context::new(source, crls, policy).unwrap();
                #[cfg(not(tc_capability = "x509-path-discover"))]
                let context = Context::from_source(source, crls, policy).unwrap();
                let mut slots = [OcspResponse::new(&response), OcspResponse::new(&[])];
                let result = context
                    .authenticate_with_leaf_ocsp(
                        &der,
                        Scratch {
                            validation: &mut validation,
                            search: &mut search,
                            held_path: &mut held_storage,
                            revocation: &mut resource,
                        },
                        &mut SignatureBudget::new(WORK),
                        LeafOcspEvidence {
                            response: &response,
                            slots: &mut slots,
                            max_responses: NonZeroUsize::new(16).unwrap(),
                            max_certificates: 4,
                        },
                        |input, key, budget| match input {
                            SignatureInput::Message(message) => {
                                verifier.verify_message(message, key, budget)
                            }
                            SignatureInput::Digest(_) => {
                                panic!("DER evidence uses the message callback")
                            }
                        },
                    )
                    .unwrap();
                match (expected, result) {
                    (Some(expected), Outcome::Accepted(accepted)) => {
                        assert_eq!(accepted.evidence(), expected);
                    }
                    (
                        None,
                        Outcome::Rejected(
                            tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                                certificate_index: 0,
                            },
                        ),
                    ) => {}
                    (expected, result) => panic!("expected {expected:?}, got {result:?}"),
                }
                assert!(slots[0].as_bytes().is_empty());
                assert_eq!(slots[1].as_bytes(), response);
            }
        }
    }
}
