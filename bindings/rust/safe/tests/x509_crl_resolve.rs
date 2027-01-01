// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "x509-crl-resolve",
    tc_capability = "x509-crl-prepare-sha256",
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-signature-native-message",
    tc_capability = "x509-signature-native-digest"
))]

#[cfg(tc_capability = "x509-path-discover")]
use tiny_crypto_rust::x509::{
    path::{AnchorRecord, CandidateSource},
    revocation::discover,
};
#[cfg(not(tc_capability = "x509-path-discover"))]
use tiny_crypto_rust::x509::{
    path::{CertificateSource, SourceBudget, SourceError},
    revocation::discover_from_source as discover,
};
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        crl_index::{Index, RecordSlot},
        crl_preparation::{prepare, MatchSlot, PrepareLimits, Scratch, State, Storage, Target},
        name::NameWorkspace,
        path::{
            CertificateDer, PathCapacity, PathOptions, PathStorage, PathWorkspace, SearchWorkspace,
        },
        read_certificate,
        revocation::{
            Decision, DeltaPolicy, Options, OrderPolicy, Scratch as ResolveScratch, Workspace,
        },
        trust_anchor::TrustAnchor,
        CertificateWorkspace, NativeVerifier, SignatureBudget, SignatureInput, UtcTime,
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

#[test]
#[ignore = "requires the checked-out PKITS corpus"]
fn resolves_der_and_prepared_crls_for_the_held_path() {
    let directory = std::path::PathBuf::from(
        std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set TINY_CRYPTO_VECTOR_ROOT"),
    )
    .join("x509/nist/pkits");
    let read = |file| {
        let path = directory.join(file);
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    };
    let root = read("certs/TrustAnchorRootCertificate.crt");
    let issuer = read("certs/GoodCACert.crt");
    let good = read("certs/ValidCertificatePathTest1EE.crt");
    let revoked = read("certs/InvalidRevokedEETest3EE.crt");
    let root_crl = read("crls/TrustAnchorRootCRL.crl");
    let issuer_crl = read("crls/GoodCACRL.crl");
    let mut parser = CertificateWorkspace::<24, 32>::new();
    let root_cert = read_certificate(&root, LIMITS, &mut parser).unwrap();
    let mut anchor = TrustAnchor::new(root_cert.subject(), root_cert.public_key());
    anchor.allows_crl_signing = true;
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
    let at = UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap();
    let mut options = Options {
        signer_policy: PathOptions::new(at, LIMITS, 3, 8192, 10_000_000),
        max_candidate_bytes: 8192,
        delta_policy: DeltaPolicy::CompleteOnly,
        order_policy: OrderPolicy::Number,
        clock_skew_seconds: 0,
        max_age_seconds: 0,
        require_no_rev_avail_evidence: false,
    };
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut storage = [const { CertificateDer::new(&[]) }; 3];
    let mut verification = NativeVerifier::default();
    let good_path = discover(
        &good,
        source,
        &options.signer_policy,
        &mut validation,
        &mut search,
        &mut storage,
        |signed, key, budget| verification.verify_message(signed, key, budget),
    )
    .unwrap();
    assert_eq!(good_path.anchor_index(), 0);
    assert_eq!(good_path.evaluation_time(), at);
    assert_eq!(good_path.certificates()[0].as_bytes(), issuer);
    assert_eq!(
        good_path.certificates()[1].as_bytes().as_ptr(),
        good.as_ptr()
    );

    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut index = Index::new(&mut slots);
    for der in [&root_crl, &issuer_crl] {
        index
            .push_der(
                der,
                LIMITS,
                &mut parser,
                &mut tiny_crypto_rust::WorkBudget::new(10_000_000),
            )
            .unwrap();
    }
    let mut work = Workspace::<2, 4, 3, 32>::new();
    assert_eq!(
        good_path.check_crls(
            &index,
            &options,
            ResolveScratch {
                validation: &mut validation,
                search: &mut search,
                revocation: &mut work,
            },
            &mut SignatureBudget::new(10_000_000),
            |input, key, budget| match input {
                SignatureInput::Message(signed) => verification.verify_message(signed, key, budget),
                SignatureInput::Digest(_) => panic!("DER CRLs use the message callback"),
            }
        ),
        Ok(Decision::Good),
    );
    assert_eq!(
        good_path.check_crls(
            &index,
            &options,
            ResolveScratch {
                validation: &mut validation,
                search: &mut search,
                revocation: &mut Workspace::<1, 4, 3, 32>::new(),
            },
            &mut SignatureBudget::new(10_000_000),
            |_, _, _| panic!("capacity is checked before using the provider")
        ),
        Err(Error::Limit),
    );
    assert_eq!(
        good_path.check_crls(
            &Index::new(&mut []),
            &options,
            ResolveScratch {
                validation: &mut validation,
                search: &mut search,
                revocation: &mut work,
            },
            &mut SignatureBudget::new(10_000_000),
            |_, _, _| panic!("no CRL evidence")
        ),
        Err(Error::Unsupported),
    );

    assert_eq!(
        good_path.check_crls(
            &index,
            &options,
            ResolveScratch {
                validation: &mut validation,
                search: &mut search,
                revocation: &mut work,
            },
            &mut SignatureBudget::new(10_000_000),
            |_, _, _| Err(Error::Invalid),
        ),
        Err(Error::Invalid)
    );
    options.signer_policy.at = UtcTime::new(2027, 1, 1, 0, 0, 0).unwrap();
    assert_eq!(
        good_path.check_crls(
            &index,
            &options,
            ResolveScratch {
                validation: &mut validation,
                search: &mut search,
                revocation: &mut work,
            },
            &mut SignatureBudget::new(10_000_000),
            |_, _, _| panic!("time mismatch"),
        ),
        Err(Error::Argument)
    );
    options.signer_policy.at = at;

    let revoked_path = discover(
        &revoked,
        source,
        &options.signer_policy,
        &mut validation,
        &mut search,
        &mut storage,
        |signed, key, budget| verification.verify_message(signed, key, budget),
    )
    .unwrap();
    let revoked_cert = read_certificate(&revoked, LIMITS, &mut parser).unwrap();
    let targets = [Target::new(revoked_cert.serial(), revoked_cert.issuer())];
    let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
    let mut metadata = [0; 1024];
    let mut matches = [MatchSlot::new()];
    let prepared = prepare(
        &issuer_crl,
        &targets,
        PrepareLimits {
            parsing: LIMITS,
            max_input: 8192,
            max_read_bytes: 32768,
            max_reads: 8192,
            max_entries: 32,
        },
        Storage {
            state: &mut state,
            metadata: &mut metadata,
            matches: &mut matches,
        },
        &mut Scratch {
            window: &mut [0; 256],
            entry: &mut [0; 256],
            issuer: &mut [0; 256],
            parsing: &mut parser,
            names: NameWorkspace::new(&mut [0; 128], &mut [0; 128], &mut [0; 16]).unwrap(),
        },
        &mut tiny_crypto_rust::WorkBudget::new(10_000_000),
    )
    .unwrap();

    let expected = Decision::Revoked {
        certificate_index: 1,
        revoked_at: UtcTime::new(2010, 1, 1, 8, 30, 1).unwrap(),
        invalidity_date: None,
        reason: 1,
    };
    let mut mixed_slots = [RecordSlot::new(), RecordSlot::new()];
    let mut mixed = Index::new(&mut mixed_slots);
    mixed
        .push_der(
            &root_crl,
            LIMITS,
            &mut parser,
            &mut tiny_crypto_rust::WorkBudget::new(10_000_000),
        )
        .unwrap();
    mixed.push_prepared(&prepared).unwrap();
    let mut used_digest = false;
    assert_eq!(
        revoked_path.check_crls(
            &mixed,
            &options,
            ResolveScratch {
                validation: &mut validation,
                search: &mut search,
                revocation: &mut work,
            },
            &mut SignatureBudget::new(10_000_000),
            |input, key, budget| match input {
                SignatureInput::Message(signed) => verification.verify_message(signed, key, budget),
                SignatureInput::Digest(signed) => {
                    used_digest = true;
                    verification.verify_digest(signed, key, budget)
                }
            }
        ),
        Ok(expected),
    );
    assert!(used_digest);
}

#[test]
#[ignore = "requires the checked-out PKITS corpus"]
fn delegated_signer_can_be_covered_by_its_own_crl() {
    let directory = std::path::PathBuf::from(
        std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set TINY_CRYPTO_VECTOR_ROOT"),
    )
    .join("x509/nist/pkits");
    let read = |file| std::fs::read(directory.join(file)).unwrap();
    let root_der = read("certs/TrustAnchorRootCertificate.crt");
    let issuer = read("certs/indirectCRLCA4Cert.crt");
    let signer = read("certs/indirectCRLCA4cRLIssuerCert.crt");
    let target = read("certs/ValidcRLIssuerTest30EE.crt");
    let root_crl = read("crls/TrustAnchorRootCRL.crl");
    let signer_crl = read("crls/indirectCRLCA4cRLIssuerCRL.crl");
    let mut parser = CertificateWorkspace::<24, 32>::new();
    let root = read_certificate(&root_der, LIMITS, &mut parser).unwrap();
    let mut anchor = TrustAnchor::new(root.subject(), root.public_key());
    anchor.allows_crl_signing = true;
    let candidates = [
        CertificateDer::new(&issuer),
        CertificateDer::new(&signer),
        CertificateDer::new(&root_der),
    ];
    #[cfg(tc_capability = "x509-path-discover")]
    let anchors = [AnchorRecord::new(anchor)];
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
    let at = UtcTime::new(2024, 1, 1, 0, 0, 0).unwrap();
    let options = Options {
        signer_policy: PathOptions::new(at, LIMITS, 3, 8192, 10_000_000),
        max_candidate_bytes: 8192,
        delta_policy: DeltaPolicy::CompleteOnly,
        order_policy: OrderPolicy::Number,
        clock_skew_seconds: 0,
        max_age_seconds: 0,
        require_no_rev_avail_evidence: false,
    };
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut storage = [const { CertificateDer::new(&[]) }; 3];
    let mut verification = NativeVerifier::default();
    let path = discover(
        &target,
        source,
        &options.signer_policy,
        &mut validation,
        &mut search,
        &mut storage,
        |signed, key, budget| verification.verify_message(signed, key, budget),
    )
    .unwrap();
    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut index = Index::new(&mut slots);
    for der in [&root_crl, &signer_crl] {
        index
            .push_der(
                der,
                LIMITS,
                &mut parser,
                &mut tiny_crypto_rust::WorkBudget::new(10_000_000),
            )
            .unwrap();
    }
    assert_eq!(
        path.check_crls(
            &index,
            &options,
            ResolveScratch {
                validation: &mut validation,
                search: &mut search,
                revocation: &mut Workspace::<2, 4, 3, 32>::new(),
            },
            &mut SignatureBudget::new(10_000_000),
            |input, key, budget| match input {
                SignatureInput::Message(signed) => verification.verify_message(signed, key, budget),
                SignatureInput::Digest(_) => panic!("DER CRLs use the message callback"),
            }
        ),
        Ok(Decision::Good),
    );
}
