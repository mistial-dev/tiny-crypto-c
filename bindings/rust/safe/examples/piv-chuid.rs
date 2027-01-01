// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate a card certificate and its signed CHUID with required CRL
//! evidence, using the synthetic TWIC NEXGEN card in
//! `tests/vectors/twic/synthetic/nexgen`.
//!
//! Reading the objects from a card and proving possession of the card key are
//! separate steps. See the PIV sections of `docs/rust-reference.md`.

#[path = "support/vectors.rs"]
mod vectors;

use std::error::Error;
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
            AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage,
            PathWorkspace, SearchWorkspace,
        },
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{Context, EvidencePolicy, OutcomeFor, Policy, Scratch},
        trust_anchor::TrustAnchors,
        CertificateWorkspace, NativeVerifier, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    WorkBudget,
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

fn main() -> Result<(), Box<dyn Error>> {
    let card_objects = vectors::Vectors::open("twic/synthetic/nexgen");
    let card_der = card_objects.read("card.der")?;
    let signed_chuid = card_objects.read("signed-chuid.bin")?;
    let issuer_der = card_objects.read("issuer.der")?;
    let root_der = card_objects.read("root.der")?;
    let issuer_crl = card_objects.read("issuer-crl.der")?;
    let root_crl = card_objects.read("root-crl.der")?;
    let anchors_der = card_objects.read("trust-anchors.der")?;

    let mut parser = CertificateWorkspace::<24, 32>::new();
    let mut anchor = TrustAnchors::new(&anchors_der, LIMITS, &mut parser)?
        .next()
        .ok_or("the trust anchor list is empty")??;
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

    let mut parse_work = WorkBudget::new(MAX_WORK);
    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut crls = Index::new(&mut slots);
    for crl in [&root_crl, &issuer_crl] {
        crls.push_der(crl, LIMITS, &mut parser, &mut parse_work)?;
    }

    // A reader would take this from its trusted clock.
    let at = UtcTime::new(2026, 1, 1, 0, 0, 0)?;
    let trust = Context::new(
        source,
        &crls,
        Policy {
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
        },
    )?;

    // The TWIC profile is an explicit choice of the application.
    let identity = read(
        &card_der,
        Profile::TwicNexgen,
        Usage::CardAuthentication,
        LIMITS,
        &mut parser,
        &mut parse_work,
    )?;

    let mut arena: Vec<_> = (0..CAPACITY.storage_len()?)
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena)?;
    let mut search = SearchWorkspace::<3>::new();
    let mut revocation_workspace = revocation::Workspace::<2, 4, 3, 32>::new();
    let mut held_path = [const { CertificateDer::new(&[]) }; 3];
    let mut signer_workspace = SignerWorkspace::<8>::new();
    let mut native = NativeVerifier::default();
    let mut verify = |signed: SignatureInput<'_>,
                      key: &PublicKey<'_>,
                      work: &mut SignatureBudget| match signed {
        SignatureInput::Message(message) => native.verify_message(message, key, work),
        SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
    };

    let card = match authenticate_card_certificate(
        identity,
        &trust,
        Scratch {
            validation: &mut validation,
            search: &mut search,
            held_path: &mut held_path,
            revocation: &mut revocation_workspace,
        },
        &mut SignatureBudget::new(MAX_WORK),
        &mut verify,
    )? {
        OutcomeFor::Accepted(card) => card,
        OutcomeFor::Rejected(reason) => return Err(reason.into()),
    };

    let chuid = match authenticate(
        Request {
            encoded: &signed_chuid,
            encoding: ContainerEncoding::Container,
            profile: ChuidProfile::TwicSigned,
        },
        &card,
        &trust,
        &Options {
            verification: Default::default(),
            max_candidate_bytes: LIMITS.max_input,
        },
        CmsScratch {
            trust: Scratch {
                validation: &mut validation,
                search: &mut search,
                held_path: &mut held_path,
                revocation: &mut revocation_workspace,
            },
            signer: &mut signer_workspace,
            signature: &mut [],
        },
        &mut SignatureBudget::new(MAX_WORK),
        &mut verify,
    )? {
        OutcomeFor::Accepted(chuid) => chuid,
        OutcomeFor::Rejected(reason) => return Err(reason.into()),
    };
    println!("authenticated CHUID, expires {}", chuid.chuid().expiration);
    Ok(())
}
