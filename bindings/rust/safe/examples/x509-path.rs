// SPDX-License-Identifier: GPL-2.0-or-later
//! Validate X.509 certification paths with required CRL evidence, using the
//! NIST PKITS certificates in `tests/vectors/x509/nist/pkits`.
//!
//! The application owns the trust anchor, the evaluation time and every buffer.
//! Workspaces borrow from the stack and the heap and are released on return.

#[path = "support/vectors.rs"]
mod vectors;

use std::error::Error;
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        crl_index::{Index, RecordSlot},
        path::{
            AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage,
            PathWorkspace, SearchWorkspace,
        },
        read_certificate,
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{Context, EvidencePolicy, Outcome, Policy, Scratch},
        trust_anchor::TrustAnchor,
        CertificateWorkspace, NativeVerifier, SignatureBudget, SignatureInput, UtcTime,
    },
    WorkBudget,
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

fn main() -> Result<(), Box<dyn Error>> {
    let pkits = vectors::Vectors::open("x509/nist/pkits");
    let root = pkits.read("certs/TrustAnchorRootCertificate.crt")?;
    let issuer = pkits.read("certs/GoodCACert.crt")?;
    let valid = pkits.read("certs/ValidCertificatePathTest1EE.crt")?;
    let revoked = pkits.read("certs/InvalidRevokedEETest3EE.crt")?;
    let root_crl = pkits.read("crls/TrustAnchorRootCRL.crl")?;
    let issuer_crl = pkits.read("crls/GoodCACRL.crl")?;

    // The trust decision: this root name and key, allowed to sign CRLs.
    let mut parser = CertificateWorkspace::<24, 32>::new();
    let root_certificate = read_certificate(&root, LIMITS, &mut parser)?;
    let mut anchor = TrustAnchor::new(root_certificate.subject(), root_certificate.public_key());
    anchor.allows_crl_signing = true;
    let anchors = [AnchorRecord::new(anchor)];
    let candidates = [CertificateDer::new(&root), CertificateDer::new(&issuer)];
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };

    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut crls = Index::new(&mut slots);
    let mut parse_work = WorkBudget::new(MAX_WORK);
    for crl in [&root_crl, &issuer_crl] {
        crls.push_der(crl, LIMITS, &mut parser, &mut parse_work)?;
    }

    // A device would take this from its trusted clock.
    let at = UtcTime::new(2026, 1, 1, 0, 0, 0)?;
    let context = Context::new(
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
            max_candidates: 2,
        },
    )?;

    let mut arena: Vec<_> = (0..CAPACITY.storage_len()?)
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena)?;
    let mut search = SearchWorkspace::<3>::new();
    let mut revocation_workspace = revocation::Workspace::<2, 4, 3, 32>::new();
    let mut native = NativeVerifier::default();

    for (certificate, expected_accept) in [(&valid, true), (&revoked, false)] {
        let mut held_path = [const { CertificateDer::new(&[]) }; 3];
        let result = context.authenticate(
            certificate,
            Scratch {
                validation: &mut validation,
                search: &mut search,
                held_path: &mut held_path,
                revocation: &mut revocation_workspace,
            },
            &mut SignatureBudget::new(MAX_WORK),
            |signed, key, work| match signed {
                SignatureInput::Message(message) => native.verify_message(message, key, work),
                SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
            },
        )?;
        match result {
            Outcome::Accepted(_) if expected_accept => println!("accepted the valid path"),
            Outcome::Rejected(reason) if !expected_accept => {
                println!("rejected the revoked certificate: {reason}");
            }
            Outcome::Accepted(_) => return Err("accepted a revoked certificate".into()),
            Outcome::Rejected(reason) => return Err(reason.into()),
        }
    }
    Ok(())
}
