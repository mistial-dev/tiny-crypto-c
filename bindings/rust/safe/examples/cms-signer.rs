// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate the signer of a detached-digest CMS SignedData and build its
//! certification path, using the vectors in `tests/vectors/cms/signer`.
//!
//! The application hashes its own content. The library checks the signed
//! attributes, the signature and the path to the configured anchor. This call
//! leaves revocation to the caller, as `x509-path` shows.

#[path = "support/vectors.rs"]
mod vectors;

use std::error::Error;
use tiny_crypto_rust::{
    cms::{
        path::{
            validate_prehashed, AnchorRecord, CandidateSource, SearchWorkspace, SignerPathOptions,
            SignerPathRequest, SignerPathSignature, SignerWorkspace, Workspace,
        },
        read_signed_data_der, EnvelopeEncoding, Signers, VerificationPolicy,
    },
    hash::Sha256,
    tlv::{Frames, Limits},
    x509::{
        path::{PathCapacity, PathOptions, PathStorage, PathWorkspace},
        trust_anchor::TrustAnchors,
        CertificateWorkspace, NativeVerifier, UtcTime,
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
    certificates: 2,
};
const MAX_WORK: usize = 10_000_000;

fn main() -> Result<(), Box<dyn Error>> {
    let directory = vectors::Vectors::open("cms/signer");
    let message = directory.read("signing.p7s")?;
    let anchors_der = directory.read("anchors.der")?;
    let content = b"signer rules";

    let mut parse = Frames::<24>::new();
    let mut parse_work = WorkBudget::new(MAX_WORK);
    let envelope = read_signed_data_der(&message, LIMITS, &mut parse, &mut parse_work)?;
    let mut signers = Signers::new(
        envelope.signers,
        EnvelopeEncoding::Der,
        LIMITS,
        &mut parse,
        &mut parse_work,
    )?;
    let signer = signers
        .next(&mut parse, &mut parse_work)?
        .ok_or("the message has no signer")?;

    let mut hash = Sha256::new()?;
    hash.update(content)?;
    let digest = hash.finalize()?;

    let mut anchor_workspace = CertificateWorkspace::<24, 32>::new();
    let anchor = TrustAnchors::new(&anchors_der, LIMITS, &mut anchor_workspace)?
        .next()
        .ok_or("the trust anchor list is empty")??;
    let anchors = [AnchorRecord::new(anchor)];
    // A device would take this from its trusted clock.
    let at = UtcTime::new(2026, 6, 1, 0, 0, 0)?;

    let mut arena: Vec<_> = (0..CAPACITY.storage_len()?)
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena)?;
    let mut search = SearchWorkspace::<2>::new();
    let mut signer_workspace = SignerWorkspace::<4>::new();
    let mut native = NativeVerifier::default();
    let path = validate_prehashed(
        SignerPathRequest {
            signer_info: signer.encoded,
            content_type_oid: envelope.content_type_oid,
            digest: &digest,
            certificates: envelope.certificates,
            signer_certificate: None,
        },
        CandidateSource {
            candidates: &[],
            anchors: &anchors,
        },
        &SignerPathOptions {
            path: PathOptions::new(at, LIMITS, 2, LIMITS.max_input, MAX_WORK),
            verification: VerificationPolicy::default(),
            max_candidates: 4,
            max_candidate_bytes: LIMITS.max_input,
        },
        Workspace {
            validation: &mut validation,
            search: &mut search,
            signer: &mut signer_workspace,
            signature: &mut [],
        },
        |signed, key, work| match signed {
            SignerPathSignature::Cms(digest) => native.verify_digest(digest, key, work),
            SignerPathSignature::Certificate(message) => native.verify_message(message, key, work),
            _ => Err(tiny_crypto_rust::Error::Unsupported),
        },
    )?;
    println!(
        "accepted the signer under anchor {} with {} certificate(s)",
        path.anchor_index,
        path.certificates().count()
    );
    Ok(())
}
