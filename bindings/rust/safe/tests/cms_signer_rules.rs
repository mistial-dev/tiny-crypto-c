// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Signer rules replayed from tests/vectors/cms/signer.
#![cfg(all(
    tc_capability = "cms-signer-path-sha256",
    tc_capability = "cms-signed-data-der",
    tc_capability = "cms-signers-der",
    tc_capability = "x509-trust-anchor-info",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "x509-signature-native-message",
    tc_capability = "p256-ecdsa-verify-prehashed",
    tc_capability = "sha256"
))]

use std::{fs, path::PathBuf};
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
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 8192,
    max_value: 8192,
    max_elements: 256,
    max_depth: 24,
};

fn vector(file: &str) -> Vec<u8> {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../tests/vectors"),
        PathBuf::from,
    );
    fs::read(root.join("cms/signer").join(file)).unwrap()
}

/// Build the path for the only signer of `file` under `verification`.
fn validate(file: &str, verification: VerificationPolicy) -> Result<(), Error> {
    let message = vector(file);
    let anchors_der = vector("anchors.der");
    let mut parse = Frames::<24>::new();
    let mut work = tiny_crypto_rust::WorkBudget::new(100_000);
    let envelope = read_signed_data_der(&message, LIMITS, &mut parse, &mut work)?;
    let mut signers = Signers::new(
        envelope.signers,
        EnvelopeEncoding::Der,
        LIMITS,
        &mut parse,
        &mut work,
    )?;
    let signer = signers.next(&mut parse, &mut work)?.unwrap();
    let mut hash = Sha256::new().unwrap();
    hash.update(b"signer rules").unwrap();
    let digest = hash.finalize().unwrap();

    let mut anchor_scratch = CertificateWorkspace::<24, 32>::new();
    let anchor = TrustAnchors::new(&anchors_der, LIMITS, &mut anchor_scratch)?
        .next()
        .unwrap()?;
    let anchors = [AnchorRecord::new(anchor)];
    let options = SignerPathOptions {
        path: PathOptions::new(
            UtcTime::new(2026, 6, 1, 0, 0, 0).unwrap(),
            LIMITS,
            2,
            8192,
            10_000_000,
        ),
        verification,
        max_candidates: 4,
        max_candidate_bytes: 8192,
    };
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
        certificates: 2,
    };
    let mut arena: Vec<_> = (0..capacity.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(capacity, &mut arena)?;
    let mut search = SearchWorkspace::<2>::new();
    let mut workspace = SignerWorkspace::<4>::new();
    let mut provider = NativeVerifier::default();
    validate_prehashed(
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
        &options,
        Workspace {
            validation: &mut validation,
            search: &mut search,
            signer: &mut workspace,
            signature: &mut [],
        },
        |signed, key, budget| match signed {
            SignerPathSignature::Cms(digest) => provider.verify_digest(digest, key, budget),
            SignerPathSignature::Certificate(message) => {
                provider.verify_message(message, key, budget)
            }
            _ => Err(tiny_crypto_rust::Error::Invalid),
        },
    )?;
    Ok(())
}

#[test]
fn signer_key_usage_must_allow_signing() {
    let default = VerificationPolicy::default();
    let mut opted_out = default;
    opted_out.allow_any_signer_key_usage = true;
    assert_eq!(validate("signing.p7s", default), Ok(()));
    assert_eq!(validate("key-agreement.p7s", default), Err(Error::Invalid));
    assert_eq!(validate("key-agreement.p7s", opted_out), Ok(()));
}

#[test]
fn signed_attributes_must_match_the_signer() {
    let default = VerificationPolicy::default();
    assert_eq!(validate("bound.p7s", default), Ok(()));
    assert_eq!(
        validate("certificate-mismatch.p7s", default),
        Err(Error::Invalid)
    );
}

#[cfg(tc_footgun_unchecked_signing_certificate)]
#[test]
fn unchecked_signing_certificate_skips_the_comparison() {
    let unchecked = VerificationPolicy::default().with_unchecked_signing_certificate();
    assert_eq!(validate("certificate-mismatch.p7s", unchecked), Ok(()));
    // RFC 6211 is compared under either policy.
    assert_eq!(
        validate("algorithm-mismatch.p7s", unchecked),
        Err(Error::Invalid)
    );
}
