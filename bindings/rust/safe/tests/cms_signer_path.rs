// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "cms-signer-path-sha256",
    tc_capability = "cms-signed-data-der",
    tc_capability = "cms-signers-der",
    tc_capability = "twic-object-chuid-signed",
    tc_capability = "x509-trust-anchor-info",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "x509-signature-native-message",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "sha256"
))]

use std::{fs, path::PathBuf};
use tiny_crypto_rust::{
    cms::{
        path::{
            validate_prehashed, AnchorRecord, CandidateSource, CertificateDer, SearchWorkspace,
            SignerPathOptions, SignerPathRequest, SignerPathSignature, SignerWorkspace, Workspace,
        },
        read_signed_data_der, AttributeOids, EnvelopeEncoding, Signers, VerificationPolicy,
    },
    hash::Sha256,
    piv::objects::{Chuid, ChuidProfile, ContainerEncoding},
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

fn certificate_set(certificates: &[&[u8]]) -> Vec<u8> {
    let mut sorted = certificates.to_vec();
    sorted.sort();
    let contents = sorted.concat();
    let length = u16::try_from(contents.len()).unwrap();
    assert!(length >= 256);
    [b"\xa0\x82".as_slice(), &length.to_be_bytes(), &contents].concat()
}

#[test]
#[ignore = "requires the checked-out synthetic TWIC chain"]
fn discovers_a_real_signed_chuid_from_external_and_embedded_certificates() {
    let vectors = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root");
    let directory = PathBuf::from(vectors).join("twic/synthetic/nexgen");
    let read = |file| fs::read(directory.join(file)).unwrap();
    let chuid = read("signed-chuid.bin");
    let issuer = read("issuer.der");
    let signer = read("signer.der");
    let root = read("root.der");
    let anchors_der = read("trust-anchors.der");
    let signature = Chuid::read(
        &chuid,
        ContainerEncoding::Container,
        ChuidProfile::TwicSigned,
    )
    .unwrap()
    .signature
    .unwrap();
    let mut parse = Frames::<24>::new();
    let mut work = tiny_crypto_rust::WorkBudget::new(100_000);
    let envelope = read_signed_data_der(signature.cms, LIMITS, &mut parse, &mut work).unwrap();
    let mut signers = Signers::new(
        envelope.signers,
        EnvelopeEncoding::Der,
        LIMITS,
        &mut parse,
        &mut work,
    )
    .unwrap();
    let signer_info = signers.next(&mut parse, &mut work).unwrap().unwrap();
    let mut content_hash = Sha256::new().unwrap();
    for part in signature.signed_content {
        content_hash.update(part).unwrap();
    }
    let digest = content_hash.finalize().unwrap();
    let mut wrong_digest = digest;
    wrong_digest[0] ^= 1;

    let mut anchor_scratch = CertificateWorkspace::<24, 32>::new();
    let anchor = TrustAnchors::new(&anchors_der, LIMITS, &mut anchor_scratch)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let anchors = [AnchorRecord::new(anchor)];
    let external = [CertificateDer::new(&signer), CertificateDer::new(&issuer)];
    let issuer_only = [CertificateDer::new(&issuer)];
    let embedded = certificate_set(&[&issuer, &signer]);
    let embedded_root = certificate_set(&[&issuer, &signer, &root]);
    let request = SignerPathRequest {
        signer_info: signer_info.encoded,
        content_type_oid: envelope.content_type_oid,
        digest: &digest,
        certificates: None,
        signer_certificate: None,
    };
    let mut options = SignerPathOptions {
        path: PathOptions::new(
            UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap(),
            LIMITS,
            2,
            8192,
            10_000_000,
        ),
        verification: VerificationPolicy::default(),
        max_candidates: 4,
        max_candidate_bytes: 8192,
    };
    options.verification.attributes.oids = AttributeOids::PivTwic;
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
    let mut validation = PathWorkspace::new(capacity, &mut arena).unwrap();
    let mut search = SearchWorkspace::<2>::new();
    let mut workspace = SignerWorkspace::<4>::new();
    let mut provider = NativeVerifier::default();
    let mut run = |request, source, options: &SignerPathOptions<'_>| {
        let mut cms_checks = 0;
        let mut certificate_checks = 0;
        let path = validate_prehashed(
            request,
            source,
            options,
            Workspace {
                validation: &mut validation,
                search: &mut search,
                signer: &mut workspace,
                signature: &mut [],
            },
            |signed, key, budget| match signed {
                SignerPathSignature::Cms(digest) => {
                    cms_checks += 1;
                    provider.verify_digest(digest, key, budget)
                }
                SignerPathSignature::Certificate(message) => {
                    certificate_checks += 1;
                    provider.verify_message(message, key, budget)
                }
                _ => Err(tiny_crypto_rust::Error::Invalid),
            },
        )?;
        assert_eq!(path.anchor_index, 0);
        assert!(path.validation.work_used > 0);
        assert_eq!(cms_checks, 1);
        assert_eq!(certificate_checks, 2);
        assert!(path
            .certificates()
            .eq([issuer.as_slice(), signer.as_slice()]));
        Ok(())
    };
    let external_source = CandidateSource {
        candidates: &external,
        anchors: &anchors,
    };
    let embedded_source = CandidateSource {
        candidates: &[],
        anchors: &anchors,
    };
    assert_eq!(run(request, external_source, &options), Ok(()));
    assert_eq!(
        run(
            SignerPathRequest {
                certificates: envelope.certificates,
                ..request
            },
            CandidateSource {
                candidates: &issuer_only,
                anchors: &anchors
            },
            &options,
        ),
        Ok(())
    );
    assert_eq!(
        run(
            SignerPathRequest {
                certificates: Some(&embedded),
                ..request
            },
            embedded_source,
            &options
        ),
        Ok(())
    );
    assert_eq!(
        run(
            SignerPathRequest {
                certificates: Some(&embedded),
                signer_certificate: Some(&issuer),
                ..request
            },
            embedded_source,
            &options
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        run(
            SignerPathRequest {
                digest: &wrong_digest,
                ..request
            },
            external_source,
            &options
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        run(
            SignerPathRequest {
                certificates: Some(&embedded_root),
                ..request
            },
            CandidateSource {
                candidates: &[],
                anchors: &[]
            },
            &options
        ),
        Err(Error::Invalid)
    );
    options.max_candidates = 1;
    assert_eq!(run(request, external_source, &options), Err(Error::Limit));
    options.path.max_work = 2;
    assert_eq!(run(request, external_source, &options), Err(Error::Limit));
}
