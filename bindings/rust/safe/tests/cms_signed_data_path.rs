// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    any(
        tc_capability = "cms-signed-data-path-sha256",
        tc_capability = "cms-signed-data-path-sha384"
    ),
    tc_capability = "piv-object-security",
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
            validate_signed_data, AnchorRecord, CandidateSource, CertificateDer, MessagePart,
            SearchWorkspace, SignedDataPathRequest, SignerPathOptions, SignerPathSignature,
            SignerWorkspace, Workspace,
        },
        AttributeOids, VerificationPolicy,
    },
    piv::objects::{security::SecurityObject, Chuid, ChuidProfile, ContainerEncoding},
    tlv::Limits,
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

const CHUID: &[u8] = b"\x60\x86\x48\x01\x65\x03\x06\x01";
const SECURITY: &[u8] = b"\x2b\x1b\x01\x01\x01";
const SHA256: &[u8] = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01";

#[cfg(tc_capability = "cms-verify-ber")]
fn der_value(encoded: &[u8], tag: u8) -> (&[u8], &[u8]) {
    assert_eq!(encoded[0], tag);
    let first = encoded[1] as usize;
    let (header, length) = if first < 128 {
        (2, first)
    } else {
        let header = 2 + (first & 0x7f);
        let length = encoded[2..header]
            .iter()
            .fold(0, |value, &byte| (value << 8) | usize::from(byte));
        (header, length)
    };
    (
        &encoded[header..header + length],
        &encoded[header + length..],
    )
}

#[cfg(tc_capability = "cms-verify-ber")]
fn chunk_attached_content(encoded: &[u8]) -> Vec<u8> {
    let (content_info, _) = der_value(encoded, 0x30);
    let (_, wrapper) = der_value(content_info, 0x06);
    let (wrapper_contents, _) = der_value(wrapper, 0xa0);
    let (signed_data, _) = der_value(wrapper_contents, 0x30);
    let (_, digest_set) = der_value(signed_data, 0x02);
    let (_, encapsulated) = der_value(digest_set, 0x31);
    let (encapsulated_contents, signers) = der_value(encapsulated, 0x30);
    let (_, econtent) = der_value(encapsulated_contents, 0x06);
    let (attached, _) = der_value(econtent, 0xa0);
    let (content, _) = der_value(attached, 0x04);
    // Preserve SignerInfo bytes. Only the enveloped OCTET STRING is re-encoded.
    let mut ber = [0x30, 0x80].to_vec();
    ber.extend_from_slice(&content_info[..content_info.len() - wrapper.len()]);
    ber.extend_from_slice(&[0xa0, 0x80, 0x30, 0x80]);
    ber.extend_from_slice(&signed_data[..signed_data.len() - encapsulated.len()]);
    ber.extend_from_slice(&[0x30, 0x80]);
    ber.extend_from_slice(&encapsulated_contents[..encapsulated_contents.len() - econtent.len()]);
    ber.extend_from_slice(&[0xa0, 0x80, 0x24, 0x80]);
    for part in content.chunks(97) {
        ber.extend_from_slice(&[0x04, u8::try_from(part.len()).unwrap()]);
        ber.extend_from_slice(part);
    }
    ber.extend_from_slice(&[0; 6]);
    ber.extend_from_slice(signers);
    ber.extend_from_slice(&[0; 6]);
    ber
}

#[test]
#[ignore = "requires the checked-out synthetic TWIC chain"]
fn authenticates_attached_and_detached_content() {
    let vectors = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root");
    let directory = PathBuf::from(vectors).join("twic/synthetic/nexgen");
    let read = |file| fs::read(directory.join(file)).unwrap();
    let chuid = read("signed-chuid.bin");
    let security = read("piv-security.bin");
    let issuer = read("issuer.der");
    let signer = read("signer.der");
    let anchors_der = read("trust-anchors.der");

    let signature = Chuid::read(
        &chuid,
        ContainerEncoding::Container,
        ChuidProfile::TwicSigned,
    )
    .unwrap()
    .signature
    .unwrap();
    let detached_content = signature.signed_content.map(MessagePart::new);
    let mut altered_content = signature.signed_content[0].to_vec();
    altered_content[0] ^= 1;
    let altered_parts = [
        MessagePart::new(&altered_content),
        MessagePart::new(signature.signed_content[1]),
    ];
    let security = SecurityObject::read(&security, ContainerEncoding::Container).unwrap();
    let mut unlisted_digest = signature.cms.to_vec();
    let listed_oid = unlisted_digest
        .windows(SHA256.len())
        .position(|window| window == SHA256)
        .unwrap();
    // Change digestAlgorithms to list SHA-384 in place of SHA-256.
    unlisted_digest[listed_oid + SHA256.len() - 1] = 2;
    #[cfg(tc_capability = "cms-verify-ber")]
    let ber = chunk_attached_content(security.cms);

    let mut anchor_scratch = CertificateWorkspace::<24, 32>::new();
    let anchor = TrustAnchors::new(&anchors_der, LIMITS, &mut anchor_scratch)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let anchors = [AnchorRecord::new(anchor)];
    let external = [CertificateDer::new(&signer), CertificateDer::new(&issuer)];
    let issuer_only = [CertificateDer::new(&issuer)];
    let detached = SignedDataPathRequest {
        encoded: signature.cms,
        signer_index: 0,
        expected_content_type_oid: CHUID,
        detached_content: &detached_content,
        signer_certificate: None,
    };
    let attached = SignedDataPathRequest {
        encoded: security.cms,
        expected_content_type_oid: SECURITY,
        detached_content: &[],
        ..detached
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
        let path = validate_signed_data(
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
        candidates: &issuer_only,
        anchors: &anchors,
    };
    if !cfg!(tc_capability = "cms-signed-data-path-sha256") {
        // SHA-256 is compiled for the native verifier and public hash API.
        assert_eq!(
            run(detached, embedded_source, &options),
            Err(Error::Unsupported)
        );
        assert_eq!(
            run(attached, external_source, &options),
            Err(Error::Unsupported)
        );
        return;
    }
    assert_eq!(run(detached, embedded_source, &options), Ok(()));
    assert_eq!(run(attached, external_source, &options), Ok(()));
    assert_eq!(
        run(
            SignedDataPathRequest {
                encoded: &unlisted_digest,
                ..detached
            },
            embedded_source,
            &options,
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        run(
            SignedDataPathRequest {
                detached_content: &altered_parts,
                ..detached
            },
            embedded_source,
            &options
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        run(
            SignedDataPathRequest {
                detached_content: &detached_content,
                ..attached
            },
            external_source,
            &options
        ),
        Err(Error::NativeFailure)
    );
    assert_eq!(
        run(
            SignedDataPathRequest {
                signer_index: 1,
                ..attached
            },
            external_source,
            &options
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        run(
            SignedDataPathRequest {
                expected_content_type_oid: CHUID,
                ..attached
            },
            external_source,
            &options
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        run(
            SignedDataPathRequest {
                signer_certificate: Some(&issuer),
                ..detached
            },
            embedded_source,
            &options
        ),
        Err(Error::Invalid)
    );
    #[cfg(tc_capability = "cms-verify-ber")]
    {
        let request = SignedDataPathRequest {
            encoded: &ber,
            ..attached
        };
        assert_eq!(run(request, external_source, &options), Err(Error::Invalid));
        options.verification.signer = tiny_crypto_rust::cms::SignerEncoding::Ber;
        assert_eq!(run(request, external_source, &options), Ok(()));
    }
}
