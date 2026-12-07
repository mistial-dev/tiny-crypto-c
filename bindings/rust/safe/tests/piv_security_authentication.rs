// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "piv-security-authenticate",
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

#[path = "support/security_cms.rs"]
mod security_cms;
use security_cms::der_value;

use tiny_crypto_rust::{
    cms::path::{
        trust::{Options, Scratch as CmsScratch},
        SignerWorkspace,
    },
    piv::{
        certificate_profile::{read, Profile, Usage},
        chuid_authentication::{authenticate, authenticate_card_certificate, Request},
        objects::{ChuidProfile, ContainerEncoding},
        security_authentication as security,
    },
    tlv::Limits,
    x509::{
        crl_index::{Index, RecordSlot},
        path::{
            AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage,
            PathWorkspace, SearchWorkspace,
        },
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{Context, Evidence, EvidencePolicy, OutcomeFor, Policy, Scratch},
        trust_anchor::TrustAnchors,
        CertificateWorkspace, NativeVerifier, PublicKey, SignatureBudget, SignatureInput, UtcTime,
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
fn replays_signed_security_objects() {
    replay("legacy", Profile::TwicLegacy);
    replay("nexgen", Profile::TwicNexgen);
}

fn replay(profile_name: &str, profile: Profile) {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root");
    let directory = std::path::PathBuf::from(root)
        .join("twic/synthetic")
        .join(profile_name);
    let read_file = |name| std::fs::read(directory.join(name)).unwrap();
    let card_der = read_file("card.der");
    let signed_chuid = read_file("signed-chuid.bin");
    let signer_der = read_file("signer.der");
    let security_object = read_file("security.bin");
    let other_security_object = match profile {
        Profile::TwicLegacy => read_file("../nexgen/security.bin"),
        Profile::TwicNexgen => read_file("../legacy/security.bin"),
        _ => unreachable!(),
    };
    #[cfg(tc_piv_security_digest)]
    let fingerprint = read_file("fingerprint.bin");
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
    let identity = read(
        &card_der,
        profile,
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
    let mut verifier = |signed: SignatureInput<'_>,
                        key: &PublicKey<'_>,
                        work: &mut SignatureBudget| {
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
    macro_rules! scratch {
        () => {
            CmsScratch {
                trust: Scratch {
                    validation: &mut validation,
                    search: &mut search,
                    held_path: &mut held_path,
                    revocation: &mut revocation,
                },
                signer: &mut signer,
                signature: &mut [],
            }
        };
    }
    let OutcomeFor::Accepted(chuid) = authenticate(
        Request {
            encoded: &signed_chuid,
            encoding: ContainerEncoding::Container,
            profile: ChuidProfile::TwicSigned,
        },
        &card,
        &content_trust,
        &options,
        scratch!(),
        &mut SignatureBudget::new(MAX_WORK),
        &mut verifier,
    )
    .unwrap() else {
        panic!("fixture CHUID requires accepted CRL evidence");
    };

    let mut budget = SignatureBudget::new(MAX_WORK);
    let OutcomeFor::Accepted(verified) = security::authenticate(
        &chuid,
        security::Request {
            encoded: &security_object,
            encoding: ContainerEncoding::Container,
        },
        &options,
        &mut [],
        scratch!(),
        &mut budget,
        &mut verifier,
    )
    .unwrap() else {
        panic!("fixture Security Object requires accepted CRL evidence");
    };
    assert_eq!(verified.signer().der(), signer_der);
    assert_eq!(verified.signer().evidence(), Evidence::Covered);
    assert_eq!(verified.encoded(), security_object);
    let (lds, trailing) = der_value(verified.content_octets(), 0x04);
    assert!(trailing.is_empty());
    assert!(core::ptr::eq(verified.lds_der(), lds));

    #[cfg(tc_piv_security_digest)]
    {
        use security::{DataPart, DigestCheck};
        use tiny_crypto_rust::tlv::Frames;

        let (value, _) = der_value(&fingerprint, 0x53);
        let (first, second) = value.split_at(value.len() / 2);
        let expected = match profile {
            #[cfg(tc_capability = "piv-security-digest-sha1")]
            Profile::TwicLegacy => Ok(DigestCheck::Match),
            #[cfg(tc_capability = "piv-security-digest-sha256")]
            Profile::TwicNexgen => Ok(DigestCheck::Match),
            _ => Err(Error::Unsupported),
        };
        let mut frames = Frames::<24>::new();
        assert_eq!(
            verified.check_digest(
                0x2003,
                &[DataPart::new(first), DataPart::new(second)],
                &mut frames,
                &mut budget,
            ),
            expected
        );
        if expected == Ok(DigestCheck::Match) {
            assert_eq!(
                verified.check_digest(
                    0x2003,
                    &[DataPart::new(first), DataPart::new(b"changed")],
                    &mut frames,
                    &mut budget,
                ),
                Ok(DigestCheck::Mismatch)
            );
        }
        assert_eq!(
            verified.check_digest(0xffff, &[DataPart::new(value)], &mut frames, &mut budget),
            Ok(DigestCheck::Unmapped)
        );
        assert_eq!(
            verified.check_digest(
                0x2003,
                &[DataPart::new(value)],
                &mut frames,
                &mut SignatureBudget::new(0),
            ),
            Err(Error::Limit)
        );
    }

    let value_offset = |bytes: &[u8]| bytes.as_ptr() as usize - security_object.as_ptr() as usize;
    let (body, _) = der_value(&security_object, 0x53);
    let (mapping, signed) = der_value(body, 0xba);
    let (cms, _) = der_value(signed, 0xbb);
    let mut wrong_map = security_object.clone();
    // Change a valid group number without changing the attached, signed LDS.
    wrong_map[value_offset(mapping)] = 1;
    let mut wrong_content = security_object.clone();
    // Modify a digest octet inside the signed LDS while preserving CMS framing.
    wrong_content[value_offset(lds) + lds.len() - 1] ^= 1;
    let mut wrong_signature = security_object.clone();
    wrong_signature[value_offset(cms) + cms.len() - 1] ^= 1;
    // Remove attached content while keeping the LDS content type and SignerInfo.
    let detached = security_container(mapping, &without_attached_content(cms));
    for input in [&wrong_map, &wrong_content, &wrong_signature, &detached] {
        let result = security::authenticate(
            &chuid,
            security::Request {
                encoded: input,
                encoding: ContainerEncoding::Container,
            },
            &options,
            &mut [],
            scratch!(),
            &mut SignatureBudget::new(MAX_WORK),
            &mut verifier,
        );
        assert!(matches!(result, Err(Error::Invalid)), "{:?}", result.err());
    }

    let other = security::authenticate(
        &chuid,
        security::Request {
            encoded: &other_security_object,
            encoding: ContainerEncoding::Container,
        },
        &options,
        &mut [],
        scratch!(),
        &mut SignatureBudget::new(MAX_WORK),
        &mut verifier,
    );
    assert!(matches!(other, Err(Error::Invalid)), "{:?}", other.err());

    #[cfg(tc_capability = "cms-verify-ber")]
    {
        use tiny_crypto_rust::cms::SignerEncoding;

        let ber = security_container(mapping, &security_cms::chunk_attached_content(cms));
        let request = || security::Request {
            encoded: &ber,
            encoding: ContainerEncoding::Container,
        };
        assert!(matches!(
            security::authenticate(
                &chuid,
                request(),
                &options,
                &mut [],
                scratch!(),
                &mut SignatureBudget::new(MAX_WORK),
                &mut verifier,
            ),
            Err(Error::Invalid)
        ));

        let mut ber_options = options;
        ber_options.verification.signer = SignerEncoding::Ber;
        let short = security::authenticate(
            &chuid,
            request(),
            &ber_options,
            &mut [],
            scratch!(),
            &mut SignatureBudget::new(MAX_WORK),
            &mut verifier,
        );
        assert!(matches!(short, Err(Error::Limit)), "{:?}", short.err());
        let mut buffer = [0; 512];
        let buffer_start = buffer.as_ptr();
        let OutcomeFor::Accepted(joined) = security::authenticate(
            &chuid,
            request(),
            &ber_options,
            &mut buffer,
            scratch!(),
            &mut SignatureBudget::new(MAX_WORK),
            &mut verifier,
        )
        .unwrap() else {
            panic!("expected authenticated BER content");
        };
        assert_eq!(joined.lds_der(), lds);
        assert_eq!(joined.lds_der().as_ptr(), buffer_start);
    }
}

fn field(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length = parts.iter().map(|part| part.len()).sum::<usize>();
    let mut output = vec![tag];
    if length < 128 {
        output.push(u8::try_from(length).unwrap());
    } else if length < 256 {
        output.extend_from_slice(&[0x81, u8::try_from(length).unwrap()]);
    } else {
        output.push(0x82);
        output.extend_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
    }
    for part in parts {
        output.extend_from_slice(part);
    }
    output
}

fn security_container(mapping: &[u8], cms: &[u8]) -> Vec<u8> {
    field(
        0x53,
        &[&field(0xba, &[mapping]), &field(0xbb, &[cms]), &[0xfe, 0]],
    )
}

fn without_attached_content(encoded: &[u8]) -> Vec<u8> {
    let (content_info, _) = der_value(encoded, 0x30);
    let (_, wrapper) = der_value(content_info, 0x06);
    let (inner, _) = der_value(wrapper, 0xa0);
    let (signed_data, _) = der_value(inner, 0x30);
    let (_, digest_set) = der_value(signed_data, 0x02);
    let (_, encapsulated) = der_value(digest_set, 0x31);
    let (content, signers) = der_value(encapsulated, 0x30);
    let (_, attached) = der_value(content, 0x06);
    let no_content = field(0x30, &[&content[..content.len() - attached.len()]]);
    let signed_data = field(
        0x30,
        &[
            &signed_data[..signed_data.len() - encapsulated.len()],
            &no_content,
            signers,
        ],
    );
    field(
        0x30,
        &[
            &content_info[..content_info.len() - wrapper.len()],
            &field(0xa0, &[&signed_data]),
        ],
    )
}
