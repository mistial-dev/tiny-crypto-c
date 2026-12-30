// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_cms_verify)]

use tiny_crypto_rust::{
    cms::{SignatureWorkspace, SignerVerification, VerificationPolicy},
    tlv::{Frames, Limits},
    x509::{AlgorithmIdentifier, DigestSignature, PublicKey, PublicKeyKind, SignatureBudget},
    DigestAlgorithm, Error,
};

const DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const LIMITS: Limits = Limits {
    max_input: 8192,
    max_value: 8192,
    max_elements: 1024,
    max_depth: 24,
};

// Minimal version 3 SignerInfo for testing the callback contract.
const SIGNER: &[u8] = b"\x30\x25\x02\x01\x03\x80\x01\xaa\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x04\x01\x01";
#[cfg(tc_cms_verify_digest)]
const ABC_SHA256: &[u8; 32] =
    b"\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23\xb0\x03\x61\xa3\x96\x17\x7a\x9c\xb4\x10\xff\x61\xf2\x00\x15\xad";

fn key() -> PublicKey<'static> {
    PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",
            parameters: Some(b"\x05\x00"),
        },
        kind: PublicKeyKind::Rsa {
            modulus: b"\x0c\xa1",
            exponent: b"\x11",
            pss_only: false,
        },
        encoded_key: b"\x30\x07\x02\x02\x0c\xa1\x02\x01\x11",
        bits: core::num::NonZeroU32::new(12),
    }
}

fn fixture_request() -> SignerVerification<'static> {
    SignerVerification {
        signer_info: SIGNER,
        content_type_oid: DATA,
        key: key(),
        signer_certificate: None,
        policy: VerificationPolicy::default(),
        limits: LIMITS,
    }
}

#[cfg(tc_cms_verify_digest)]
#[test]
fn prehashed_signature_is_lent_once_and_charged() {
    let mut request = fixture_request();
    let mut frames = Frames::<24>::new();
    let mut workspace = SignatureWorkspace {
        frames: &mut frames,
        signature: &mut [],
    };
    let mut budget = SignatureBudget::new(4096);
    let mut calls = 0;
    request
        .verify_digest(
            ABC_SHA256,
            &mut workspace,
            &mut budget,
            |signed, public, work| {
                calls += 1;
                assert_eq!(signed.digest, ABC_SHA256);
                assert_eq!(
                    signed.algorithm,
                    DigestSignature::RsaPkcs1v15 {
                        hash: DigestAlgorithm::Sha256
                    }
                );
                assert_eq!(signed.signature, [1]);
                assert_eq!(*public, key());
                work.charge(5)
            },
        )
        .unwrap();
    assert_eq!(calls, 1);
    assert!(budget.remaining() < 4091);
    assert_eq!(
        request.verify_digest(ABC_SHA256, &mut workspace, &mut budget, |_, _, _| Err(
            Error::Invalid
        )),
        Err(Error::Invalid)
    );
    request.content_type_oid = b"\x2a\x03";
    assert_eq!(
        request.verify_digest(ABC_SHA256, &mut workspace, &mut budget, |_, _, _| panic!()),
        Err(Error::Invalid)
    );
    assert_eq!(
        request.verify_digest(
            ABC_SHA256,
            &mut workspace,
            &mut SignatureBudget::new(0),
            |_, _, _| panic!(),
        ),
        Err(Error::Limit)
    );
}

#[cfg(tc_cms_verify_content)]
#[test]
fn content_uses_only_the_selected_signer_digests() {
    use tiny_crypto_rust::cms::Content;
    let cases: &[(bool, DigestAlgorithm, &[u8], &[u8])] = &[
        (
            cfg!(tc_capability = "cms-verify-content-sha1"),
            DigestAlgorithm::Sha1,
            b"\x30\x07\x06\x05\x2b\x0e\x03\x02\x1a",
            b"\xa9\x99\x3e\x36\x47\x06\x81\x6a\xba\x3e\x25\x71\x78\x50\xc2\x6c\x9c\xd0\xd8\x9d",
        ),
        (
            cfg!(tc_capability = "cms-verify-content-sha224"),
            DigestAlgorithm::Sha224,
            b"\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x04",
            b"\x23\x09\x7d\x22\x34\x05\xd8\x22\x86\x42\xa4\x77\xbd\xa2\x55\xb3\x2a\xad\xbc\xe4\xbd\xa0\xb3\xf7\xe3\x6c\x9d\xa7",
        ),
        (
            cfg!(tc_capability = "cms-verify-content-sha256"),
            DigestAlgorithm::Sha256,
            b"\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01",
            b"\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23\xb0\x03\x61\xa3\x96\x17\x7a\x9c\xb4\x10\xff\x61\xf2\x00\x15\xad",
        ),
        (
            cfg!(tc_capability = "cms-verify-content-sha384"),
            DigestAlgorithm::Sha384,
            b"\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02",
            b"\xcb\x00\x75\x3f\x45\xa3\x5e\x8b\xb5\xa0\x3d\x69\x9a\xc6\x50\x07\x27\x2c\x32\xab\x0e\xde\xd1\x63\x1a\x8b\x60\x5a\x43\xff\x5b\xed\x80\x86\x07\x2b\xa1\xe7\xcc\x23\x58\xba\xec\xa1\x34\xc8\x25\xa7",
        ),
        (
            cfg!(tc_capability = "cms-verify-content-sha512"),
            DigestAlgorithm::Sha512,
            b"\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03",
            b"\xdd\xaf\x35\xa1\x93\x61\x7a\xba\xcc\x41\x73\x49\xae\x20\x41\x31\x12\xe6\xfa\x4e\x89\xa9\x7e\xa2\x0a\x9e\xee\xe6\x4b\x55\xd3\x9a\x21\x92\x99\x2a\x27\x4f\xc1\xa8\x36\xba\x3c\x23\xa3\xfe\xeb\xbd\x45\x4d\x44\x23\x64\x3c\xe8\x0e\x2a\x9a\xc9\x4f\xa5\x4c\xa4\x9f",
        ),
    ];
    let mut frames = Frames::<24>::new();
    let mut workspace = SignatureWorkspace {
        frames: &mut frames,
        signature: &mut [],
    };
    for &(selected, hash, algorithm, expected_digest) in cases {
        let mut output = [0xa5; 65];
        let mut digest =
            |input: &[u8], output: &mut [u8], budget: &mut tiny_crypto_rust::WorkBudget| {
                tiny_crypto_rust::cms::content_digest(
                    input,
                    hash,
                    LIMITS,
                    workspace.frames,
                    budget,
                    output,
                )
                .map(|bytes| assert_eq!(bytes, expected_digest))
            };
        let input = b"\x04\x03abc";
        let mut work = tiny_crypto_rust::WorkBudget::new(4096);
        if selected {
            assert_eq!(
                digest(input, &mut output[..expected_digest.len() - 1], &mut work),
                Err(Error::Limit)
            );
            assert_eq!(
                digest(
                    input,
                    &mut output,
                    &mut tiny_crypto_rust::WorkBudget::new(0)
                ),
                Err(Error::Limit)
            );
            assert_eq!(
                digest(b"\x05\x00", &mut output, &mut work),
                Err(Error::Invalid)
            );
            assert_eq!(output, [0xa5; 65]);
            assert_eq!(digest(input, &mut output, &mut work), Ok(()));
            assert_eq!(&output[..expected_digest.len()], expected_digest);
            assert!(output[expected_digest.len()..]
                .iter()
                .all(|&byte| byte == 0xa5));
            #[cfg(tc_capability = "cms-verify-ber")]
            assert_eq!(
                digest(b"\x24\x80\x04\x01a\x04\x02bc\0\0", &mut output, &mut work),
                Ok(())
            );
        } else {
            assert_eq!(
                digest(input, &mut output, &mut work),
                Err(Error::Unsupported)
            );
            assert_eq!(output, [0xa5; 65]);
        }
        let body = [
            b"\x02\x01\x03\x80\x01\xaa".as_slice(),
            algorithm,
            b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x04\x01\x01",
        ]
        .concat();
        let mut encoded = vec![0x30, u8::try_from(body.len()).unwrap()];
        encoded.extend(body);
        let request = SignerVerification {
            signer_info: &encoded,
            ..fixture_request()
        };
        let mut called = false;
        let result = request.verify_content(
            Content::Bytes(b"abc"),
            &mut workspace,
            &mut SignatureBudget::new(4096),
            |signed, public, _| {
                called = true;
                assert_eq!(signed.digest, expected_digest);
                assert_eq!(signed.algorithm, DigestSignature::RsaPkcs1v15 { hash });
                assert_eq!(signed.signature, [1]);
                assert_eq!(*public, key());
                Ok(())
            },
        );
        if selected {
            assert_eq!(result, Ok(()));
            assert!(called);
        } else {
            assert_eq!(result, Err(Error::Unsupported));
            assert!(!called);
        }
    }
}

#[cfg(all(
    tc_capability = "cms-verify-ber",
    tc_capability = "cms-verify-content-sha256",
    tc_capability = "cms-verify-digest-sha256",
    tc_capability = "cms-signed-data-ber",
    tc_capability = "cms-signers-ber",
    tc_capability = "piv-object-chuid-legacy",
    tc_capability = "piv-object-security",
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "p256-ecdsa-verify-prehashed",
    tc_capability = "tlv-tree-der",
    tc_capability = "sha256"
))]
#[test]
#[ignore = "requires the checked-out PIV SD 33 captures"]
fn sd33_chuid_and_attached_security_object_authenticate() {
    use std::{env, fs, path::PathBuf};
    use tiny_crypto_rust::{
        cms::{
            read_signed_data_ber, AttributeOids, Content, EnvelopeEncoding, SignerEncoding, Signers,
        },
        hash::Sha256,
        piv::objects::{security::SecurityObject, Chuid, ChuidProfile, ContainerEncoding},
        tlv::Der,
        x509::{read_certificate, CertificateWorkspace, NativeVerifier},
    };
    let root = PathBuf::from(env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"))
        .join("piv/sd33/card03");
    let chuid = fs::read(root.join("chuid_5FC102.bin")).unwrap();
    let security = fs::read(root.join("security_object_5FC106.bin")).unwrap();
    let chuid = Chuid::read(
        &chuid,
        ContainerEncoding::Container,
        ChuidProfile::PivSp80073_4,
    )
    .unwrap()
    .signature
    .unwrap();
    let security = SecurityObject::read(&security, ContainerEncoding::Container).unwrap();
    let mut frames = Frames::<24>::new();
    let mut parse_work = tiny_crypto_rust::WorkBudget::new(100_000);
    let detached = read_signed_data_ber(chuid.cms, LIMITS, &mut frames, &mut parse_work).unwrap();
    let attached =
        read_signed_data_ber(security.cms, LIMITS, &mut frames, &mut parse_work).unwrap();
    let certificates = Der::read_tree(detached.certificates.unwrap(), LIMITS, &mut frames)
        .unwrap()
        .value();
    let certificate_der = Der::read_tree(certificates, LIMITS, &mut frames)
        .unwrap()
        .encoded();
    let mut certificate_scratch = CertificateWorkspace::<24, 24>::new();
    let certificate = read_certificate(certificate_der, LIMITS, &mut certificate_scratch).unwrap();
    let mut verifier = NativeVerifier::default();
    let mut policy = VerificationPolicy {
        signer: SignerEncoding::Ber,
        ..VerificationPolicy::default()
    };
    policy.attributes.oids = AttributeOids::Piv;

    for (envelope, is_detached) in [(detached, true), (attached, false)] {
        let mut signers = Signers::new(
            envelope.signers,
            EnvelopeEncoding::Ber,
            LIMITS,
            &mut frames,
            &mut parse_work,
        )
        .unwrap();
        let signer = signers.next(&mut frames, &mut parse_work).unwrap().unwrap();
        let request = SignerVerification {
            signer_info: signer.encoded,
            content_type_oid: envelope.content_type_oid,
            key: certificate.public_key(),
            signer_certificate: Some(certificate_der),
            policy,
            limits: LIMITS,
        };
        let mut workspace = SignatureWorkspace {
            frames: &mut frames,
            signature: &mut [0; 128],
        };
        let mut budget = SignatureBudget::new(20_000_000);
        let mut verify = |signed: &tiny_crypto_rust::x509::SignedDigest<'_>,
                          key: &PublicKey<'_>,
                          budget: &mut SignatureBudget| {
            verifier.verify_digest(signed, key, budget)
        };
        if is_detached {
            let mut hash = Sha256::new().unwrap();
            for part in chuid.signed_content {
                hash.update(part).unwrap();
            }
            let mut digest = hash.finalize().unwrap();
            assert_eq!(
                request.verify_digest(&digest, &mut workspace, &mut budget, &mut verify),
                Ok(())
            );
            digest[0] ^= 1;
            assert_eq!(
                request.verify_digest(&digest, &mut workspace, &mut budget, &mut verify),
                Err(Error::Invalid)
            );
        } else {
            let content = envelope.content.unwrap();
            assert_eq!(
                request.verify_content(
                    Content::EncodedOctets(content),
                    &mut workspace,
                    &mut budget,
                    &mut verify,
                ),
                Ok(())
            );
        }
    }
}

/// One DER TLV with a definite length.
#[cfg(tc_cms_verify_content)]
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let length = u16::try_from(body.len()).unwrap().to_be_bytes();
    let mut out = vec![tag];
    match body.len() {
        0..=127 => out.push(length[1]),
        128..=255 => out.extend([0x81, length[1]]),
        _ => out.extend([0x82, length[0], length[1]]),
    }
    out.extend(body);
    out
}

/// EdDSA and ML-DSA sign the attributes, which reach the callback as the SET
/// tag followed by the received contents (RFC 8419, RFC 9882).
#[cfg(tc_cms_verify_content)]
#[test]
fn message_schemes_lend_signed_attributes_in_two_parts() {
    use tiny_crypto_rust::x509::SignatureInput;

    const SHA512_ABC: [u8; 64] = [
        0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41,
        0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55,
        0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3,
        0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f,
        0xa5, 0x4c, 0xa4, 0x9f,
    ];
    const SHA512: &[u8] = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03";
    let attribute = |id: u8, value: Vec<u8>| {
        let oid = tlv(0x06, &[b"\x2a\x86\x48\x86\xf7\x0d\x01\x09", &[id]]);
        tlv(0x30, &[&oid, &tlv(0x31, &[&value])])
    };
    let attributes = [
        attribute(3, tlv(0x06, &[DATA])),
        attribute(4, tlv(0x04, &[&SHA512_ABC])),
    ]
    .concat();
    let cases: &[(&[u8], PublicKeyKind<'_>, usize, usize)] = &[
        #[cfg(feature = "ed25519")]
        (b"\x2b\x65\x70", PublicKeyKind::Ed25519, 32, 64),
        #[cfg(feature = "ml-dsa-44")]
        (
            b"\x60\x86\x48\x01\x65\x03\x04\x03\x11",
            PublicKeyKind::MlDsa44,
            1312,
            2420,
        ),
    ];
    for &(oid, kind, key_bytes, signature_bytes) in cases {
        let signature = vec![0x5a; signature_bytes];
        let signer_info = tlv(
            0x30,
            &[
                b"\x02\x01\x03\x80\x01\xaa",
                &tlv(0x30, &[SHA512]),
                &tlv(0xa0, &[&attributes]),
                &tlv(0x30, &[&tlv(0x06, &[oid])]),
                &tlv(0x04, &[&signature]),
            ],
        );
        let encoded_key = vec![0x21; key_bytes];
        let request = SignerVerification {
            signer_info: &signer_info,
            content_type_oid: DATA,
            key: PublicKey {
                algorithm: AlgorithmIdentifier {
                    oid,
                    parameters: None,
                },
                kind,
                encoded_key: &encoded_key,
                bits: None,
            },
            signer_certificate: None,
            policy: VerificationPolicy::default(),
            limits: LIMITS,
        };
        let mut frames = Frames::<24>::new();
        let mut workspace = SignatureWorkspace {
            frames: &mut frames,
            signature: &mut [],
        };
        let mut calls = 0;
        request
            .verify_content_with_messages(
                tiny_crypto_rust::cms::Content::Bytes(b"abc"),
                &mut workspace,
                &mut SignatureBudget::new(65_536),
                |input, _, _| {
                    let SignatureInput::Message(message) = input else {
                        return Err(Error::Invalid);
                    };
                    calls += 1;
                    assert_eq!(message.parts.len(), 2);
                    let joined: Vec<u8> = message
                        .parts
                        .iter()
                        .flat_map(|part| part.as_bytes())
                        .copied()
                        .collect();
                    assert_eq!(joined, tlv(0x31, &[&attributes]));
                    assert_eq!(message.signature, signature);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(calls, 1);
    }
}
