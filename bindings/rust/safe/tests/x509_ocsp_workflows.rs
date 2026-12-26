// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_ocsp_issuer)]

use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        ocsp::Issuer,
        path::{PathCapacity, PathStorage, PathWorkspace},
        SignatureBudget,
    },
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 8192,
    max_value: 8192,
    max_elements: 512,
    max_depth: 32,
};

fn capacity() -> PathCapacity {
    PathCapacity {
        frames: 32,
        extension_oids: 32,
        name_scalars: 512,
        name_attributes: 32,
        policy_nodes: 32,
        policy_edges: 64,
        policy_expected: 64,
        policy_mappings: 16,
        policies: 32,
        certificates: 1,
    }
}

fn scratch_capacity() -> PathCapacity {
    PathCapacity {
        certificates: 0,
        policies: 0,
        policy_nodes: 0,
        policy_edges: 0,
        policy_mappings: 0,
        policy_expected: 0,
        ..capacity()
    }
}

fn arena(capacity: PathCapacity) -> Vec<PathStorage> {
    (0..capacity.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect()
}

fn minimal_issuer() -> Issuer<'static> {
    use tiny_crypto_rust::x509::{AlgorithmIdentifier, PublicKey, PublicKeyKind};
    Issuer {
        name: b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A",
        public_key: PublicKey {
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
        },
    }
}

#[cfg(tc_capability = "x509-ocsp-verify")]
#[test]
fn verify_rejects_bad_input_before_invoking_the_provider() {
    use tiny_crypto_rust::x509::{
        ocsp::{NonceMode, ResponseToVerify, VerificationOptions},
        UtcTime,
    };
    let capacity = scratch_capacity();
    let mut storage = arena(capacity);
    let mut workspace = PathWorkspace::new(capacity, &mut storage).unwrap();
    let mut budget = SignatureBudget::new(100_000);
    let mut request = ResponseToVerify {
        response: b"\x30\x00",
        certificate: b"\x30\x00",
        issuer: minimal_issuer(),
        expected_nonce: b"short",
        nonce_mode: NonceMode::Required,
        candidates: &[],
    };
    let options = VerificationOptions {
        at: UtcTime::new(2026, 9, 30, 0, 0, 0).unwrap(),
        clock_skew_seconds: 0,
        max_age_seconds: 86_400,
        parsing: LIMITS,
        max_responses: 2,
        max_certificates: 0,
        exceptions: tiny_crypto_rust::x509::path::PathExceptions::NONE,
    };
    fn unexpected(
        _: &tiny_crypto_rust::x509::SignedMessage<'_>,
        _: &tiny_crypto_rust::x509::PublicKey<'_>,
        _: &mut SignatureBudget,
    ) -> Result<(), Error> {
        panic!("malformed input must not reach the signature provider")
    }
    assert_eq!(
        request.verify(&options, &mut workspace, &mut budget, unexpected),
        Err(Error::Argument)
    );
    request.expected_nonce = &[];
    assert_eq!(
        request.verify(&options, &mut workspace, &mut budget, unexpected),
        Err(Error::Invalid)
    );
}

#[cfg(tc_x509_ocsp_derive)]
#[test]
fn derived_request_accepts_a_scratch_arena_without_path_storage() {
    use tiny_crypto_rust::x509::ocsp::{CertIdHash, CertificateRequest};
    let capacity = scratch_capacity();
    let mut storage = arena(capacity);
    let mut workspace = PathWorkspace::new(capacity, &mut storage).unwrap();
    let mut budget = SignatureBudget::new(100_000);
    let request = CertificateRequest {
        certificate: b"\x30\x00",
        issuer: minimal_issuer(),
        #[cfg(tc_capability = "x509-ocsp-request-from-certificate-sha256")]
        hash: CertIdHash::Sha256,
        #[cfg(not(tc_capability = "x509-ocsp-request-from-certificate-sha256"))]
        hash: CertIdHash::Sha1,
        nonce: b"short",
        parsing: LIMITS,
    };
    let mut output = [0xa5; 256];
    assert_eq!(
        request.encode(&mut output, &mut workspace, &mut budget),
        Err(Error::Argument)
    );
    assert_eq!(output, [0xa5; 256]);
}

#[cfg(all(
    tc_capability = "x509-certificate-read",
    any(tc_x509_ocsp_derive, tc_capability = "x509-signature-native-message")
))]
fn fixture(file: &str) -> Vec<u8> {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set TINY_CRYPTO_VECTOR_ROOT");
    let path = std::path::PathBuf::from(root).join("x509/ocsp").join(file);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[cfg(all(
    tc_capability = "x509-certificate-read",
    any(tc_x509_ocsp_derive, tc_capability = "x509-signature-native-message")
))]
fn read_issuer(der: &[u8]) -> Issuer<'_> {
    use tiny_crypto_rust::x509::{read_certificate, CertificateWorkspace};
    let mut scratch = CertificateWorkspace::<32, 32>::new();
    let cert = read_certificate(der, LIMITS, &mut scratch).unwrap();
    Issuer {
        name: cert.subject(),
        public_key: cert.public_key(),
    }
}

#[cfg(all(tc_x509_ocsp_derive, tc_capability = "x509-certificate-read"))]
#[test]
#[ignore = "requires the checked-out SD 33 OCSP request vectors"]
fn derived_requests_match_both_selected_sd33_encodings() {
    use tiny_crypto_rust::x509::ocsp::{CertIdHash, CertificateRequest};
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set TINY_CRYPTO_VECTOR_ROOT");
    let target = std::fs::read(
        std::path::PathBuf::from(root).join("x509/piv/sd33/card01_piv_auth_cert.der"),
    )
    .unwrap();
    let issuer = fixture("sd33/card01_issuer.der");
    let capacity = PathCapacity {
        certificates: 0,
        ..capacity()
    };
    let mut storage = arena(capacity);
    let mut workspace = PathWorkspace::new(capacity, &mut storage).unwrap();
    let pairs = [
        #[cfg(tc_capability = "x509-ocsp-request-from-certificate-sha1")]
        (CertIdHash::Sha1, "sd33/card01_request_sha1.der"),
        #[cfg(tc_capability = "x509-ocsp-request-from-certificate-sha256")]
        (CertIdHash::Sha256, "sd33/card01_request_sha256.der"),
    ];
    for (hash, file) in pairs {
        let mut budget = SignatureBudget::new(100_000);
        let expected = fixture(file);
        let request = CertificateRequest {
            certificate: &target,
            issuer: read_issuer(&issuer),
            hash,
            nonce: &[],
            parsing: LIMITS,
        };
        assert_eq!(
            request.encoded_size(&mut workspace, &mut budget),
            Ok(expected.len())
        );
        let mut output = [0xa5; 256];
        assert_eq!(
            request.encode(
                &mut output[..expected.len() - 1],
                &mut workspace,
                &mut budget
            ),
            Err(Error::Limit)
        );
        assert_eq!(output, [0xa5; 256]);
        assert_eq!(
            request.encode(&mut output, &mut workspace, &mut budget),
            Ok(expected.as_slice())
        );
    }
}

#[cfg(all(
    tc_capability = "x509-ocsp-verify",
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-signature-native-message",
    tc_capability = "p256-ecdsa-verify-prehashed",
    tc_capability = "sha256"
))]
#[test]
#[ignore = "requires the checked-out signed OCSP vectors"]
fn issuer_signed_status_and_freshness() {
    use tiny_crypto_rust::x509::{
        ocsp::{CertificateStatus, NonceMode, ResponseToVerify, VerificationOptions},
        NativeVerifier, UtcTime,
    };
    let target = fixture("local/target.der");
    let issuer = fixture("local/ca.der");
    let good = fixture("local/good_no_next_update.der");
    let revoked = fixture("local/revoked_key_compromise.der");
    let capacity = scratch_capacity();
    let mut storage = arena(capacity);
    let mut workspace = PathWorkspace::new(capacity, &mut storage).unwrap();
    let mut options = VerificationOptions {
        at: UtcTime::new(2026, 9, 30, 0, 0, 0).unwrap(),
        clock_skew_seconds: 300,
        max_age_seconds: 86_400,
        parsing: LIMITS,
        max_responses: 2,
        max_certificates: 0,
        exceptions: tiny_crypto_rust::x509::path::PathExceptions::NONE,
    };
    let mut verifier = NativeVerifier::default();
    let mut request = ResponseToVerify {
        response: &revoked,
        certificate: &target,
        issuer: read_issuer(&issuer),
        expected_nonce: &[],
        nonce_mode: NonceMode::Required,
        candidates: &[],
    };
    let result = verify_fixture(&request, &options, &mut workspace, &mut verifier).unwrap();
    assert_eq!(
        result.status,
        CertificateStatus::Revoked {
            at: UtcTime::new(2026, 9, 1, 0, 0, 0).unwrap(),
            reason: Some(1),
        }
    );
    assert_eq!(result.delegate, None);
    assert!(result.next_update.is_some());
    request.response = &good;
    let result = verify_fixture(&request, &options, &mut workspace, &mut verifier).unwrap();
    assert_eq!(result.status, CertificateStatus::Good);
    assert_eq!(result.next_update, None);
    options.max_age_seconds = 0;
    assert_eq!(
        verify_fixture(&request, &options, &mut workspace, &mut verifier),
        Err(Error::Invalid)
    );
    options.max_age_seconds = 86_400;
    request.expected_nonce = &[1; 32];
    assert_eq!(
        verify_fixture(&request, &options, &mut workspace, &mut verifier),
        Err(Error::Invalid)
    );
    // The optional mode tolerates the missing nonce of a pre-produced response.
    request.nonce_mode = NonceMode::Optional;
    assert!(verify_fixture(&request, &options, &mut workspace, &mut verifier).is_ok());
    request.nonce_mode = NonceMode::Required;
    let mut wrong_signature = good.clone();
    *wrong_signature.last_mut().unwrap() ^= 1;
    request.response = &wrong_signature;
    request.expected_nonce = &[];
    assert_eq!(
        verify_fixture(&request, &options, &mut workspace, &mut verifier),
        Err(Error::Invalid)
    );
}

#[cfg(all(
    tc_capability = "x509-ocsp-verify",
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-signature-native-message",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "rsa3072-pkcs1v15-verify-sha256",
    tc_capability = "sha256"
))]
#[test]
#[ignore = "requires the checked-out ICAM responder certificates"]
fn delegate_provenance_and_nocheck() {
    use tiny_crypto_rust::x509::{
        ocsp::{CertificateStatus, NonceMode, ResponseToVerify, VerificationOptions},
        path::CertificateDer,
        NativeVerifier, UtcTime,
    };
    let issuer = fixture("icam/issuer.der");
    let signer = fixture("icam/card44_delegate_signer.der");
    let candidates = [CertificateDer::new(&signer)];
    let mut storage = arena(capacity());
    let mut workspace = PathWorkspace::new(capacity(), &mut storage).unwrap();
    let options = VerificationOptions {
        at: UtcTime::new(2026, 9, 29, 10, 0, 0).unwrap(),
        clock_skew_seconds: 300,
        max_age_seconds: 86_400,
        parsing: LIMITS,
        max_responses: 4,
        max_certificates: 4,
        exceptions: tiny_crypto_rust::x509::path::PathExceptions::NONE,
    };
    let mut verifier = NativeVerifier::default();
    for (card, reply, nocheck, expected) in [
        (43, "card43_delegate_nocheck", true, CertificateStatus::Good),
        (
            44,
            "card44_delegate",
            false,
            CertificateStatus::GoodPendingResponderRevocation,
        ),
        (
            44,
            "card44_delegate_no_certs",
            false,
            CertificateStatus::GoodPendingResponderRevocation,
        ),
    ] {
        let target = fixture(&format!("icam/card{card}_piv_auth_cert.der"));
        let response = fixture(&format!("icam/{reply}.der"));
        let external_signer = reply.ends_with("no_certs");
        let request = ResponseToVerify {
            response: &response,
            certificate: &target,
            issuer: read_issuer(&issuer),
            expected_nonce: &[],
            nonce_mode: NonceMode::Required,
            candidates: if external_signer { &candidates } else { &[] },
        };
        let result = verify_fixture(&request, &options, &mut workspace, &mut verifier).unwrap();
        assert_eq!(result.status, expected);
        let delegate = result.delegate.unwrap();
        assert_eq!(delegate.nocheck, nocheck);
        if external_signer {
            assert_eq!(delegate.certificate.as_ptr(), signer.as_ptr());
        }
    }
}

#[cfg(all(
    tc_capability = "x509-ocsp-verify",
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-signature-native-message",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "rsa3072-pkcs1v15-verify-sha256",
    tc_capability = "sha256"
))]
#[test]
#[ignore = "requires the checked-out ICAM responder certificates"]
fn unknown_certificate_is_its_own_status() {
    use tiny_crypto_rust::x509::{
        ocsp::{CertificateStatus, NonceMode, ResponseToVerify, VerificationOptions},
        NativeVerifier, UtcTime,
    };
    let issuer = fixture("icam/issuer.der");
    let target = fixture("icam/target.der");
    let response = fixture("icam/content_signer_unknown.der");
    let mut storage = arena(capacity());
    let mut workspace = PathWorkspace::new(capacity(), &mut storage).unwrap();
    let options = VerificationOptions {
        at: UtcTime::new(2026, 9, 28, 9, 0, 0).unwrap(),
        clock_skew_seconds: 300,
        max_age_seconds: 172_800,
        parsing: LIMITS,
        max_responses: 4,
        max_certificates: 4,
        exceptions: tiny_crypto_rust::x509::path::PathExceptions::NONE,
    };
    let request = ResponseToVerify {
        response: &response,
        certificate: &target,
        issuer: read_issuer(&issuer),
        expected_nonce: &[],
        nonce_mode: NonceMode::Required,
        candidates: &[],
    };
    let mut verifier = NativeVerifier::default();
    let result = verify_fixture(&request, &options, &mut workspace, &mut verifier).unwrap();
    assert_eq!(result.status, CertificateStatus::Unknown);
}

#[cfg(all(
    tc_capability = "x509-ocsp-verify",
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-signature-native-message",
    any(
        tc_capability = "p256-ecdsa-verify-prehashed",
        all(
            tc_capability = "rsa2048-pkcs1v15-verify-sha256",
            tc_capability = "rsa3072-pkcs1v15-verify-sha256"
        )
    ),
    tc_capability = "sha256"
))]
fn verify_fixture<'a>(
    request: &tiny_crypto_rust::x509::ocsp::ResponseToVerify<'a>,
    options: &tiny_crypto_rust::x509::ocsp::VerificationOptions,
    workspace: &mut PathWorkspace<'_>,
    verifier: &mut tiny_crypto_rust::x509::NativeVerifier,
) -> Result<tiny_crypto_rust::x509::ocsp::VerifiedResponse<'a>, Error> {
    request.verify(
        options,
        workspace,
        &mut SignatureBudget::new(20_000_000),
        |signed, key, work| verifier.verify_message(signed, key, work),
    )
}
