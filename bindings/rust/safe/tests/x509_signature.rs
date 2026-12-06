// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(
    tc_capability = "x509-signature-message",
    tc_capability = "x509-signature-digest",
    tc_capability = "x509-signature-certificate"
))]

use tiny_crypto_rust::{
    x509::{AlgorithmIdentifier, PublicKey, PublicKeyKind, SignatureBudget},
    Error,
};

fn issuer() -> PublicKey<'static> {
    PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1],
            parameters: Some(&[5, 0]),
        },
        kind: PublicKeyKind::Rsa {
            modulus: &[0x0c, 0xa1],
            exponent: &[17],
            pss_only: false,
        },
        encoded_key: &[0x30, 7, 2, 2, 0x0c, 0xa1, 2, 1, 17],
        bits: core::num::NonZeroU32::new(12),
    }
}

#[cfg(tc_capability = "x509-signature-message")]
#[test]
fn checks_the_message_budget_before_calling_the_verifier() {
    use tiny_crypto_rust::x509::{verify_message, MessagePart, SignedMessage};
    let issuer = issuer();
    let parts = [
        MessagePart::new(b"ab"),
        MessagePart::new(b""),
        MessagePart::new(b"cd"),
    ];
    let message = SignedMessage {
        parts: &parts,
        algorithm: issuer.algorithm,
        signature: b"sig",
    };
    let mut calls = 0;
    let mut check =
        |message: &SignedMessage<'_>, key: &PublicKey<'_>, budget: &mut SignatureBudget| {
            calls += 1;
            let bytes: Vec<_> = message
                .parts
                .iter()
                .flat_map(MessagePart::as_bytes)
                .copied()
                .collect();
            assert_eq!(bytes, b"abcd");
            assert_eq!(message.signature, b"sig");
            assert_eq!(key, &issuer);
            budget.charge(10)?;
            Err(Error::Invalid)
        };
    let mut budget = SignatureBudget::new(5);
    assert_eq!(
        verify_message(&message, &issuer, &mut budget, &mut check),
        Err(Error::Limit)
    );
    assert_eq!(budget.remaining(), 0);
    let mut budget = SignatureBudget::new(100);
    assert_eq!(
        verify_message(&message, &issuer, &mut budget, &mut check),
        Err(Error::Invalid)
    );
    assert_eq!(calls, 1);
    assert!(budget.remaining() < 90);
    let mut budget = SignatureBudget::new(100);
    let result = verify_message(&message, &issuer, &mut budget, |_, _, budget| {
        *budget = SignatureBudget::new(usize::MAX);
        Ok(())
    });
    assert_eq!(result, Err(Error::NativeFailure));
    assert_eq!(budget.remaining(), 0);
}

#[cfg(tc_capability = "x509-signature-digest")]
#[test]
fn enforces_digest_length_and_preserves_pss_parameters() {
    use tiny_crypto_rust::{
        x509::{verify_digest, DigestSignature, SignedDigest},
        DigestAlgorithm,
    };
    let algorithm = DigestSignature::RsaPss {
        hash: DigestAlgorithm::Sha256,
        mgf_hash: DigestAlgorithm::Sha384,
        salt_bytes: 32,
    };
    let mut signed = SignedDigest {
        digest: &[0x22; 32],
        algorithm,
        signature: b"sig",
    };
    let mut calls = 0;
    let mut check = |signed: &SignedDigest<'_>, _: &PublicKey<'_>, budget: &mut SignatureBudget| {
        calls += 1;
        assert_eq!(signed.algorithm, algorithm);
        assert_eq!(signed.digest, [0x22; 32]);
        budget.charge(2)
    };
    let mut budget = SignatureBudget::new(300);
    assert_eq!(
        verify_digest(&signed, &issuer(), &mut budget, &mut check),
        Ok(())
    );
    signed.digest = &[0x22; 31];
    assert_eq!(
        verify_digest(&signed, &issuer(), &mut budget, &mut check),
        Err(Error::NativeFailure)
    );
    assert_eq!(calls, 1);
}

#[cfg(tc_capability = "x509-signature-certificate")]
#[path = "support/x509_fixture.rs"]
mod fixture;

#[cfg(tc_capability = "x509-signature-certificate")]
#[test]
fn certificate_verifier_receives_the_original_tbs() {
    use tiny_crypto_rust::{
        tlv::Limits,
        x509::{verify_certificate_der, CertificateWorkspace, SignedMessage},
    };
    let input = fixture::certificate(1);
    let mut workspace = CertificateWorkspace::<12, 1>::new();
    let limits = Limits {
        max_input: 1024,
        max_value: 1024,
        max_elements: 100,
        max_depth: 12,
    };
    let mut seen = core::ptr::null();
    let mut check =
        |signed: &SignedMessage<'_>, _: &PublicKey<'_>, budget: &mut SignatureBudget| {
            assert_eq!(signed.parts.len(), 1);
            assert_eq!(signed.signature, [0x41]);
            seen = signed.parts[0].as_bytes().as_ptr();
            budget.charge(1)
        };
    let mut budget = SignatureBudget::new(1024);
    let cert = verify_certificate_der(
        &input,
        limits,
        &mut workspace,
        &issuer(),
        &mut budget,
        &mut check,
    )
    .unwrap();
    assert_eq!(cert.signed_bytes().as_ptr(), seen);
    assert_eq!(cert.encoded(), input);
    let rejected = verify_certificate_der(
        &input,
        limits,
        &mut workspace,
        &issuer(),
        &mut budget,
        |_, _, _| Err(Error::Invalid),
    );
    assert_eq!(rejected, Err(Error::Invalid));
}
