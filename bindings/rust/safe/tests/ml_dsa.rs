// SPDX-License-Identifier: GPL-2.0-or-later
//! ML-DSA verification through the native provider, with the self-signed
//! certificates of RFC 9881 appendix C.3.
#![cfg(all(
    tc_x509_native_provider,
    any(
        tc_capability = "ml-dsa-44",
        tc_capability = "ml-dsa-65",
        tc_capability = "ml-dsa-87"
    )
))]

use core::num::NonZeroU32;
use tiny_crypto_rust::{
    x509::{
        AlgorithmIdentifier, MessagePart, NativeVerifier, PublicKey, PublicKeyKind,
        SignatureBudget, SignedMessage,
    },
    Error,
};

/// The DER bytes of one PEM block.
fn der(pem: &str) -> Vec<u8> {
    let (mut out, mut bits, mut held) = (Vec::new(), 0u32, 0u32);
    for symbol in pem
        .lines()
        .filter(|line| !line.starts_with('-'))
        .flat_map(str::bytes)
    {
        let value = match symbol {
            b'A'..=b'Z' => symbol - b'A',
            b'a'..=b'z' => symbol - b'a' + 26,
            b'0'..=b'9' => symbol - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        bits = (bits << 6) | u32::from(value);
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
        }
    }
    out
}

/// The first DER element of data with its one-byte tag: the encoding, the
/// contents and what follows.
fn element(data: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let first = usize::from(data[1]);
    let (header, length) = if first < 0x80 {
        (2, first)
    } else {
        let count = first & 0x7f;
        let length = data[2..2 + count]
            .iter()
            .fold(0, |sum, &byte| (sum << 8) | usize::from(byte));
        (2 + count, length)
    };
    let (encoded, rest) = data.split_at(header + length);
    (encoded, &encoded[header..], rest)
}

#[test]
fn rfc9881_certificates_verify_and_altered_signatures_fail() {
    let examples: [(bool, &str, &[u8], PublicKeyKind); 3] = [
        (
            cfg!(tc_capability = "ml-dsa-44"),
            include_str!("../../../../tests/vectors/x509/rfc/rfc9881_13.crt.pem"),
            b"\x60\x86\x48\x01\x65\x03\x04\x03\x11",
            PublicKeyKind::MlDsa44,
        ),
        (
            cfg!(tc_capability = "ml-dsa-65"),
            include_str!("../../../../tests/vectors/x509/rfc/rfc9881_14.crt.pem"),
            b"\x60\x86\x48\x01\x65\x03\x04\x03\x12",
            PublicKeyKind::MlDsa65,
        ),
        (
            cfg!(tc_capability = "ml-dsa-87"),
            include_str!("../../../../tests/vectors/x509/rfc/rfc9881_15.crt.pem"),
            b"\x60\x86\x48\x01\x65\x03\x04\x03\x13",
            PublicKeyKind::MlDsa87,
        ),
    ];
    let mut verifier = NativeVerifier::default();
    for (enabled, pem, oid, kind) in examples {
        let encoded = der(pem);
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
        let (tbs, tbs_fields, after) = element(element(&encoded).1);
        let (_, _, after) = element(after);
        let mut signature = element(after).1[1..].to_vec();
        // version, serialNumber, signature, issuer, validity, subject, then the key.
        let mut field = tbs_fields;
        for _ in 0..6 {
            field = element(field).2;
        }
        let (_, _, key_bits) = element(element(field).1);
        let algorithm = AlgorithmIdentifier {
            oid,
            parameters: None,
        };
        let key = PublicKey {
            algorithm,
            kind,
            encoded_key: &element(key_bits).1[1..],
            bits: NonZeroU32::new(8 * (element(key_bits).1.len() as u32 - 1)),
        };
        for altered in [false, true] {
            if altered {
                *signature.last_mut().unwrap() ^= 1;
            }
            let parts = [MessagePart::new(tbs)];
            let signed = SignedMessage {
                parts: &parts,
                algorithm,
                signature: &signature,
            };
            let mut budget = SignatureBudget::new(1_000_000);
            let expected = match (enabled, altered) {
                (false, _) => Err(Error::Unsupported),
                (true, false) => Ok(()),
                (true, true) => Err(Error::Invalid),
            };
            assert_eq!(
                verifier.verify_message(&signed, &key, &mut budget),
                expected
            );
        }
    }
}
