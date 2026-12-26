// SPDX-License-Identifier: GPL-2.0-or-later
//! ML-DSA verification through the native provider, with the self-signed
//! certificates of RFC 9881 appendix C.3.
#![cfg(all(
    tc_x509_native_provider,
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-signature-certificate",
    any(
        tc_capability = "ml-dsa-44",
        tc_capability = "ml-dsa-65",
        tc_capability = "ml-dsa-87"
    )
))]

use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        read_certificate, verify_certificate, CertificateWorkspace, NativeVerifier, PublicKeyKind,
        SignatureBudget,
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

#[test]
fn rfc9881_certificates_verify_and_altered_signatures_fail() {
    let examples = [
        (
            cfg!(tc_capability = "ml-dsa-44"),
            include_str!("../../../../tests/vectors/x509/rfc/rfc9881_13.crt.pem"),
            PublicKeyKind::MlDsa44,
        ),
        (
            cfg!(tc_capability = "ml-dsa-65"),
            include_str!("../../../../tests/vectors/x509/rfc/rfc9881_14.crt.pem"),
            PublicKeyKind::MlDsa65,
        ),
        (
            cfg!(tc_capability = "ml-dsa-87"),
            include_str!("../../../../tests/vectors/x509/rfc/rfc9881_15.crt.pem"),
            PublicKeyKind::MlDsa87,
        ),
    ];
    let limits = Limits {
        max_input: 8192,
        max_value: 8192,
        max_elements: 1024,
        max_depth: 16,
    };
    let mut workspace = CertificateWorkspace::<16, 16>::new();
    let mut verifier = NativeVerifier::default();
    for (enabled, pem, kind) in examples {
        let mut encoded = der(pem);
        for altered in [false, true] {
            if altered {
                *encoded.last_mut().unwrap() ^= 1;
            }
            let certificate = read_certificate(&encoded, limits, &mut workspace).unwrap();
            let key = certificate.public_key();
            assert_eq!(key.kind, kind);
            let mut budget = SignatureBudget::new(1_000_000);
            let result = verify_certificate(&certificate, &key, &mut budget, |signed, key, left| {
                verifier.verify_message(signed, key, left)
            });
            let expected = match (enabled, altered) {
                (false, _) => Err(Error::Unsupported),
                (true, false) => Ok(()),
                (true, true) => Err(Error::Invalid),
            };
            assert_eq!(result, expected);
        }
    }
}
