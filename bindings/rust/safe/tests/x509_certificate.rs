// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "x509-certificate-read")]

use tiny_crypto_rust::{
    tlv::Limits,
    x509::{read_certificate, CertificateWorkspace, PublicKeyKind},
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 1024,
    max_value: 1024,
    max_elements: 100,
    max_depth: 12,
};

#[path = "support/x509_fixture.rs"]
mod fixture;
use fixture::certificate;

#[test]
fn certificate_borrows_signed_bytes_and_releases_workspace_after_reading() {
    let der = certificate(1);
    let mut workspace = CertificateWorkspace::<12, 1>::new();
    let view = read_certificate(&der, LIMITS, &mut workspace).unwrap();
    assert_eq!(view.encoded().as_ptr(), der.as_ptr());
    assert!(view.signed_bytes().as_ptr() > der.as_ptr());
    assert_eq!(view.serial(), [0, 0x80]);
    assert!(!view.serial_negative());
    assert_eq!(view.issuer(), view.subject());
    assert_eq!(view.signature(), [0x41]);
    assert_eq!(view.not_before().date(), (2024, 2, 29));
    assert_eq!(view.version(), 3);
    assert!(matches!(
        view.public_key().kind,
        PublicKeyKind::Rsa {
            pss_only: false,
            ..
        }
    ));
    let second = read_certificate(&der, LIMITS, &mut workspace).unwrap();
    assert_eq!(view, second);
}

#[test]
fn certificate_rejects_incomplete_or_duplicate_extensions_and_exhausted_scratch() {
    let der = certificate(1);
    let duplicate = certificate(2);
    let mut workspace = CertificateWorkspace::<12, 2>::new();
    assert_eq!(
        read_certificate(&duplicate, LIMITS, &mut workspace),
        Err(Error::Invalid)
    );
    assert_eq!(
        read_certificate(&der[..der.len() - 1], LIMITS, &mut workspace),
        Err(Error::Invalid)
    );
    let mut shallow = CertificateWorkspace::<1, 2>::new();
    assert_eq!(
        read_certificate(&der, LIMITS, &mut shallow),
        Err(Error::Limit)
    );
    let mut no_extensions = CertificateWorkspace::<12, 0>::new();
    assert_eq!(
        read_certificate(&der, LIMITS, &mut no_extensions),
        Err(Error::Limit)
    );
}
