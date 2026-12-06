// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_certificate)]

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

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = u8::try_from(content.len()).unwrap();
    let mut encoded = vec![tag];
    if len >= 128 {
        encoded.push(0x81);
    }
    encoded.push(len);
    encoded.extend_from_slice(content);
    encoded
}

fn certificate(extension_count: usize) -> Vec<u8> {
    let signature_algorithm = tlv(
        0x30,
        &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11, 5, 0],
    );
    let attribute = tlv(0x30, b"\x06\x03\x55\x04\x03\x0c\x07Example");
    let name = tlv(0x30, &tlv(0x31, &attribute));
    let validity = tlv(0x30, b"\x17\x0d240229000000Z\x17\x0d300101000000Z");
    let key = tlv(
        0x30,
        &[
            0x30, 13, 0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0, 0x03, 10, 0,
            0x30, 7, 2, 2, 0x0c, 0xa1, 2, 1, 17,
        ],
    );
    let basic_constraints = tlv(0x30, &[6, 3, 0x55, 0x1d, 19, 4, 2, 0x30, 0]);
    let extensions = tlv(0xa3, &tlv(0x30, &basic_constraints.repeat(extension_count)));
    let signed = tlv(
        0x30,
        &[
            b"\xa0\x03\x02\x01\x02".as_slice(),
            b"\x02\x02\x00\x80",
            &signature_algorithm,
            &name,
            &validity,
            &name,
            &key,
            &extensions,
        ]
        .concat(),
    );
    tlv(
        0x30,
        &[signed.as_slice(), &signature_algorithm, b"\x03\x02\x00\x41"].concat(),
    )
}

#[test]
fn certificate_borrows_signed_bytes_and_releases_workspace_after_reading() {
    let der = certificate(1);
    let mut workspace = CertificateWorkspace::<12, 1>::new();
    let view = read_certificate(&der, LIMITS, &mut workspace).unwrap();
    assert_eq!(view.encoded.as_ptr(), der.as_ptr());
    assert!(view.signed_bytes.as_ptr() > der.as_ptr());
    assert_eq!(view.serial, [0, 0x80]);
    assert!(!view.serial_negative);
    assert_eq!(view.issuer, view.subject);
    assert_eq!(view.signature, [0x41]);
    assert_eq!(view.not_before.date(), (2024, 2, 29));
    assert_eq!(view.version, 3);
    assert!(matches!(
        view.public_key.kind,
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
