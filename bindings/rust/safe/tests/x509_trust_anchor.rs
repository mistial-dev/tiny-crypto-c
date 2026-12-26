// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_anchor_read)]
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{trust_anchor, CertificateWorkspace, PublicKeyKind},
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 8192,
    max_value: 8192,
    max_elements: 128,
    max_depth: 16,
};

// TrustAnchorInfo without certPath, matching the native flags_and_unusable case.
#[cfg(tc_x509_anchor_list)]
const INFO: &[u8] =
    b"\x30\x15\xa2\x13\x30\x11\x30\x0c\x30\x05\x06\x03\x2a\x03\x04\x03\x03\x00\x01\x02\x04\x01\x01";

#[cfg(tc_x509_anchor_list)]
#[test]
fn list_reports_the_configured_choices_and_keeps_the_key() {
    let mut workspace = CertificateWorkspace::<16, 4>::new();
    let anchors = trust_anchor::TrustAnchors::new(INFO, LIMITS, &mut workspace).unwrap();
    let mut moved = anchors;
    let anchor = moved.next().unwrap();
    assert_eq!(moved.next(), None);
    #[cfg(tc_capability = "x509-trust-anchor-info")]
    {
        let anchor = anchor.unwrap();
        assert_eq!(anchor.subject, None);
        assert_eq!(anchor.key_identifier, Some(&INFO[22..]));
        assert_eq!(anchor.public_key.encoded_key.as_ptr(), INFO[18..].as_ptr());
        assert!(matches!(anchor.public_key.kind, PublicKeyKind::Unknown));
    }
    #[cfg(not(tc_capability = "x509-trust-anchor-info"))]
    assert_eq!(anchor, Err(Error::Unsupported));

    let mut small = CertificateWorkspace::<1, 4>::new();
    assert!(matches!(
        trust_anchor::TrustAnchors::new(INFO, LIMITS, &mut small),
        Err(Error::Limit)
    ));
}

#[cfg(any(
    tc_capability = "x509-trust-anchor-certificate",
    tc_capability = "x509-trust-anchor-tbs-certificate",
    tc_capability = "x509-trust-anchor-from-certificate"
))]
fn wrap(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = u8::try_from(contents.len()).unwrap();
    let mut encoded = vec![tag];
    if len < 128 {
        encoded.push(len);
    } else {
        encoded.extend([0x81, len]);
    }
    encoded.extend(contents);
    encoded
}

#[cfg(any(
    tc_capability = "x509-trust-anchor-certificate",
    tc_capability = "x509-trust-anchor-tbs-certificate",
    tc_capability = "x509-trust-anchor-from-certificate"
))]
fn certificate(reversed_validity: bool) -> (Vec<u8>, Vec<u8>) {
    // Match the RSA placeholder certificate used by the native anchor tests.
    let algorithm = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
    let name = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";
    let early = b"\x17\x0d240101000000Z";
    let late = b"\x17\x0d300101000000Z";
    let dates = if reversed_validity {
        [late, early]
    } else {
        [early, late]
    };
    let validity = wrap(0x30, &[dates[0].as_slice(), dates[1].as_slice()].concat());
    let spki = b"\x30\x1b\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x0a\x00\x30\x07\x02\x02\x0c\xa1\x02\x01\x11";
    let tbs = wrap(
        0x30,
        &[
            b"\xa0\x03\x02\x01\x02\x02\x01\x01".as_slice(),
            algorithm,
            name,
            &validity,
            name,
            spki,
        ]
        .concat(),
    );
    let der = wrap(
        0x30,
        &[tbs.as_slice(), algorithm, b"\x03\x02\x00\x01"].concat(),
    );
    (der, tbs)
}

#[cfg(any(
    tc_capability = "x509-trust-anchor-certificate",
    tc_capability = "x509-trust-anchor-tbs-certificate"
))]
#[test]
fn certificate_choices_return_borrowed_anchor_subjects() {
    let (der, tbs) = certificate(false);
    let inputs = [
        (
            wrap(0x30, &der),
            cfg!(tc_capability = "x509-trust-anchor-certificate"),
        ),
        (
            wrap(0x30, &wrap(0xa1, &tbs)),
            cfg!(tc_capability = "x509-trust-anchor-tbs-certificate"),
        ),
    ];
    let mut workspace = CertificateWorkspace::<16, 4>::new();
    for (input, included) in &inputs {
        let mut reader = trust_anchor::TrustAnchors::new(input, LIMITS, &mut workspace).unwrap();
        let next = reader.next().unwrap();
        assert_eq!(reader.next(), None);
        if *included {
            let anchor = next.unwrap();
            assert!(anchor.subject.unwrap().ends_with(b"\x0c\x01A"));
            assert!(matches!(anchor.public_key.kind, PublicKeyKind::Rsa { .. }));
        } else {
            assert_eq!(next, Err(Error::Unsupported));
        }
    }
}

#[cfg(tc_capability = "x509-trust-anchor-from-certificate")]
#[test]
fn certificate_conversion_rejects_reversed_validity() {
    let (der, _) = certificate(false);
    let (reversed, _) = certificate(true);
    let mut workspace = CertificateWorkspace::<16, 4>::new();
    let anchor = trust_anchor::from_certificate_der(&der, LIMITS, &mut workspace).unwrap();
    assert!(anchor.subject.unwrap().ends_with(b"\x0c\x01A"));
    assert!(matches!(anchor.public_key.kind, PublicKeyKind::Rsa { .. }));
    // Path validation needs the version and period to check the anchor.
    let certificate = anchor.certificate.unwrap();
    assert_eq!(certificate.version.get(), 3);
    assert!(certificate.not_before.date() < certificate.not_after.date());
    assert_eq!(certificate.serial, [1]);
    assert_eq!(
        trust_anchor::from_certificate_der(&reversed, LIMITS, &mut workspace),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "x509-trust-anchor-info")]
#[test]
#[ignore = "requires the checked-out TWIC trust-anchor fixtures"]
fn twic_trust_anchor_contains_a_subject_and_path_length() {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT")
        .expect("set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory");
    let path = std::path::PathBuf::from(root).join("twic/synthetic/nexgen/trust-anchors.der");
    let input = std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut workspace = CertificateWorkspace::<16, 32>::new();
    let mut anchors = trust_anchor::TrustAnchors::new(&input, LIMITS, &mut workspace).unwrap();
    let root = anchors.next().unwrap().unwrap();
    assert!(root.subject.is_some());
    assert_eq!(root.path_length, Some(2));
}
