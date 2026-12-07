// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_certificate_identity)]

use tiny_crypto_rust::{
    piv::certificate_profile::{civ_content_signing_policy_oid, read, Profile, Usage},
    tlv::Limits,
    x509::CertificateWorkspace,
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 8192,
    max_value: 8192,
    max_elements: 128,
    max_depth: 24,
};
const PIV_FASCN: &[u8] = b"\x60\x86\x48\x01\x65\x03\x06\x06";
const PIV_CARD_AUTH: &[u8] = b"\x60\x86\x48\x01\x65\x03\x06\x08";
const CARD_UUID: &[u8] = b"urn:uuid:0375b685-f108-4df7-8dec-3a11ec525c6f";
const CARD_GUID: [u8; 16] = [
    0x03, 0x75, 0xb6, 0x85, 0xf1, 0x08, 0x4d, 0xf7, 0x8d, 0xec, 0x3a, 0x11, 0xec, 0x52, 0x5c, 0x6f,
];

#[test]
fn civ_content_signing_policy_is_available_for_path_configuration() {
    assert_eq!(
        civ_content_signing_policy_oid(),
        b"\x2b\x06\x01\x04\x01\x81\xbb\x53\x01\x01\x02\x04"
    );
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let length = u8::try_from(body.len()).unwrap();
    let mut encoded = vec![tag];
    if length >= 128 {
        encoded.push(0x81);
    }
    encoded.push(length);
    encoded.extend(body);
    encoded
}

fn extension(id: u8, value: &[u8]) -> Vec<u8> {
    der(
        0x30,
        &[&[6, 3, 0x55, 0x1d, id], der(4, value).as_slice()].concat(),
    )
}

fn synthetic_card(name: &[u8], usage: &[u8], purposes: &[&[u8]]) -> Vec<u8> {
    let issuer = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";
    let signature = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
    let validity = b"\x30\x1e\x17\x0d240101000000Z\x17\x0d300101000000Z";
    let spki = b"\x30\x1b\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x0a\x00\x30\x07\x02\x02\x0c\xa1\x02\x01\x11";
    let eku: Vec<u8> = purposes.iter().flat_map(|oid| der(6, oid)).collect();
    let extensions = der(
        0x30,
        &[
            extension(15, usage),
            extension(17, &der(0x30, name)),
            extension(37, &der(0x30, &eku)),
        ]
        .concat(),
    );
    let tbs = der(
        0x30,
        &[
            b"\xa0\x03\x02\x01\x02\x02\x01\x01".as_slice(),
            signature,
            issuer,
            validity,
            issuer,
            spki,
            &der(0xa3, &extensions),
        ]
        .concat(),
    );
    der(
        0x30,
        &[tbs.as_slice(), signature, b"\x03\x02\x00\x01"].concat(),
    )
}

#[test]
fn uuid_only_piv_i_and_civ_profiles_keep_the_original_eku() {
    let name = der(0x86, CARD_UUID);
    let valid = synthetic_card(&name, b"\x03\x02\x07\x80", &[PIV_CARD_AUTH]);
    let mut scratch = CertificateWorkspace::<24, 16>::new();
    for profile in [Profile::PivI, Profile::Civ] {
        let result = read(
            &valid,
            profile,
            Usage::CardAuthentication,
            LIMITS,
            &mut scratch,
            &mut 30_000,
        )
        .unwrap();
        assert_eq!(result.certificate_der().as_ptr(), valid.as_ptr());
        assert_eq!(result.identifiers().fascn, None);
        assert_eq!(result.identifiers().card_uuid_urn, Some(CARD_UUID));
        assert_eq!(result.extended_key_usage(), Some(PIV_CARD_AUTH));
        assert_eq!(result.required_key_usage(), 1);
    }
    assert!(matches!(
        read(
            &valid,
            Profile::Piv,
            Usage::CardAuthentication,
            LIMITS,
            &mut scratch,
            &mut 30_000
        ),
        Err(Error::Invalid),
    ));
    let extra_name = [name.as_slice(), &der(0x86, b"https://example.test")].concat();
    let civ = synthetic_card(&extra_name, b"\x03\x02\x07\x80", &[PIV_CARD_AUTH]);
    assert!(read(
        &civ,
        Profile::Civ,
        Usage::CardAuthentication,
        LIMITS,
        &mut scratch,
        &mut 30_000
    )
    .is_ok());
    assert!(matches!(
        read(
            &civ,
            Profile::PivI,
            Usage::CardAuthentication,
            LIMITS,
            &mut scratch,
            &mut 30_000
        ),
        Err(Error::Invalid),
    ));
    let wrong_usage = synthetic_card(&name, b"\x03\x02\x06\x40", &[PIV_CARD_AUTH]);
    let wrong_purpose = synthetic_card(&name, b"\x03\x02\x07\x80", &[b"\x55\x1d\x25\x00"]);
    let duplicated = synthetic_card(&name, b"\x03\x02\x07\x80", &[PIV_CARD_AUTH, PIV_CARD_AUTH]);
    for invalid in [&wrong_usage, &wrong_purpose, &duplicated] {
        assert!(matches!(
            read(
                invalid,
                Profile::Civ,
                Usage::CardAuthentication,
                LIMITS,
                &mut scratch,
                &mut 30_000
            ),
            Err(Error::Invalid),
        ));
    }
    assert!(matches!(
        read(
            &valid,
            Profile::Civ,
            Usage::CardAuthentication,
            LIMITS,
            &mut scratch,
            &mut 0
        ),
        Err(Error::Limit),
    ));
}

fn fixture(path: &str) -> Vec<u8> {
    let directory =
        std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set TINY_CRYPTO_VECTOR_ROOT");
    let path = std::path::PathBuf::from(directory).join(path);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
#[ignore = "requires the checked-out SD 33 certificate corpus"]
fn genuine_piv_certificates_match_their_slots_and_card_guid() {
    let mut scratch = CertificateWorkspace::<24, 32>::new();
    let card = fixture("x509/piv/sd33/card05_card_auth_cert.der");
    let piv = fixture("x509/piv/sd33/card05_piv_auth_cert.der");
    let card = read(
        &card,
        Profile::Piv,
        Usage::CardAuthentication,
        LIMITS,
        &mut scratch,
        &mut 30_000,
    )
    .unwrap();
    let authentication = read(
        &piv,
        Profile::Piv,
        Usage::PivAuthentication {
            card_guid: &CARD_GUID,
        },
        LIMITS,
        &mut scratch,
        &mut 60_000,
    )
    .unwrap();
    assert_eq!(card.identifiers().fascn_oid, Some(PIV_FASCN));
    assert_eq!(card.identifiers().fascn, authentication.identifiers().fascn);
    assert_eq!(authentication.identifiers().card_uuid_urn, Some(CARD_UUID));
    assert_eq!(card.extended_key_usage(), Some(PIV_CARD_AUTH));
    assert_eq!(authentication.extended_key_usage(), None);
    let mut wrong_guid = CARD_GUID;
    wrong_guid[0] ^= 1;
    assert!(matches!(
        read(
            &piv,
            Profile::Piv,
            Usage::PivAuthentication {
                card_guid: &wrong_guid
            },
            LIMITS,
            &mut scratch,
            &mut 60_000
        ),
        Err(Error::Invalid),
    ));
}

#[cfg(tc_capability = "twic-certificate-profile")]
#[test]
#[ignore = "requires the checked-out TWIC synthetic certificate corpus"]
fn twic_reader_keeps_the_oids_used_by_each_application() {
    let mut scratch = CertificateWorkspace::<24, 32>::new();
    for (profile, path) in [
        (Profile::TwicLegacy, "twic/synthetic/legacy/card.der"),
        (Profile::TwicNexgen, "twic/synthetic/nexgen/card.der"),
    ] {
        let certificate = fixture(path);
        let result = read(
            &certificate,
            profile,
            Usage::CardAuthentication,
            LIMITS,
            &mut scratch,
            &mut 30_000,
        )
        .unwrap();
        assert_eq!(
            result.extended_key_usage(),
            Some(b"\x2b\x06\x01\x04\x01\x81\xe3\x52\x06\x08".as_slice())
        );
        assert_eq!(
            result.identifiers().fascn_oid,
            Some(b"\x2b\x06\x01\x04\x01\x81\xe3\x52\x06\x06".as_slice())
        );
        assert!(result.identifiers().fascn.is_some());
        assert_eq!(result.identifiers().card_uuid_urn, None);
    }
    let piv = fixture("twic/synthetic/nexgen/piv-auth.der");
    let guid = [
        0x91, 0xbe, 0x20, 0x94, 0xf6, 0xdc, 0x53, 0x49, 0x80, 0x00, 0x27, 0x4e, 0xa7, 0x26, 0x71,
        0x52,
    ];
    let result = read(
        &piv,
        Profile::TwicNexgen,
        Usage::PivAuthentication { card_guid: &guid },
        LIMITS,
        &mut scratch,
        &mut 30_000,
    )
    .unwrap();
    assert_eq!(result.identifiers().fascn_oid, Some(PIV_FASCN));
    assert_eq!(result.extended_key_usage(), None);
}
