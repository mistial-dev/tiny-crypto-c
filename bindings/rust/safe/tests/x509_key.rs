// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_public_key)]

use tiny_crypto_rust::{
    x509::{read_public_key, NamedCurve, PublicKeyKind},
    Error,
};

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    assert!(value.len() < 128);
    [&[tag, value.len() as u8][..], value].concat()
}

fn spki(oid: &[u8], parameters: &[u8], payload: &[u8]) -> Vec<u8> {
    let algorithm = tlv(0x30, &[tlv(0x06, oid).as_slice(), parameters].concat());
    let encoded_key = tlv(0x03, [&[0][..], payload].concat().as_slice());
    tlv(0x30, &[algorithm, encoded_key].concat())
}

#[test]
fn rsa_and_pss_are_separate_key_formats() {
    let rsa_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    let mut pss_oid = rsa_oid;
    pss_oid[8] = 10;
    let payload: &[u8] = &[0x30, 7, 2, 2, 0x0c, 0xa1, 2, 1, 17];
    for (algorithm, parameters, allowed, pss_only) in [
        (
            rsa_oid,
            [5, 0],
            cfg!(tc_capability = "x509-public-key-rsa"),
            false,
        ),
        (
            pss_oid,
            [0x30, 0],
            cfg!(tc_capability = "x509-public-key-rsa-pss"),
            true,
        ),
    ] {
        let input = spki(&algorithm, &parameters, payload);
        assert_eq!(
            read_public_key(&input[..input.len() - 1]),
            Err(Error::Invalid)
        );
        let parsed = read_public_key(&input);
        if allowed {
            let parsed = parsed.unwrap();
            assert_eq!(
                parsed.kind,
                PublicKeyKind::Rsa {
                    modulus: &[0x0c, 0xa1],
                    exponent: &[17],
                    pss_only
                }
            );
            assert_eq!(parsed.bits.unwrap().get(), 12);
            assert_eq!(parsed.algorithm.parameters, Some(parameters.as_slice()));
            assert_eq!(
                parsed.encoded_key.as_ptr(),
                input[input.len() - payload.len()..].as_ptr()
            );
        } else {
            assert_eq!(parsed, Err(Error::Unsupported));
        }
    }
    if cfg!(tc_capability = "x509-public-key-rsa") {
        let input = spki(&rsa_oid, &[], payload);
        assert_eq!(read_public_key(&input), Err(Error::Invalid));
    }
}

#[test]
fn ec_dsa_and_opaque_key_choices_are_checked() {
    let ec_oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
    let curve_oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
    let mut point = [0; 33];
    point[0] = 2;
    let ec = spki(&ec_oid, &tlv(6, &curve_oid), &point);
    let result = read_public_key(&ec);
    if cfg!(tc_capability = "x509-public-key-ec") {
        let key = result.unwrap();
        assert_eq!(
            key.kind,
            PublicKeyKind::Ec {
                curve: Some(NamedCurve::P256),
                curve_oid: &curve_oid
            }
        );
        assert_eq!(key.bits.unwrap().get(), 256);
        let short = spki(&ec_oid, &tlv(6, &curve_oid), &point[..32]);
        assert_eq!(read_public_key(&short), Err(Error::Invalid));
    } else {
        assert_eq!(result, Err(Error::Unsupported));
    }

    let dsa = spki(&[0x2a, 0x86, 0x48, 0xce, 0x38, 4, 1], &[], &[2, 1, 3]);
    if cfg!(tc_capability = "x509-public-key-dsa") {
        assert_eq!(read_public_key(&dsa).unwrap().kind, PublicKeyKind::Dsa);
    } else {
        assert_eq!(read_public_key(&dsa), Err(Error::Unsupported));
    }

    let unknown = spki(&[0x2a, 3, 4], &[], &[1]);
    if cfg!(tc_capability = "x509-public-key-unknown") {
        assert_eq!(
            read_public_key(&unknown).unwrap().kind,
            PublicKeyKind::Unknown
        );
    } else {
        assert_eq!(read_public_key(&unknown), Err(Error::Unsupported));
    }
}

#[test]
fn rfc8410_distinguishes_same_length_key_formats() {
    for (id, bytes, kind, allowed) in [
        (
            110,
            32,
            PublicKeyKind::X25519,
            cfg!(tc_capability = "x509-public-key-x25519"),
        ),
        (
            111,
            56,
            PublicKeyKind::X448,
            cfg!(tc_capability = "x509-public-key-x448"),
        ),
        (
            112,
            32,
            PublicKeyKind::Ed25519,
            cfg!(tc_capability = "x509-public-key-ed25519"),
        ),
        (
            113,
            57,
            PublicKeyKind::Ed448,
            cfg!(tc_capability = "x509-public-key-ed448"),
        ),
    ] {
        let value = [0x11; 57];
        let input = spki(&[0x2b, 0x65, id], &[], &value[..bytes]);
        let parsed = read_public_key(&input);
        if allowed {
            assert_eq!(parsed.unwrap().kind, kind);
            let null_parameter = spki(&[0x2b, 0x65, id], &[5, 0], &value[..bytes]);
            assert_eq!(read_public_key(&null_parameter), Err(Error::Invalid));
            let short = spki(&[0x2b, 0x65, id], &[], &value[..bytes - 1]);
            assert_eq!(read_public_key(&short), Err(Error::Invalid));
        } else {
            assert_eq!(parsed, Err(Error::Unsupported));
        }
    }
}
