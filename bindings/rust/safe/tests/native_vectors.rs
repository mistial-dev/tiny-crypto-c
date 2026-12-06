// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, records};
use tiny_crypto_rust::{aead::gcm, hash, mac::hmac, Error};

fn run_sha<const N: usize>(name: &str, digest: impl Fn(&[u8]) -> [u8; N]) {
    for category in ["ShortMsg", "LongMsg"] {
        let file = format!("hash/cavp/sha/{name}{category}.rsp");
        let data = corpus(&file);
        for case in records(&data) {
            let mut message = case.bytes("Msg");
            let bits = case.number("Len");
            assert_eq!(bits % 8, 0, "{file}:{}", case.line);
            if bits == 0 {
                message.clear();
            }
            assert_eq!(message.len(), bits / 8, "{file}:{}", case.line);
            assert_eq!(
                digest(&message).as_slice(),
                case.bytes("MD"),
                "{file}:{}",
                case.line
            );
        }
    }

    let file = format!("hash/cavp/sha/{name}Monte.rsp");
    let data = corpus(&file);
    let mut cases = records(&data).into_iter();
    let seed: [u8; N] = cases.next().unwrap().bytes("Seed").try_into().unwrap();
    let mut previous = seed;
    let mut message = [0; 192];
    let mut checked = 0;
    for (expected_count, case) in cases.enumerate() {
        assert_eq!(case.number("COUNT"), expected_count, "{file}:{}", case.line);
        let mut history = [previous; 3];
        for _ in 0..1000 {
            for (destination, source) in message[..3 * N].chunks_exact_mut(N).zip(&history) {
                destination.copy_from_slice(source);
            }
            history.rotate_left(1);
            history[2] = digest(&message[..3 * N]);
        }
        previous = history[2];
        assert_eq!(
            previous.as_slice(),
            case.bytes("MD"),
            "{file}:{}",
            case.line
        );
        checked += 1;
    }
    assert_eq!(checked, 100, "{file}");
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn sha_cavp_short_long_and_monte() {
    run_sha("SHA1", |message| hash::Sha1::digest(message).unwrap());
    run_sha("SHA224", |message| hash::Sha224::digest(message).unwrap());
    run_sha("SHA256", |message| hash::Sha256::digest(message).unwrap());
    run_sha("SHA384", |message| hash::Sha384::digest(message).unwrap());
    run_sha("SHA512", |message| hash::Sha512::digest(message).unwrap());
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn hmac_cavp_generates_and_verifies_every_tag() {
    let file = "hash/cavp/hmac/HMAC.rsp";
    let data = corpus(file);
    let mut checked = 0;
    for case in records(&data) {
        let key = case.bytes("Key");
        let message = case.bytes("Msg");
        let mut tag = case.bytes("Mac");
        assert_eq!(key.len(), case.number("Klen"), "{file}:{}", case.line);
        assert_eq!(tag.len(), case.number("Tlen"), "{file}:{}", case.line);
        macro_rules! check {
            ($hmac:ty) => {{
                let actual = <$hmac>::authenticate(&key, &message).unwrap();
                assert_eq!(&actual[..tag.len()], tag, "{file}:{}", case.line);
                let verify = if tag.len() < <$hmac>::MIN_TAG_BYTES {
                    <$hmac>::verify_short_tag
                } else {
                    <$hmac>::verify
                };
                assert_eq!(verify(&key, &message, &tag), Ok(()), "{file}:{}", case.line);
                tag[0] ^= 1;
                assert_eq!(
                    verify(&key, &message, &tag),
                    Err(Error::Invalid),
                    "{file}:{}",
                    case.line
                );
            }};
        }
        match case.group {
            "L=20" => check!(hmac::Sha1),
            "L=28" => check!(hmac::Sha224),
            "L=32" => check!(hmac::Sha256),
            "L=48" => check!(hmac::Sha384),
            "L=64" => check!(hmac::Sha512),
            other => panic!("{file}:{} unexpected group {other}", case.line),
        }
        checked += 1;
    }
    assert_eq!(checked, 1575, "{file}");
}

fn gcm_tag_length(bytes: usize) -> gcm::TagLength {
    match bytes {
        4 => gcm::TagLength::Short4,
        8 => gcm::TagLength::Short8,
        12 => gcm::TagLength::Bytes12,
        13 => gcm::TagLength::Bytes13,
        14 => gcm::TagLength::Bytes14,
        15 => gcm::TagLength::Bytes15,
        16 => gcm::TagLength::Bytes16,
        _ => panic!("unexpected GCM tag size {bytes}"),
    }
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn gcm_cavp_checks_every_seal_and_open() {
    for (width, expected_failures) in [(128, 4011), (192, 3978), (256, 3919)] {
        for (prefix, open) in [("gcmEncryptExtIV", false), ("gcmDecrypt", true)] {
            let file = format!("aes/cavp/gcm/{prefix}{width}.rsp");
            let data = corpus(&file);
            let cases = records(&data);
            assert_eq!(cases.len(), 7875, "{file}");
            let mut failures = 0;
            for case in cases {
                let key = case.bytes("Key");
                let iv = case.bytes("IV");
                let nonce = gcm::Nonce::new(&iv).unwrap();
                let aad = case.bytes("AAD");
                let mut ciphertext = case.bytes("CT");
                let tag = gcm::Tag::from_bytes(&case.bytes("Tag")).unwrap();
                macro_rules! check {
                    ($aes:ty) => {{
                        let cipher = <$aes>::new(key.try_into().unwrap());
                        if open {
                            let result = cipher.open_in_place(nonce, &aad, &mut ciphertext, &tag);
                            if case.failed {
                                failures += 1;
                                assert!(
                                    case.optional_field("PT").is_none(),
                                    "{file}:{}",
                                    case.line
                                );
                                assert_eq!(result, Err(Error::Invalid), "{file}:{}", case.line);
                            } else {
                                assert_eq!(result, Ok(()), "{file}:{}", case.line);
                                assert_eq!(ciphertext, case.bytes("PT"), "{file}:{}", case.line);
                            }
                        } else {
                            assert!(!case.failed, "{file}:{}", case.line);
                            let mut payload = case.bytes("PT");
                            let length = gcm_tag_length(tag.as_bytes().len());
                            let actual = cipher.seal_in_place(nonce, &aad, &mut payload, length);
                            assert_eq!(actual, Ok(tag), "{file}:{}", case.line);
                            assert_eq!(payload, ciphertext, "{file}:{}", case.line);
                        }
                    }};
                }
                match width {
                    128 => check!(gcm::Aes128),
                    192 => check!(gcm::Aes192),
                    256 => check!(gcm::Aes256),
                    _ => unreachable!(),
                }
            }
            assert_eq!(failures, if open { expected_failures } else { 0 }, "{file}");
        }
    }
}
