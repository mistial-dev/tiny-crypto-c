// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;
#[macro_use]
#[path = "support/open_tag.rs"]
mod open_tag;

use cavp::{corpus, decode_hex, records};
use serde_json::Value;
use std::collections::BTreeMap;
use tiny_crypto_rust::{
    aead::{ccm, eax, gcm, siv},
    keywrap, modes, Error,
};

const SENTINEL: u8 = 0xa5;

#[test]
fn typed_tag_lengths_follow_native_aead_policy() {
    // Lengths below 8 bytes convert only with the footgun.
    let open = |length: usize| length >= 8 || cfg!(tc_footgun_short_tags);
    for length in (0..=17).chain([usize::MAX]) {
        assert_eq!(
            gcm::TagLength::try_from(length).is_ok(),
            matches!(length, 4 | 8 | 12..=16) && open(length)
        );
        assert_eq!(
            ccm::TagLength::try_from(length).is_ok(),
            matches!(length, 4 | 6 | 8 | 10 | 12 | 14 | 16) && open(length)
        );
        assert_eq!(
            eax::TagLength::try_from(length).is_ok(),
            (4..=16).contains(&length) && open(length)
        );
        if length <= 16 {
            assert_eq!(
                eax::Tag::from_bytes(&[0x5a; 16][..length]).is_ok(),
                (4..=16).contains(&length) && open(length)
            );
        }
    }
}

#[test]
fn detached_tag_equality_accounts_for_contents_and_length() {
    fn check<Tag: Eq + core::fmt::Debug>(from_bytes: impl Fn(&[u8]) -> Result<Tag, Error>) {
        let bytes = [0x5a; 16];
        for length in [8, 16] {
            let expected = from_bytes(&bytes[..length]).unwrap();
            assert_eq!(expected, from_bytes(&bytes[..length]).unwrap());
            for position in 0..length {
                let mut different = bytes;
                different[position] ^= 1;
                assert_ne!(expected, from_bytes(&different[..length]).unwrap());
            }
        }
        let short = from_bytes(&bytes[..8]).unwrap();
        let long = from_bytes(&bytes).unwrap();
        assert_ne!(short, long);
        assert_ne!(long, short);
    }

    check(gcm::Tag::from_bytes);
    check(ccm::Tag::from_bytes);
    check(eax::Tag::from_bytes);
}

fn json(file: &str) -> Value {
    serde_json::from_str(&corpus(file)).unwrap_or_else(|error| panic!("{file}: {error}"))
}

fn bytes(value: &Value, context: &str) -> Vec<u8> {
    decode_hex(
        value
            .as_str()
            .unwrap_or_else(|| panic!("{context}: expected hex")),
        context,
    )
}

#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn wycheproof_aes_siv_and_siv_aead() {
    for (name, with_nonce, expected) in [
        ("aes_siv_cmac_test.json", false, [118, 324]),
        ("aead_aes_siv_cmac_test.json", true, [252, 648]),
    ] {
        let file = format!("wycheproof/testvectors_v1/{name}");
        let document = json(&file);
        let mut counts = [0; 2];
        for group in document["testGroups"].as_array().unwrap() {
            for case in group["tests"].as_array().unwrap() {
                let context = format!("{name} tcId {}", case["tcId"]);
                let key = bytes(&case["key"], &context);
                assert_eq!(group["keySize"].as_u64().unwrap() as usize, key.len() * 8);
                let aad = bytes(&case["aad"], &context);
                let ciphertext = bytes(&case["ct"], &context);
                let plaintext = bytes(&case["msg"], &context);
                let nonce;
                let detached_tag;
                let (tag, ciphertext, associated_data) = if with_nonce {
                    nonce = bytes(&case["iv"], &context);
                    detached_tag = bytes(&case["tag"], &context);
                    (
                        detached_tag.as_slice(),
                        ciphertext.as_slice(),
                        [
                            siv::AssociatedData::new(&aad),
                            siv::AssociatedData::new(&nonce),
                        ],
                    )
                } else {
                    let (tag, text) = ciphertext.split_at(16);
                    (
                        tag,
                        text,
                        [
                            siv::AssociatedData::new(&aad),
                            siv::AssociatedData::new(&[]),
                        ],
                    )
                };
                let associated_data = &associated_data[..1 + usize::from(with_nonce)];
                let tag: siv::Tag = tag.try_into().unwrap();
                let (index, verdict) = match case["result"].as_str().unwrap() {
                    "valid" => (0, Ok(())),
                    "invalid" => (1, Err(Error::Invalid)),
                    other => panic!("{context}: unknown verdict {other}"),
                };
                counts[index] += 1;
                let mut output = vec![SENTINEL; ciphertext.len() + 1];
                let mut in_place = ciphertext.to_vec();
                macro_rules! check {
                    ($key_type:ident) => {{
                        let cipher = siv::$key_type::new(&key.try_into().unwrap());
                        assert_eq!(
                            cipher.open_into(associated_data, ciphertext, &mut output, &tag),
                            verdict,
                            "{context}"
                        );
                        assert_eq!(
                            cipher.open_in_place(associated_data, &mut in_place, &tag),
                            verdict,
                            "{context}"
                        );
                        assert_eq!(output[ciphertext.len()], SENTINEL, "{context}");
                        assert_eq!(&output[..ciphertext.len()], in_place, "{context}");
                        if verdict.is_ok() {
                            assert_eq!(in_place, plaintext, "{context}");
                            assert_eq!(
                                cipher.seal_in_place(associated_data, &mut in_place),
                                Ok(tag),
                                "{context}"
                            );
                            assert_eq!(in_place, ciphertext, "{context}");
                        } else {
                            assert!(in_place.iter().all(|&byte| byte == 0), "{context}");
                        }
                    }};
                }
                match key.len() {
                    32 => check!(Aes128),
                    48 => check!(Aes192),
                    64 => check!(Aes256),
                    _ => panic!("{context}: invalid SIV key length"),
                }
            }
        }
        assert_eq!(counts, expected, "{name}");
        assert_eq!(
            document["numberOfTests"].as_u64().unwrap() as usize,
            counts.iter().sum::<usize>()
        );
    }
}

#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn wycheproof_aes_gcm() {
    let file = "wycheproof/testvectors_v1/aes_gcm_test.json";
    let document = json(file);
    assert_eq!(document["algorithm"], "AES-GCM");
    assert_eq!(document["schema"], "aead_test_schema_v1.json");

    let (mut valid, mut invalid_tag, mut empty_nonce) = (0, 0, 0);
    for group in document["testGroups"].as_array().unwrap() {
        assert_eq!(group["type"], "AeadTest");
        assert_eq!(group["tagSize"], 128);
        for case in group["tests"].as_array().unwrap() {
            let context = format!("{file} tcId {}", case["tcId"]);
            let valid_case = match case["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                other => panic!("{context}: unknown verdict {other}"),
            };
            let key = bytes(&case["key"], &context);
            assert_eq!(
                group["keySize"].as_u64().unwrap() as usize,
                key.len() * 8,
                "{context}"
            );
            let iv = bytes(&case["iv"], &context);
            assert_eq!(
                group["ivSize"].as_u64().unwrap() as usize,
                iv.len() * 8,
                "{context}"
            );
            let nonce = match gcm::Nonce::new(&iv) {
                Ok(nonce) => nonce,
                Err(Error::Argument) => {
                    assert!(!valid_case && iv.is_empty(), "{context}");
                    assert_eq!(
                        case["flags"],
                        serde_json::json!(["ZeroLengthIv"]),
                        "{context}"
                    );
                    empty_nonce += 1;
                    continue;
                }
                Err(error) => panic!("{context}: {error:?}"),
            };
            let aad = bytes(&case["aad"], &context);
            let plaintext = bytes(&case["msg"], &context);
            let ciphertext = bytes(&case["ct"], &context);
            let tag = gcm::Tag::from_bytes(&bytes(&case["tag"], &context)).unwrap();
            assert_eq!(tag.as_bytes().len(), 16, "{context}");
            assert_eq!(plaintext.len(), ciphertext.len(), "{context}");
            let expected = if valid_case {
                valid += 1;
                Ok(())
            } else {
                assert_eq!(
                    case["flags"],
                    serde_json::json!(["ModifiedTag"]),
                    "{context}"
                );
                invalid_tag += 1;
                Err(Error::Invalid)
            };

            let mut output = vec![SENTINEL; ciphertext.len() + 1];
            let mut in_place = ciphertext.clone();
            macro_rules! check {
                ($key_type:ident) => {{
                    let key = gcm::$key_type::new(&key.try_into().unwrap());
                    assert_eq!(
                        open_vector!(
                            key,
                            open_into,
                            open_short_tag_into,
                            gcm::TagLength,
                            tag,
                            (nonce, &aad, &ciphertext, &mut output)
                        ),
                        expected,
                        "{context}"
                    );
                    assert_eq!(
                        open_vector!(
                            key,
                            open_in_place,
                            open_short_tag_in_place,
                            gcm::TagLength,
                            tag,
                            (nonce, &aad, &mut in_place)
                        ),
                        expected,
                        "{context}"
                    );
                    assert_eq!(output[ciphertext.len()], SENTINEL, "{context}");
                    assert_eq!(&output[..ciphertext.len()], in_place, "{context}");
                    if valid_case {
                        assert_eq!(in_place, plaintext, "{context}");
                        let length = gcm::TagLength::FULL;
                        assert_eq!(
                            key.seal_into(nonce, &aad, &plaintext, &mut output, length),
                            Ok(tag.clone()),
                            "{context}"
                        );
                        assert_eq!(&output[..ciphertext.len()], ciphertext, "{context}");
                        assert_eq!(output[ciphertext.len()], SENTINEL, "{context}");

                        let mut stream = key.sealer(nonce, length).unwrap();
                        for chunk in aad.chunks(13) {
                            stream.update_aad(chunk).unwrap();
                        }
                        for chunk in in_place.chunks_mut(7) {
                            stream.update(chunk).unwrap();
                        }
                        assert_eq!(stream.finalize(), Ok(tag), "{context}");
                        assert_eq!(in_place, ciphertext, "{context}");
                    } else {
                        assert!(in_place.iter().all(|&byte| byte == 0), "{context}");
                    }
                }};
            }
            match key.len() {
                16 => check!(Aes128),
                24 => check!(Aes192),
                32 => check!(Aes256),
                _ => panic!("{context}: invalid AES-GCM key length"),
            }
        }
    }
    assert_eq!((valid, invalid_tag, empty_nonce), (229, 81, 6));
    assert_eq!(document["numberOfTests"], valid + invalid_tag + empty_nonce);
}

#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn wycheproof_aes_ccm() {
    let file = "wycheproof/testvectors_v1/aes_ccm_test.json";
    let document = json(file);
    // Valid, authentication failure, bad nonce length, and bad tag length.
    let mut counts = [[0u64; 4]; 3];
    for group in document["testGroups"].as_array().unwrap() {
        let width = group["keySize"].as_u64().unwrap();
        let index = match width {
            128 => 0,
            192 => 1,
            256 => 2,
            _ => panic!("{file}: unsupported AES-{width}"),
        };
        for case in group["tests"].as_array().unwrap() {
            let context = format!("{file} tcId {}", case["tcId"]);
            let valid = match case["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                verdict => panic!("{context}: unexpected verdict {verdict}"),
            };
            let key = bytes(&case["key"], &context);
            assert_eq!(key.len() as u64 * 8, width, "{context}");
            let iv = bytes(&case["iv"], &context);
            let tag_bytes = bytes(&case["tag"], &context);
            let nonce = match ccm::Nonce::new(&iv) {
                Ok(nonce) => nonce,
                Err(error) => {
                    assert!(!valid, "{context}");
                    assert_eq!(error, Error::Argument, "{context}");
                    counts[index][2] += 1;
                    continue;
                }
            };
            // Short tags open only with the footgun.
            if matches!(tag_bytes.len(), 4 | 6) && !cfg!(tc_footgun_short_tags) {
                continue;
            }
            let tag = match ccm::Tag::from_bytes(&tag_bytes) {
                Ok(tag) => tag,
                Err(error) => {
                    assert!(!valid, "{context}");
                    assert_eq!(error, Error::Argument, "{context}");
                    counts[index][3] += 1;
                    continue;
                }
            };

            let aad = bytes(&case["aad"], &context);
            let ciphertext = bytes(&case["ct"], &context);
            let plaintext = bytes(&case["msg"], &context);
            macro_rules! run {
                ($aes:ty) => {{
                    let key = <$aes>::new(key.as_slice().try_into().unwrap());
                    let mut opened = ciphertext.clone();
                    let mut output = vec![SENTINEL; ciphertext.len() + 1];
                    let expected = if valid { Ok(()) } else { Err(Error::Invalid) };
                    assert_eq!(
                        open_vector!(
                            key,
                            open_in_place,
                            open_short_tag_in_place,
                            ccm::TagLength,
                            tag,
                            (nonce, &aad, &mut opened)
                        ),
                        expected,
                        "{context}: in-place open"
                    );
                    assert_eq!(
                        open_vector!(
                            key,
                            open_into,
                            open_short_tag_into,
                            ccm::TagLength,
                            tag,
                            (nonce, &aad, &ciphertext, &mut output)
                        ),
                        expected,
                        "{context}: disjoint open"
                    );
                    assert_eq!(output.pop(), Some(SENTINEL), "{context}: output overrun");
                    assert_eq!(output, opened, "{context}: open output");
                    if valid {
                        assert_eq!(opened, plaintext, "{context}");
                        let mut sealed = plaintext.clone();
                        let length = ccm::TagLength::try_from(tag_bytes.len()).unwrap();
                        assert_eq!(
                            key.seal_in_place(nonce, &aad, &mut sealed, length).as_ref(),
                            Ok(&tag),
                            "{context}: seal tag"
                        );
                        assert_eq!(sealed, ciphertext, "{context}: seal ciphertext");
                        output.fill(SENTINEL);
                        output.push(SENTINEL);
                        assert_eq!(
                            key.seal_into(nonce, &aad, &plaintext, &mut output, length)
                                .as_ref(),
                            Ok(&tag),
                            "{context}: disjoint seal tag"
                        );
                        assert_eq!(output.pop(), Some(SENTINEL), "{context}: seal overrun");
                        assert_eq!(output, ciphertext, "{context}: disjoint seal ciphertext");
                    } else {
                        assert!(
                            opened.iter().all(|&byte| byte == 0),
                            "{context}: open cleanup"
                        );
                    }
                }};
            }
            match width {
                128 => run!(ccm::Aes128),
                192 => run!(ccm::Aes192),
                256 => run!(ccm::Aes256),
                _ => unreachable!(),
            }
            counts[index][usize::from(!valid)] += 1;
        }
    }
    if cfg!(tc_footgun_short_tags) {
        assert_eq!(counts, [[135, 27, 13, 9]; 3]);
        assert_eq!(
            document["numberOfTests"],
            counts.into_iter().flatten().sum::<u64>()
        );
    }
}

#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn wycheproof_aes_gmac() {
    let document = json("wycheproof/testvectors_v1/aes_gmac_test.json");
    let mut counts = [0; 2];
    for group in document["testGroups"].as_array().unwrap() {
        for case in group["tests"].as_array().unwrap() {
            let context = format!("GMAC tcId {}", case["tcId"]);
            let key = bytes(&case["key"], &context);
            let iv = bytes(&case["iv"], &context);
            let nonce = gcm::Nonce::new(&iv).unwrap();
            let message = bytes(&case["msg"], &context);
            let tag = gcm::Tag::from_bytes(&bytes(&case["tag"], &context)).unwrap();
            let (index, verdict) = match case["result"].as_str().unwrap() {
                "valid" => (0, Ok(())),
                "invalid" => (1, Err(Error::Invalid)),
                other => panic!("{context}: unknown verdict {other}"),
            };
            counts[index] += 1;
            // GMAC authenticates only associated data. The GCM payload is empty.
            macro_rules! check {
                ($key_type:ident) => {{
                    let cipher = gcm::$key_type::new(&key.try_into().unwrap());
                    assert_eq!(
                        open_vector!(
                            cipher,
                            open_in_place,
                            open_short_tag_in_place,
                            gcm::TagLength,
                            tag,
                            (nonce, &message, &mut [])
                        ),
                        verdict,
                        "{context}"
                    );
                    if verdict.is_ok() {
                        assert_eq!(
                            cipher.seal_in_place(nonce, &message, &mut [], gcm::TagLength::FULL),
                            Ok(tag),
                            "{context}"
                        );
                    }
                }};
            }
            match group["keySize"].as_u64().unwrap() {
                128 => check!(Aes128),
                192 => check!(Aes192),
                256 => check!(Aes256),
                _ => panic!("{context}: invalid GMAC key length"),
            }
        }
    }
    assert_eq!(counts, [90, 324]);
    assert_eq!(
        document["numberOfTests"].as_u64().unwrap() as usize,
        counts.iter().sum::<usize>()
    );
}

#[derive(Clone, Copy)]
enum Wrap {
    Kw,
    Kwp,
}

#[derive(Clone, Copy)]
enum KeyWrapOperation {
    Wrap,
    Unwrap,
}

fn key_wrap<'a>(
    mode: Wrap,
    operation: KeyWrapOperation,
    key: &[u8],
    input: &[u8],
    output: &'a mut [u8],
) -> Result<&'a mut [u8], Error> {
    macro_rules! call {
        ($key_type:ident) => {{
            let key = keywrap::$key_type::new(key.try_into().unwrap());
            match (mode, operation) {
                (Wrap::Kw, KeyWrapOperation::Wrap) => key.wrap_into(input, output),
                (Wrap::Kw, KeyWrapOperation::Unwrap) => key.unwrap_into(input, output),
                (Wrap::Kwp, KeyWrapOperation::Wrap) => key.wrap_padded_into(input, output),
                (Wrap::Kwp, KeyWrapOperation::Unwrap) => key.unwrap_padded_into(input, output),
            }
        }};
    }
    match key.len() {
        16 => call!(Aes128),
        24 => call!(Aes192),
        32 => call!(Aes256),
        _ => panic!("invalid AES KEK width"),
    }
}

fn unwrap_case(mode: Wrap, key: &[u8], ciphertext: &[u8], expected: Option<&[u8]>, context: &str) {
    let working_len = ciphertext.len().saturating_sub(8);
    let mut output = vec![SENTINEL; working_len + 1];
    let result = key_wrap(mode, KeyWrapOperation::Unwrap, key, ciphertext, &mut output);
    if let Some(plaintext) = expected {
        assert_eq!(result.as_deref(), Ok(plaintext), "{context}");
    } else {
        let malformed = ciphertext.len() < if matches!(mode, Wrap::Kw) { 24 } else { 16 }
            || ciphertext.len() % 8 != 0;
        if malformed {
            assert_eq!(result, Err(Error::Argument), "{context}");
            assert!(output.iter().all(|&byte| byte == SENTINEL), "{context}");
        } else {
            assert_eq!(result, Err(Error::Invalid), "{context}");
            assert!(
                output[..working_len].iter().all(|&byte| byte == 0),
                "{context}"
            );
        }
    }
    assert_eq!(output[working_len], SENTINEL, "{context}: output overrun");
}

fn wrap_case(mode: Wrap, key: &[u8], plaintext: &[u8], expected: &[u8], context: &str) {
    let mut output = vec![SENTINEL; expected.len() + 1];
    let result = key_wrap(mode, KeyWrapOperation::Wrap, key, plaintext, &mut output);
    assert_eq!(result.as_deref(), Ok(expected), "{context}");
    assert_eq!(
        output[expected.len()],
        SENTINEL,
        "{context}: output overrun"
    );
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn nist_aes_kw_kwp_vectors() {
    for (name, mode) in [("KW", Wrap::Kw), ("KWP", Wrap::Kwp)] {
        for bits in [128, 192, 256] {
            for (test, wrapping, expected_failed) in [("AE", true, 0), ("AD", false, 100)] {
                let file = format!("aes/kw/{name}_{test}_{bits}.txt");
                let vectors = corpus(&file);
                let trials = records(&vectors);
                assert_eq!(trials.len(), 500, "{file}");
                let mut failed = 0;
                for trial in trials {
                    let context = format!("{file}:{} COUNT={}", trial.line, trial.number("COUNT"));
                    let key = trial.bytes("K");
                    assert_eq!(key.len() * 8, bits, "{context}");
                    let ciphertext = trial.bytes("C");
                    if trial.failed {
                        assert!(!wrapping, "{context}");
                        unwrap_case(mode, &key, &ciphertext, None, &context);
                        failed += 1;
                    } else {
                        let plaintext = trial.bytes("P");
                        let length = trial
                            .parameter("PLAINTEXT LENGTH")
                            .parse::<usize>()
                            .unwrap();
                        assert_eq!(plaintext.len() * 8, length, "{context}");
                        if wrapping {
                            wrap_case(mode, &key, &plaintext, &ciphertext, &context);
                        } else {
                            unwrap_case(mode, &key, &ciphertext, Some(&plaintext), &context);
                        }
                    }
                }
                assert_eq!(failed, expected_failed, "{file}");
            }
        }
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn wycheproof_aes_kw_kwp_vectors() {
    for (name, mode, counts) in [
        ("aes_wrap", Wrap::Kw, (36, 129, 3)),
        ("aes_kwp", Wrap::Kwp, (77, 177, 0)),
    ] {
        let file = format!("wycheproof/testvectors_v1/{name}_test.json");
        let vectors = json(&file);
        let (mut valid, mut invalid, mut acceptable) = (0, 0, 0);
        for group in vectors["testGroups"].as_array().unwrap() {
            for trial in group["tests"].as_array().unwrap() {
                let context = format!("{file} tcId={}", trial["tcId"]);
                let key = bytes(&trial["key"], &context);
                assert_eq!(
                    (8 * key.len()) as u64,
                    group["keySize"].as_u64().unwrap(),
                    "{context}"
                );
                let plaintext = bytes(&trial["msg"], &context);
                let ciphertext = bytes(&trial["ct"], &context);
                match trial["result"].as_str().unwrap() {
                    "valid" => {
                        wrap_case(mode, &key, &plaintext, &ciphertext, &context);
                        unwrap_case(mode, &key, &ciphertext, Some(&plaintext), &context);
                        valid += 1;
                        continue;
                    }
                    "invalid" => (),
                    "acceptable" => {
                        // The library's RFC 3394 interface requires at least 16 bytes.
                        assert!(matches!(mode, Wrap::Kw), "{context}");
                        assert_eq!(trial["flags"], serde_json::json!(["ShortKey"]), "{context}");
                        assert_eq!(plaintext.len(), 8, "{context}");
                        acceptable += 1;
                    }
                    value => panic!("{context}: unknown verdict {value}"),
                }
                unwrap_case(mode, &key, &ciphertext, None, &context);
                if plaintext.is_empty()
                    || matches!(mode, Wrap::Kw)
                        && (plaintext.len() < 16 || plaintext.len() % 8 != 0)
                {
                    let mut output = vec![SENTINEL; plaintext.len().next_multiple_of(8) + 8];
                    assert_eq!(
                        key_wrap(mode, KeyWrapOperation::Wrap, &key, &plaintext, &mut output),
                        Err(Error::Argument),
                        "{context}"
                    );
                    assert!(output.iter().all(|&byte| byte == SENTINEL), "{context}");
                }
                invalid += 1;
            }
        }
        assert_eq!((valid, invalid, acceptable), counts, "{file}");
        assert_eq!(
            valid + invalid,
            vectors["numberOfTests"].as_u64().unwrap(),
            "{file}"
        );
    }
}

fn by_id<'a>(group: &'a Value, id: &str, list: &str) -> BTreeMap<u64, &'a Value> {
    let items = group[list].as_array().unwrap();
    let map: BTreeMap<_, _> = items
        .iter()
        .map(|item| (item[id].as_u64().unwrap(), item))
        .collect();
    assert_eq!(items.len(), map.len(), "duplicate {id}");
    map
}

fn aes_ctr(key: &[u8], iv: [u8; 16], data: &mut [u8]) -> Result<(), Error> {
    match key.len() {
        16 => modes::Aes128::new(key.try_into().unwrap())?
            .ctr(iv)
            .apply_keystream(data),
        24 => modes::Aes192::new(key.try_into().unwrap())?
            .ctr(iv)
            .apply_keystream(data),
        32 => modes::Aes256::new(key.try_into().unwrap())?
            .ctr(iv)
            .apply_keystream(data),
        _ => panic!("invalid AES-CTR key width"),
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn nist_acvp_aes_ctr_vectors() {
    let prompt = json("aes/acvp_ctr/prompt.json");
    let expected = json("aes/acvp_ctr/expectedResults.json");
    let groups = by_id(&prompt, "tgId", "testGroups");
    let answers = by_id(&expected, "tgId", "testGroups");
    assert_eq!(groups.len(), answers.len());
    assert_eq!(groups.len(), 6);
    let (mut tested, mut unaligned) = (0, 0);
    for (group_id, group) in groups {
        assert_eq!(group["testType"], "AFT");
        let encrypt = match group["direction"].as_str().unwrap() {
            "encrypt" => true,
            "decrypt" => false,
            direction => panic!("AES-CTR tgId={group_id}: unknown direction {direction}"),
        };
        let trials = by_id(group, "tcId", "tests");
        let outputs = by_id(answers[&group_id], "tcId", "tests");
        assert_eq!(trials.len(), outputs.len());
        assert_eq!(trials.len(), 25);
        for (id, trial) in trials {
            let context = format!("AES-CTR tgId={group_id} tcId={id}");
            let bits = trial["payloadLen"].as_u64().unwrap();
            // The byte-oriented Rust API, like the native C runner, uses byte-aligned inputs.
            if bits % 8 != 0 {
                unaligned += 1;
                continue;
            }
            let key = bytes(&trial["key"], &context);
            assert_eq!(
                (8 * key.len()) as u64,
                group["keyLen"].as_u64().unwrap(),
                "{context}"
            );
            let answer = outputs[&id];
            let (input, output, iv) = if encrypt {
                (&trial["pt"], &answer["ct"], &answer["iv"])
            } else {
                (&trial["ct"], &answer["pt"], &trial["iv"])
            };
            let mut actual = bytes(input, &context);
            let expected = bytes(output, &context);
            assert_eq!((actual.len() * 8) as u64, bits, "{context}");
            aes_ctr(&key, bytes(iv, &context).try_into().unwrap(), &mut actual)
                .unwrap_or_else(|error| panic!("{context}: {error}"));
            assert_eq!(actual, expected, "{context}");
            tested += 1;
        }
    }
    assert_eq!((tested, unaligned), (98, 52));
}

struct EaxCase<'a> {
    key: &'a [u8],
    nonce: &'a [u8],
    aad: &'a [u8],
    plaintext: &'a [u8],
    ciphertext: &'a [u8],
    tag: &'a [u8],
}

fn eax_case(case: EaxCase<'_>, valid: bool, context: &str) {
    let tag = eax::Tag::from_bytes(case.tag).unwrap();
    macro_rules! run {
        ($key_type:ident) => {{
            let key = eax::$key_type::new(case.key.try_into().unwrap());
            let mut output = vec![SENTINEL; case.ciphertext.len() + 1];
            let status = open_vector!(
                key,
                open_into,
                open_short_tag_into,
                eax::TagLength,
                tag,
                (case.nonce, case.aad, case.ciphertext, &mut output)
            );
            let mut opened_in_place = case.ciphertext.to_vec();
            assert_eq!(
                open_vector!(
                    key,
                    open_in_place,
                    open_short_tag_in_place,
                    eax::TagLength,
                    tag,
                    (case.nonce, case.aad, &mut opened_in_place)
                ),
                status,
                "{context}: open in place"
            );
            if valid {
                assert_eq!(status, Ok(()), "{context}");
                assert_eq!(
                    &output[..case.ciphertext.len()],
                    case.plaintext,
                    "{context}"
                );
                assert_eq!(
                    opened_in_place, case.plaintext,
                    "{context}: plaintext in place"
                );
                let tag_length = case.tag.len().try_into().unwrap();
                let mut sealed = vec![SENTINEL; case.ciphertext.len() + 1];
                let produced = key
                    .seal_into(
                        case.nonce,
                        case.aad,
                        case.plaintext,
                        &mut sealed,
                        tag_length,
                    )
                    .unwrap_or_else(|error| panic!("{context} seal into: {error}"));
                assert_eq!(produced, tag, "{context}: detached tag");
                assert_eq!(
                    &sealed[..case.ciphertext.len()],
                    case.ciphertext,
                    "{context}"
                );
                assert_eq!(
                    sealed[case.ciphertext.len()],
                    SENTINEL,
                    "{context}: seal overrun"
                );
                let mut payload = case.plaintext.to_vec();
                let generated = key
                    .seal_in_place(case.nonce, case.aad, &mut payload, tag_length)
                    .unwrap_or_else(|error| panic!("{context} seal: {error}"));
                assert_eq!(payload, case.ciphertext, "{context}");
                assert_eq!(generated, tag, "{context}");
            } else {
                assert_eq!(status, Err(Error::Invalid), "{context}");
                assert!(
                    output[..case.ciphertext.len()]
                        .iter()
                        .all(|&byte| byte == 0),
                    "{context}"
                );
                assert!(
                    opened_in_place.iter().all(|&byte| byte == 0),
                    "{context}: in-place output cleanup"
                );
            }
            assert_eq!(
                output[case.ciphertext.len()],
                SENTINEL,
                "{context}: output overrun"
            );
        }};
    }
    match case.key.len() {
        16 => run!(Aes128),
        24 => run!(Aes192),
        32 => run!(Aes256),
        _ => panic!("{context}: invalid AES-EAX key width"),
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn aes_eax_appendix_g_and_wycheproof() {
    let file = "aes/eax/rfc_eax.txt";
    let input = corpus(file);
    let c_style = input
        .lines()
        .map(|line| {
            if line.starts_with('#') {
                line.to_owned()
            } else {
                line.replacen(':', "=", 1)
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let trials = records(&c_style);
    assert_eq!(trials.len(), 10, "{file}");
    for trial in trials {
        let context = format!("{file}:{}", trial.line);
        let combined = trial.bytes("CIPHER");
        let (ciphertext, tag) = combined.split_at(combined.len() - 16);
        eax_case(
            EaxCase {
                key: &trial.bytes("KEY"),
                nonce: &trial.bytes("NONCE"),
                aad: &trial.bytes("HEADER"),
                plaintext: &trial.bytes("MSG"),
                ciphertext,
                tag,
            },
            true,
            &context,
        );
    }
    let file = "wycheproof/testvectors_v1/aes_eax_test.json";
    let vectors = json(file);
    let mut counts = [[0; 2]; 3];
    for group in vectors["testGroups"].as_array().unwrap() {
        let width = group["keySize"].as_u64().unwrap();
        let index = match width {
            128 => 0,
            192 => 1,
            256 => 2,
            _ => panic!("{file}: unknown key width {width}"),
        };
        assert_eq!(group["tagSize"].as_u64(), Some(128), "{file}");
        for trial in group["tests"].as_array().unwrap() {
            let context = format!("{file} tcId={}", trial["tcId"]);
            let field = |name| bytes(&trial[name], &context);
            let passes = match trial["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                value => panic!("{context}: unknown verdict {value}"),
            };
            let key = field("key");
            let nonce = field("iv");
            let plaintext = field("msg");
            let ciphertext = field("ct");
            assert_eq!(key.len() as u64 * 8, width, "{context}");
            assert_eq!(
                group["ivSize"].as_u64(),
                Some(nonce.len() as u64 * 8),
                "{context}"
            );
            assert_eq!(plaintext.len(), ciphertext.len(), "{context}");
            eax_case(
                EaxCase {
                    key: &key,
                    nonce: &nonce,
                    aad: &field("aad"),
                    plaintext: &plaintext,
                    ciphertext: &ciphertext,
                    tag: &field("tag"),
                },
                passes,
                &context,
            );
            counts[index][usize::from(!passes)] += 1;
        }
    }
    assert_eq!(counts, [[65, 27], [47, 27], [47, 27]]);
    assert_eq!(
        counts.into_iter().flatten().sum::<u64>(),
        vectors["numberOfTests"].as_u64().unwrap()
    );
}

#[cfg(feature = "footgun-eax-prime")]
fn eax_prime_case(
    key: &[u8],
    header: &[u8],
    plaintext: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    context: &str,
) {
    let key = tiny_crypto_rust::aead::eax_prime::Aes128::new(key.try_into().unwrap());
    let tag: tiny_crypto_rust::aead::eax_prime::Tag = tag.try_into().unwrap();
    let mut output = plaintext.to_vec();
    assert_eq!(key.seal_in_place(header, &mut output), Ok(tag), "{context}");
    assert_eq!(output, ciphertext, "{context}");
    assert_eq!(
        key.open_in_place(header, &mut output, &tag),
        Ok(()),
        "{context}"
    );
    assert_eq!(output, plaintext, "{context}");
}

#[cfg(feature = "footgun-eax-prime")]
#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn c12_22_eax_prime_vectors() {
    let file = "aes/eax/eax_prime_c12_22.json";
    let vectors = json(file);
    let mut tested = 0;
    for group in vectors["testGroups"].as_array().unwrap() {
        assert_eq!(group["keySize"], 128);
        for trial in group["tests"].as_array().unwrap() {
            let context = format!("{file} tcId={}", trial["tcId"]);
            let field = |name| bytes(&trial[name], &context);
            assert_eq!(trial["result"], "valid", "{context}");
            eax_prime_case(
                &field("key"),
                &field("cleartext"),
                &field("msg"),
                &field("ct"),
                &field("tag"),
                &context,
            );
            tested += 1;
        }
    }
    assert_eq!(tested, 4);
}
