// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex, records, Record};
use serde_json::Value;
use tiny_crypto_rust::{
    mac::{cmac, des_cmac},
    Error,
};

struct Case<'a> {
    key: &'a [u8],
    message: &'a [u8],
    tag: &'a [u8],
    valid: Option<bool>,
}

fn run(case: Case<'_>, is_aes: bool, context: &str) {
    // Tags below the minimum need the footgun. Both CMAC widths use 8 bytes.
    if case.tag.len() < cmac::MIN_TAG_BYTES && !cfg!(tc_footgun_short_tags) {
        return;
    }
    macro_rules! cmac {
        ($algorithm:path, $min:expr) => {{
            let key = <$algorithm>::new(case.key.try_into().unwrap());
            #[cfg(tc_footgun_short_tags)]
            let short = case.tag.len() < $min;
            if let Some(valid) = case.valid {
                #[cfg(tc_footgun_short_tags)]
                let actual = if short {
                    key.verify_short_tag(case.message, case.tag)
                } else {
                    key.verify(case.message, case.tag)
                };
                #[cfg(not(tc_footgun_short_tags))]
                let actual = key.verify(case.message, case.tag);
                let expected = if valid { Ok(()) } else { Err(Error::Invalid) };
                assert_eq!(actual, expected, "{context}");
            } else {
                let mut output = vec![0; case.tag.len()];
                #[cfg(tc_footgun_short_tags)]
                let result = if short {
                    key.authenticate_short_tag(case.message, &mut output)
                } else {
                    key.authenticate_into(case.message, &mut output)
                };
                #[cfg(not(tc_footgun_short_tags))]
                let result = key.authenticate_into(case.message, &mut output);
                assert_eq!(result, Ok(()), "{context}");
                assert_eq!(output, case.tag, "{context}");
            }
        }};
    }
    match (is_aes, case.key.len()) {
        (true, 16) => cmac!(cmac::Aes128, cmac::MIN_TAG_BYTES),
        (true, 24) => cmac!(cmac::Aes192, cmac::MIN_TAG_BYTES),
        (true, 32) => cmac!(cmac::Aes256, cmac::MIN_TAG_BYTES),
        (false, 16) => cmac!(des_cmac::Tdea2Key, des_cmac::MIN_TAG_BYTES),
        (false, 24) => cmac!(des_cmac::Tdea3Key, des_cmac::MIN_TAG_BYTES),
        _ => panic!("{context}: unsupported CMAC key width"),
    }
}

fn verdict(trial: &Record<'_>, verify: bool, context: &str) -> Option<bool> {
    match trial
        .optional_field("Result")
        .and_then(|value| value.split_whitespace().next())
    {
        Some("P") if verify => Some(true),
        Some("F") if verify => Some(false),
        None if !verify => None,
        value => panic!("{context}: invalid CMAC verdict {value:?}"),
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn nist_aes_tdea_cmac_vectors() {
    for (suite, name, key_width, generate, verify, invalid_bundles) in [
        ("aes", "AES128", 16, 96, 240, 0),
        ("aes", "AES192", 24, 144, 360, 0),
        ("aes", "AES256", 32, 96, 240, 0),
        ("des", "TDES2", 16, 96, 360, 72),
        ("des", "TDES3", 24, 96, 240, 0),
    ] {
        for (operation, count) in [("Gen", generate), ("Ver", verify)] {
            let file = format!("{suite}/cmac/CMAC{operation}{name}.rsp");
            let input = corpus(&file);
            let trials = records(&input);
            assert_eq!(trials.len(), count, "{file}");
            let mut malformed = 0;
            let is_aes = suite == "aes";
            let verifying = operation == "Ver";
            for (index, trial) in trials.iter().enumerate() {
                let context = format!("{file}:{} Count={index}", trial.line);
                assert_eq!(trial.number("Count"), index, "{context}");
                let valid = verdict(trial, verifying, &context);
                let key = if is_aes {
                    assert_eq!(trial.number("Klen"), key_width, "{context}");
                    trial.bytes("Key")
                } else {
                    assert_eq!(trial.number("Klen"), key_width / 8, "{context}");
                    let k1 = trial.bytes("Key1");
                    let k2 = trial.bytes("Key2");
                    let k3 = trial.bytes("Key3");
                    assert_eq!([k1.len(), k2.len(), k3.len()], [8; 3], "{context}");
                    if key_width == 16 {
                        // The two-key Rust type represents K1 || K2 and reuses K1 as K3.
                        if k3 != k1 {
                            assert_eq!(valid, Some(false), "{context}");
                            malformed += 1;
                            continue;
                        }
                        [k1, k2].concat()
                    } else {
                        [k1, k2, k3].concat()
                    }
                };
                assert_eq!(key.len(), key_width, "{context}");
                let mut message = trial.bytes("Msg");
                let length = trial.number("Mlen");
                if length == 0 {
                    assert_eq!(message, [0], "{context}: empty-message placeholder");
                    message.clear();
                }
                assert_eq!(message.len(), length, "{context}");
                let tag = trial.bytes("Mac");
                assert_eq!(tag.len(), trial.number("Tlen"), "{context}");
                run(
                    Case {
                        key: &key,
                        message: &message,
                        tag: &tag,
                        valid,
                    },
                    is_aes,
                    &context,
                );
            }
            assert_eq!(
                malformed,
                if verifying { invalid_bundles } else { 0 },
                "{file}"
            );
        }
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn wycheproof_aes_cmac_vectors() {
    let file = "wycheproof/testvectors_v1/aes_cmac_test.json";
    let vectors: Value = serde_json::from_str(&corpus(file)).unwrap();
    let (mut valid, mut rejected, mut unsupported) = (0, 0, 0);
    let groups = vectors["testGroups"].as_array().unwrap();
    for group in groups {
        for trial in group["tests"].as_array().unwrap() {
            let context = format!("{file} tcId={}", trial["tcId"]);
            let bytes = |name: &str| decode_hex(trial[name].as_str().unwrap(), &context);
            let key = bytes("key");
            let tag = bytes("tag");
            assert_eq!(
                (key.len() * 8) as u64,
                group["keySize"].as_u64().unwrap(),
                "{context}"
            );
            let verified = match trial["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                value => panic!("{context}: unknown Wycheproof verdict {value}"),
            };
            if !matches!(key.len(), 16 | 24 | 32) {
                assert!(!verified, "{context}");
                unsupported += 1;
                continue;
            }
            assert_eq!(
                (tag.len() * 8) as u64,
                group["tagSize"].as_u64().unwrap(),
                "{context}"
            );
            run(
                Case {
                    key: &key,
                    message: &bytes("msg"),
                    tag: &tag,
                    valid: Some(verified),
                },
                true,
                &context,
            );
            if verified {
                valid += 1;
            } else {
                rejected += 1;
            }
        }
    }
    assert_eq!((valid, rejected, unsupported), (63, 243, 5));
    assert_eq!(
        valid + rejected + unsupported,
        vectors["numberOfTests"].as_u64().unwrap()
    );
}
