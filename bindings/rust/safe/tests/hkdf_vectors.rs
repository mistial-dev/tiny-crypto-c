// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex};
use serde_json::Value;
use std::collections::BTreeMap;
use tiny_crypto_rust::{kdf::hkdf, Error};

type Derive = fn(&[u8], &[hkdf::InputPart<'_>], &[u8], &mut [u8]) -> Result<(), Error>;

fn derive_for(name: &str) -> Option<Derive> {
    match name {
        "SHA-1" => Some(hkdf::Sha1::derive_parts_into),
        "SHA2-224" => Some(hkdf::Sha224::derive_parts_into),
        "SHA2-256" => Some(hkdf::Sha256::derive_parts_into),
        "SHA2-384" => Some(hkdf::Sha384::derive_parts_into),
        "SHA2-512" => Some(hkdf::Sha512::derive_parts_into),
        "SHA2-512/224" | "SHA2-512/256" | "SHA3-224" | "SHA3-256" | "SHA3-384" | "SHA3-512" => None,
        _ => panic!("unknown HKDF hash {name}"),
    }
}

fn json(file: &str) -> Value {
    serde_json::from_str(&corpus(file)).unwrap_or_else(|error| panic!("{file}: {error}"))
}

fn bytes(value: &Value, context: &str) -> Vec<u8> {
    decode_hex(
        value
            .as_str()
            .unwrap_or_else(|| panic!("{context}: expected hex string")),
        context,
    )
}

fn named_array<'a>(value: &'a Value, label: &str) -> &'a [Value] {
    value[label]
        .as_array()
        .unwrap_or_else(|| panic!("missing {label} array"))
}

fn by_id<'a>(values: &'a [Value], id: &str) -> BTreeMap<u64, &'a Value> {
    let map: BTreeMap<_, _> = values
        .iter()
        .map(|value| (value[id].as_u64().unwrap(), value))
        .collect();
    assert_eq!(map.len(), values.len(), "duplicate {id}");
    map
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn wycheproof_hkdf_vectors() {
    let mut valid = 0;
    let mut invalid = 0;
    for (name, hash) in [
        ("sha1", "SHA-1"),
        ("sha256", "SHA2-256"),
        ("sha384", "SHA2-384"),
        ("sha512", "SHA2-512"),
    ] {
        let file = format!("wycheproof/testvectors_v1/hkdf_{name}_test.json");
        let vectors = json(&file);
        let derive = derive_for(hash).unwrap();
        let mut tested = 0;
        for group in named_array(&vectors, "testGroups") {
            for trial in named_array(group, "tests") {
                let context = format!("{file} tcId={}", trial["tcId"]);
                let salt = bytes(&trial["salt"], &context);
                let ikm = bytes(&trial["ikm"], &context);
                let info = bytes(&trial["info"], &context);
                let size = usize::try_from(trial["size"].as_u64().unwrap()).unwrap();
                let mut output = vec![0xa5; size];
                let status = derive(&salt, &[hkdf::InputPart::new(&ikm)], &info, &mut output);
                match trial["result"].as_str().unwrap() {
                    "valid" => {
                        assert_eq!(status, Ok(()), "{context}");
                        assert_eq!(output, bytes(&trial["okm"], &context), "{context}");
                        valid += 1;
                    }
                    "invalid" => {
                        assert_eq!(status, Err(Error::Limit), "{context}");
                        assert!(output.iter().all(|&byte| byte == 0xa5), "{context}");
                        invalid += 1;
                    }
                    outcome => panic!("{context}: unexpected outcome {outcome}"),
                }
                tested += 1;
            }
        }
        assert_eq!(tested, vectors["numberOfTests"].as_u64().unwrap(), "{file}");
    }
    assert_eq!((valid, invalid), (327, 12));
}

fn fixed_info(trial: &Value, bits: u32, context: &str) -> Vec<u8> {
    let mut info = Vec::new();
    for party in ["fixedInfoPartyU", "fixedInfoPartyV"] {
        info.extend(bytes(&trial[party]["partyId"], context));
        if let Some(ephemeral) = trial[party].get("ephemeralData") {
            info.extend(bytes(ephemeral, context));
        }
    }
    info.extend(bits.to_be_bytes());
    info
}

fn acvp_trial(derive: Derive, trial: &Value, multi: bool, context: &str) -> Vec<Vec<u8>> {
    let params = if multi {
        &trial["kdfMultiExpansionParameter"]
    } else {
        &trial["kdfParameter"]
    };
    let salt = bytes(&params["salt"], context);
    let shared = bytes(&params["z"], context);
    let mut parts = vec![hkdf::InputPart::new(&shared)];
    let auxiliary;
    if let Some(value) = params.get("t") {
        auxiliary = bytes(value, context);
        parts.push(hkdf::InputPart::new(&auxiliary));
    }
    let run = |bits: u32, info: &[u8]| {
        assert!(
            bits > 0 && bits % 8 == 0,
            "{context}: invalid output length {bits}"
        );
        let mut output = vec![0; (bits / 8) as usize];
        derive(&salt, &parts, info, &mut output)
            .unwrap_or_else(|error| panic!("{context}: {error}"));
        output
    };
    if multi {
        named_array(params, "iterationParameters")
            .iter()
            .map(|iteration| {
                let bits = u32::try_from(iteration["l"].as_u64().unwrap()).unwrap();
                run(bits, &bytes(&iteration["fixedInfo"], context))
            })
            .collect()
    } else {
        let bits = u32::try_from(params["l"].as_u64().unwrap()).unwrap();
        vec![run(bits, &fixed_info(trial, bits, context))]
    }
}

fn acvp_expected(trial: &Value, multi: bool, context: &str) -> Vec<Vec<u8>> {
    if multi {
        named_array(trial, "dkms")
            .iter()
            .map(|output| bytes(output, context))
            .collect()
    } else {
        vec![bytes(&trial["dkm"], context)]
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn nist_acvp_hkdf_vectors() {
    for (revision, counts) in [("r1", (360, 40, 600, 0)), ("r2", (720, 80, 1200, 400))] {
        let directory = format!("kdf/acvp_hkdf/{revision}");
        let vectors = json(&format!("{directory}/prompt.json"));
        let answers = json(&format!("{directory}/expectedResults.json"));
        for data in [&vectors, &answers] {
            assert_eq!(data["algorithm"], "KDA", "{directory}");
            assert_eq!(data["mode"], "HKDF", "{directory}");
            assert_eq!(data["revision"], vectors["revision"], "{directory}");
        }
        let groups = by_id(named_array(&vectors, "testGroups"), "tgId");
        let expected_groups = by_id(named_array(&answers, "testGroups"), "tgId");
        assert_eq!(groups.len(), expected_groups.len(), "{directory}");
        let (mut passed, mut rejected, mut skipped, mut multi_cases) = (0, 0, 0, 0);
        for (group_id, group) in groups {
            let trials = by_id(named_array(group, "tests"), "tcId");
            let expected = by_id(named_array(expected_groups[&group_id], "tests"), "tcId");
            assert_eq!(trials.len(), expected.len(), "{directory} tgId={group_id}");
            let multi = group["multiExpansion"].as_bool().unwrap_or(false);
            let config = if multi {
                "kdfMultiExpansionConfiguration"
            } else {
                "kdfConfiguration"
            };
            let hash = group[config]["hmacAlg"].as_str().unwrap();
            let Some(derive) = derive_for(hash) else {
                skipped += trials.len();
                continue;
            };
            for (trial_id, trial) in trials {
                let context = format!("{directory} tgId={group_id} tcId={trial_id} {hash}");
                let actual = acvp_trial(derive, trial, multi, &context);
                match group["testType"].as_str().unwrap() {
                    "AFT" => {
                        assert_eq!(
                            actual,
                            acvp_expected(expected[&trial_id], multi, &context),
                            "{context}"
                        );
                        passed += 1;
                    }
                    "VAL" => {
                        let valid = actual == acvp_expected(trial, multi, &context);
                        assert_eq!(
                            valid,
                            expected[&trial_id]["testPassed"].as_bool().unwrap(),
                            "{context}"
                        );
                        if valid {
                            passed += 1;
                        } else {
                            rejected += 1;
                        }
                    }
                    test_type => panic!("{context}: unknown HKDF test type {test_type}"),
                }
                multi_cases += usize::from(multi);
            }
        }
        assert_eq!(
            (passed, rejected, skipped, multi_cases),
            counts,
            "{directory}"
        );
    }
}
