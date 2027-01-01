// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex, records};
use serde_json::Value;
use tiny_crypto_rust::{
    des::{Tdea2Key, Tdea3Key},
    Error,
};

const ONE_KEY: bool = cfg!(feature = "footgun-single-des");
const WEAK_KEYS: bool = cfg!(feature = "footgun-des-weak-keys");

#[derive(Clone, Copy)]
enum Mode {
    Ecb,
    Cbc,
    Cfb1,
    Cfb8,
    Cfb64,
    Ofb,
}

fn apply(
    mode: Mode,
    encrypt: bool,
    key: &[u8],
    iv: [u8; 8],
    data: &mut [u8],
    bits: Option<usize>,
) -> Result<(), Error> {
    macro_rules! apply_mode {
        ($key_type:ident) => {{
            let schedule = $key_type::new(key.try_into().unwrap())?;
            match (mode, encrypt) {
                (Mode::Ecb, encrypt) => {
                    let mut blocks = data.chunks_exact_mut(8);
                    for block in &mut blocks {
                        let block = block.try_into().unwrap();
                        if encrypt {
                            schedule.encrypt_block(block)?;
                        } else {
                            schedule.decrypt_block(block)?;
                        }
                    }
                    assert!(blocks.into_remainder().is_empty());
                    Ok(())
                }
                (Mode::Cbc, true) => schedule.cbc_encryptor(iv).process_in_place(data),
                (Mode::Cbc, false) => schedule.cbc_decryptor(iv).process_in_place(data),
                (Mode::Cfb1, true) => schedule
                    .cfb1_encryptor(iv)
                    .process_bits_in_place(data, bits.unwrap()),
                (Mode::Cfb1, false) => schedule
                    .cfb1_decryptor(iv)
                    .process_bits_in_place(data, bits.unwrap()),
                (Mode::Cfb8, true) => schedule.cfb8_encryptor(iv).process_in_place(data),
                (Mode::Cfb8, false) => schedule.cfb8_decryptor(iv).process_in_place(data),
                (Mode::Cfb64, true) => schedule.cfb64_encryptor(iv).finish(data),
                (Mode::Cfb64, false) => schedule.cfb64_decryptor(iv).finish(data),
                (Mode::Ofb, _) => schedule.ofb(iv).apply_in_place(data),
            }
        }};
    }
    match key.len() {
        #[cfg(feature = "footgun-single-des")]
        8 => {
            use tiny_crypto_rust::des::Des;
            apply_mode!(Des)
        }
        16 => apply_mode!(Tdea2Key),
        24 => apply_mode!(Tdea3Key),
        n => panic!("unknown DES/TDEA key width {n}"),
    }
}

fn binary_bits(value: &str, context: &str) -> Vec<u8> {
    let mut packed = vec![0; value.len().div_ceil(8)];
    for (index, digit) in value.bytes().enumerate() {
        assert!(
            matches!(digit, b'0' | b'1'),
            "{context}: non-binary CFB1 input"
        );
        packed[index / 8] |= (digit - b'0') << (7 - index % 8);
    }
    packed
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn nist_des_tdea_kat_and_multiblock() {
    for (name, mode) in [
        ("TECB", Mode::Ecb),
        ("TCBC", Mode::Cbc),
        ("TCFB1", Mode::Cfb1),
        ("TCFB8", Mode::Cfb8),
        ("TCFB64", Mode::Cfb64),
        ("TOFB", Mode::Ofb),
    ] {
        for (directory, suffix, count, key_length) in [
            ("kat", "invperm", 128, 8),
            ("kat", "permop", 64, 8),
            ("kat", "subtab", 38, 8),
            ("kat", "varkey", 112, 8),
            ("kat", "vartext", 128, 8),
            ("mmt", "MMT2", 10, 16),
            ("mmt", "MMT3", 20, 24),
        ] {
            // Single-key answers need one-key DES, and many of their keys are weak.
            if key_length == 8 && !(ONE_KEY && WEAK_KEYS) {
                continue;
            }
            let file = format!("des/cavp/{directory}/{name}{suffix}.rsp");
            let vectors = corpus(&file);
            let trials = records(&vectors);
            assert_eq!(trials.len(), count, "{file}");
            for trial in trials {
                let context = format!(
                    "{file}:{} [{}] COUNT={}",
                    trial.line,
                    trial.group,
                    trial.number("COUNT")
                );
                let encrypt = match trial.group {
                    "ENCRYPT" => true,
                    "DECRYPT" => false,
                    value => panic!("{context}: unknown direction {value}"),
                };
                let key = if key_length == 8 {
                    trial.bytes("KEYs")
                } else {
                    let k1 = trial.bytes("KEY1");
                    let k2 = trial.bytes("KEY2");
                    let k3 = trial.bytes("KEY3");
                    assert_eq!([k1.len(), k2.len(), k3.len()], [8; 3], "{context}");
                    if key_length == 16 {
                        assert_eq!(k1, k3, "{context}: K3 must match K1");
                        [k1, k2].concat()
                    } else {
                        [k1, k2, k3].concat()
                    }
                };
                assert_eq!(key.len(), key_length, "{context}");
                let iv = if matches!(mode, Mode::Ecb) {
                    [0; 8]
                } else {
                    trial.bytes("IV").try_into().expect("eight-byte DES IV")
                };
                let fields = if encrypt {
                    ["PLAINTEXT", "CIPHERTEXT"]
                } else {
                    ["CIPHERTEXT", "PLAINTEXT"]
                };
                let ([mut data, expected], bits) = if matches!(mode, Mode::Cfb1) {
                    let [input, output] = fields.map(|name| trial.field(name));
                    assert_eq!(input.len(), output.len(), "{context}");
                    (
                        [binary_bits(input, &context), binary_bits(output, &context)],
                        Some(input.len()),
                    )
                } else {
                    (fields.map(|name| trial.bytes(name)), None)
                };
                apply(mode, encrypt, &key, iv, &mut data, bits)
                    .unwrap_or_else(|error| panic!("{context}: {error}"));
                assert_eq!(data, expected, "{context}");
            }
        }
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn des_tdea_in_place_edge_vectors() {
    let file = "des/edge_cases.json";
    let vectors: Value = serde_json::from_str(&corpus(file)).unwrap();
    let mut tested = 0;
    for group in vectors["testGroups"].as_array().unwrap() {
        assert_eq!(group["type"], "encryption");
        for trial in group["tests"].as_array().unwrap() {
            let context = format!("{file} tcId={}", trial["tcId"]);
            assert_eq!(trial["result"], "valid", "{context}");
            let mode = match trial["mode"].as_str().unwrap() {
                "ECB" => Mode::Ecb,
                "CBC" => Mode::Cbc,
                "CFB1" => Mode::Cfb1,
                "CFB8" => Mode::Cfb8,
                "CFB64" => Mode::Cfb64,
                "OFB" => Mode::Ofb,
                value => panic!("{context}: unknown mode {value}"),
            };
            let bytes = |name: &str| decode_hex(trial[name].as_str().unwrap(), &context);
            let key = bytes("key");
            if key.len() == 8 && !ONE_KEY {
                continue;
            }
            // Cases 1 and 2 use weak keys, and case 14 repeats a key component.
            if matches!(trial["tcId"].as_u64(), Some(1 | 2 | 14)) && !WEAK_KEYS {
                continue;
            }
            let iv = bytes("iv").try_into().expect("eight-byte DES IV");
            let bits = trial["bitLength"]
                .as_u64()
                .map(|len| len.try_into().unwrap());
            let plaintext = bytes("msg");
            let prefix = bytes("ct");
            let mut ciphertext = plaintext.clone();
            ciphertext[..prefix.len()].copy_from_slice(&prefix);
            let mut data = plaintext.clone();
            apply(mode, true, &key, iv, &mut data, bits)
                .unwrap_or_else(|error| panic!("{context} encrypt: {error}"));
            assert_eq!(data, ciphertext, "{context}");
            apply(mode, false, &key, iv, &mut data, bits)
                .unwrap_or_else(|error| panic!("{context} decrypt: {error}"));
            assert_eq!(data, plaintext, "{context}");
            tested += 1;
        }
    }
    if ONE_KEY && WEAK_KEYS {
        assert_eq!(tested, 16);
        assert_eq!(tested, vectors["numberOfTests"].as_u64().unwrap());
    }
}

#[cfg(feature = "footgun-single-des")]
#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn iso9797_algorithm1_annex_b_vectors() {
    let file = "des/iso9797/annex_b_algorithm1.h";
    let vectors = corpus(file);
    let key = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let mut tested = 0;
    for (index, line) in vectors.lines().enumerate() {
        let Some(row) = line.trim().strip_prefix("{\"") else {
            continue;
        };
        let context = format!("{file}:{}", index + 1);
        let (message, fields) = row.split_once("\",").unwrap();
        let (length, fields) = fields.split_once(',').unwrap();
        let (padding, tag) = fields.split_once(',').unwrap();
        assert_eq!(message.len(), length.parse::<usize>().unwrap(), "{context}");
        let expected = tag
            .trim_end_matches(',')
            .strip_prefix('{')
            .unwrap()
            .strip_suffix("}}")
            .unwrap_or_else(|| panic!("{context}: malformed tag initializer"))
            .split(',')
            .map(|value| u8::from_str_radix(value.strip_prefix("0x").unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(expected.len(), 8, "{context}");
        // Annex B.2 uses single DES with explicit padding before CBC.
        let mut blocks = match padding {
            "1" | "2" => Vec::new(),
            "3" => ((message.len() as u64) * 8).to_be_bytes().to_vec(),
            value => panic!("{context}: unknown ISO 9797 padding {value}"),
        };
        blocks.extend_from_slice(message.as_bytes());
        if padding == "2" {
            blocks.push(0x80);
        }
        blocks.resize(blocks.len().next_multiple_of(8), 0);
        apply(Mode::Cbc, true, &key, [0; 8], &mut blocks, None)
            .unwrap_or_else(|error| panic!("{context}: {error}"));
        assert_eq!(&blocks[blocks.len() - 8..], expected, "{context}");
        tested += 1;
    }
    assert_eq!(tested, 6);
}
