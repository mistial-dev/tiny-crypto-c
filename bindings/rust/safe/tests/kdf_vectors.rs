// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex, records, Record};
use serde_json::Value;
use tiny_crypto_rust::{
    kdf::{
        kbkdf::{
            Aes128Cmac, Aes192Cmac, Aes256Cmac, Counter, CounterPosition, CounterWidth, HmacSha1,
            HmacSha224, HmacSha256, HmacSha384, HmacSha512, Tdea2Cmac, Tdea3Cmac,
        },
        sskdf,
    },
    Error,
};

#[derive(Clone, Copy)]
enum Mode {
    Counter,
    Feedback { counter: bool },
    Pipeline { counter: bool },
}

enum Input {
    Counter {
        width: CounterWidth,
        before: Vec<u8>,
        after: Vec<u8>,
    },
    Feedback {
        counter: Option<Counter>,
        iv: Vec<u8>,
        fixed: Vec<u8>,
    },
    Pipeline {
        counter: Option<Counter>,
        fixed: Vec<u8>,
    },
}

fn counter_width(trial: &Record<'_>, context: &str) -> CounterWidth {
    match trial.parameter("RLEN") {
        "8_BITS" => CounterWidth::Bits8,
        "16_BITS" => CounterWidth::Bits16,
        "24_BITS" => CounterWidth::Bits24,
        "32_BITS" => CounterWidth::Bits32,
        value => panic!("{context}: unknown RLEN {value}"),
    }
}

fn chained_counter(trial: &Record<'_>, context: &str) -> Counter {
    let position = match trial.parameter("CTRLOCATION") {
        "BEFORE_ITER" => CounterPosition::BeforeChainingValue,
        "AFTER_ITER" => CounterPosition::AfterChainingValue,
        "AFTER_FIXED" => CounterPosition::AfterFixedInput,
        value => panic!("{context}: unknown CTRLOCATION {value}"),
    };
    Counter {
        width: counter_width(trial, context),
        position,
    }
}

fn checked_field(trial: &Record<'_>, key: &str, length: usize, context: &str) -> Vec<u8> {
    let bytes = trial.bytes(key);
    assert_eq!(bytes.len(), length, "{context}: {key} length");
    bytes
}

fn kbkdf_input(trial: &Record<'_>, mode: Mode, context: &str) -> Input {
    let fixed = || {
        checked_field(
            trial,
            "FixedInputData",
            trial.number("FixedInputDataByteLen"),
            context,
        )
    };
    match mode {
        Mode::Counter => {
            let (before, after) = match trial.parameter("CTRLOCATION") {
                "BEFORE_FIXED" => (Vec::new(), fixed()),
                "AFTER_FIXED" => (fixed(), Vec::new()),
                "MIDDLE_FIXED" => (
                    checked_field(
                        trial,
                        "DataBeforeCtrData",
                        trial.number("DataBeforeCtrLen"),
                        context,
                    ),
                    checked_field(
                        trial,
                        "DataAfterCtrData",
                        trial.number("DataAfterCtrLen"),
                        context,
                    ),
                ),
                value => panic!("{context}: unknown CTRLOCATION {value}"),
            };
            Input::Counter {
                width: counter_width(trial, context),
                before,
                after,
            }
        }
        Mode::Feedback { counter } => {
            let bits = trial.number("IVlen");
            assert_eq!(bits % 8, 0, "{context}: IVlen");
            let iv = checked_field(trial, "IV", bits / 8, context);
            Input::Feedback {
                counter: counter.then(|| chained_counter(trial, context)),
                iv,
                fixed: fixed(),
            }
        }
        Mode::Pipeline { counter } => Input::Pipeline {
            counter: counter.then(|| chained_counter(trial, context)),
            fixed: fixed(),
        },
    }
}

fn kbkdf(prf: &str, key: &[u8], input: &Input, output: &mut [u8]) -> Result<(), Error> {
    macro_rules! derive {
        ($algorithm:ident, $key:expr) => {
            match input {
                Input::Counter {
                    width,
                    before,
                    after,
                } => $algorithm::counter_into($key, *width, before, after, output),
                Input::Feedback { counter, iv, fixed } => {
                    $algorithm::feedback_into($key, iv, fixed, *counter, output)
                }
                Input::Pipeline { counter, fixed } => {
                    $algorithm::pipeline_into($key, fixed, *counter, output)
                }
            }
        };
    }
    match prf {
        "HMAC_SHA1" => derive!(HmacSha1, key),
        "HMAC_SHA224" => derive!(HmacSha224, key),
        "HMAC_SHA256" => derive!(HmacSha256, key),
        "HMAC_SHA384" => derive!(HmacSha384, key),
        "HMAC_SHA512" => derive!(HmacSha512, key),
        "CMAC_AES128" => derive!(Aes128Cmac, key.try_into().expect("AES-128 key")),
        "CMAC_AES192" => derive!(Aes192Cmac, key.try_into().expect("AES-192 key")),
        "CMAC_AES256" => derive!(Aes256Cmac, key.try_into().expect("AES-256 key")),
        "CMAC_TDES2" => derive!(Tdea2Cmac, key.try_into().expect("TDEA2 key")),
        "CMAC_TDES3" => derive!(Tdea3Cmac, key.try_into().expect("TDEA3 key")),
        value => panic!("unknown CAVP KBKDF PRF {value}"),
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn nist_sp800_108_vectors() {
    for (name, mode, count) in [
        ("KDFCTR", Mode::Counter, 4800),
        (
            "KDFFeedbackWithZeroIV",
            Mode::Feedback { counter: true },
            4800,
        ),
        (
            "KDFFeedbackNoZeroIV",
            Mode::Feedback { counter: true },
            4800,
        ),
        ("KDFFeedbackNoCtr", Mode::Feedback { counter: false }, 400),
        (
            "KDFDblPipelineWithCtr",
            Mode::Pipeline { counter: true },
            4800,
        ),
        (
            "KDFDblPipelineWOCtr",
            Mode::Pipeline { counter: false },
            400,
        ),
    ] {
        let file = format!("kdf/cavp/{name}_gen.rsp");
        let vectors = corpus(&file);
        let trials = records(&vectors);
        assert_eq!(trials.len(), count, "{file}");
        let mut empty_iv = 0;
        for trial in trials {
            let prf = trial.parameter("PRF");
            let context = format!(
                "{file}:{} [{prf}] COUNT={}",
                trial.line,
                trial.number("COUNT")
            );
            let bits = trial.number("L");
            assert_eq!(bits % 8, 0, "{context}: L");
            let expected = checked_field(&trial, "KO", bits / 8, &context);
            let input = kbkdf_input(&trial, mode, &context);
            if matches!(&input, Input::Feedback { iv, .. } if iv.is_empty()) {
                empty_iv += 1;
            }
            let mut out = vec![0xa5; expected.len() + 1];
            kbkdf(prf, &trial.bytes("KI"), &input, &mut out[..expected.len()])
                .unwrap_or_else(|error| panic!("{context}: {error}"));
            assert_eq!(&out[..expected.len()], expected, "{context}");
            assert_eq!(out[expected.len()], 0xa5, "{context}: output overrun");
        }
        if name == "KDFFeedbackWithZeroIV" {
            assert!(empty_iv > 0, "{file}: no empty IV cases");
        } else if name == "KDFFeedbackNoZeroIV" {
            assert_eq!(empty_iv, 0, "{file}: unexpected empty IV cases");
        }
    }
}

fn sskdf(
    bits: usize,
    secret: &[u8],
    parts: &[sskdf::FixedInfo<'_>],
    output: &mut [u8],
) -> Result<(), Error> {
    match bits {
        160 => sskdf::Sha1::derive_parts_into(secret, parts, output),
        224 => sskdf::Sha224::derive_parts_into(secret, parts, output),
        256 => sskdf::Sha256::derive_parts_into(secret, parts, output),
        384 => sskdf::Sha384::derive_parts_into(secret, parts, output),
        512 => sskdf::Sha512::derive_parts_into(secret, parts, output),
        _ => panic!("unknown SSKDF hash width {bits}"),
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn nist_sskdf_vectors() {
    for (name, acvp, expected_counts) in [
        ("nist_kas_2014", false, (18, 0)),
        ("acvp_onestep", true, (24, 2)),
    ] {
        let file = format!("kda/{name}.inc");
        let vectors = corpus(&file);
        let mut tested = 0;
        let mut rejected = 0;
        for (index, line) in vectors.lines().enumerate() {
            if !line.starts_with('{') {
                continue;
            }
            let number = index + 1;
            let context = format!("{file}:{number}");
            let (bits, fields) = line[1..].split_once(',').unwrap();
            let bits = bits.parse::<usize>().expect("SSKDF digest bits");
            // The checked-in C initializer files use one case per line and
            // every quoted field is hex. Only the ACVP records have a verdict.
            let quoted: Vec<_> = fields.split('"').collect();
            let data: Vec<_> = quoted
                .iter()
                .skip(1)
                .step_by(2)
                .map(|field| decode_hex(field, &context))
                .collect();
            assert_eq!(data.len(), if acvp { 8 } else { 3 }, "{context}");
            let (secret, fields) = data.split_first().unwrap();
            let (expected, fields) = fields.split_last().unwrap();
            let pass = if acvp {
                match quoted.last().unwrap().trim() {
                    ", 1}," => true,
                    ", 0}," => false,
                    value => panic!("{context}: unknown SSKDF verdict {value}"),
                }
            } else {
                true
            };
            let mut out = vec![0xa5; expected.len() + 1];
            let (key, tail) = out.split_at_mut(expected.len());
            let parts = if acvp {
                fields
                    .iter()
                    .map(|field| sskdf::FixedInfo::new(field))
                    .collect::<Vec<_>>()
            } else {
                let (left, right) = fields[0].split_at(fields[0].len() / 2);
                vec![sskdf::FixedInfo::new(left), sskdf::FixedInfo::new(right)]
            };
            sskdf(bits, secret, &parts, key).unwrap_or_else(|error| panic!("{context}: {error}"));
            assert_eq!(key == expected, pass, "{context}");
            assert_eq!(tail, [0xa5], "{context}: output overrun");
            tested += 1;
            rejected += usize::from(!pass);
        }
        assert_eq!((tested, rejected), expected_counts, "{file}");
    }
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn sd33_secure_messaging_sskdf_vectors() {
    for (card, suite, hash_bits, secret_len, key_len) in
        [(2, "2E", 384, 48, 32), (4, "27", 256, 32, 16)]
    {
        let file = format!("piv/sm_captures/nist_special_database_33_card_{card}.json");
        let capture: Value =
            serde_json::from_str(&corpus(&file)).unwrap_or_else(|error| panic!("{file}: {error}"));
        let opacity = &capture["sm"]["opacity"];
        assert_eq!(opacity["CipherSuiteId"], suite, "{file}");
        let field = |name| {
            let context = format!("{file} {name}");
            decode_hex(
                opacity[name]
                    .as_str()
                    .unwrap_or_else(|| panic!("{context}: missing string")),
                &context,
            )
        };
        let secret = field("SharedSecretZ");
        assert_eq!(secret.len(), secret_len, "{file}");
        let info = field("OtherInfo");
        assert!(!info.is_empty(), "{file}");
        let mut expected = Vec::with_capacity(4 * key_len);
        for name in ["SkCfrm", "SkMac", "SkEnc", "SkRmac"] {
            let key = field(name);
            assert_eq!(key.len(), key_len, "{file} {name}");
            expected.extend(key);
        }
        let mut output = vec![0; expected.len()];
        for split in 0..=info.len() {
            let (first, rest) = info.split_at(split);
            let parts = [sskdf::FixedInfo::new(first), sskdf::FixedInfo::new(rest)];
            sskdf(hash_bits, &secret, &parts, &mut output)
                .unwrap_or_else(|error| panic!("{file} split={split}: {error}"));
            assert_eq!(output, expected, "{file} split={split}");
        }
    }
}
