// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(feature = "footgun-rsa-raw")]
use super::TestBlinding;
use super::{corpus, decode_hex, magnitude};
use serde_json::Value;
#[cfg(feature = "footgun-rsa-raw")]
use std::num::NonZeroUsize;
use tiny_crypto_rust::{hash, rsa, Error};

#[derive(Clone, Copy)]
enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_vector(name: &Value) -> Option<Self> {
        Some(match name.as_str()? {
            "SHA-1" => Self::Sha1,
            "SHA-224" => Self::Sha224,
            "SHA-256" => Self::Sha256,
            "SHA-384" => Self::Sha384,
            "SHA-512" => Self::Sha512,
            _ => return None,
        })
    }
}

macro_rules! with_hash {
    ($hash:expr, $run:ident) => {
        match $hash {
            Hash::Sha1 => $run!(Sha1),
            Hash::Sha224 => $run!(Sha224),
            Hash::Sha256 => $run!(Sha256),
            Hash::Sha384 => $run!(Sha384),
            Hash::Sha512 => $run!(Sha512),
        }
    };
}

macro_rules! with_width {
    ($width:expr, $run:ident) => {
        match $width {
            128 => $run!(rsa1024, 128),
            256 => $run!(rsa2048, 256),
            384 => $run!(rsa3072, 384),
            512 => $run!(rsa4096, 512),
            width => panic!("unsupported modulus width {width}"),
        }
    };
}

#[derive(Clone, Copy)]
enum Padding {
    V15,
    Pss { mgf: Hash, salt: usize },
}

struct Key {
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

impl Key {
    fn component(json: &Value, field: &str, width: usize, file: &str) -> Vec<u8> {
        let value = magnitude(json[field].as_str().unwrap(), file);
        assert!(!value.is_empty() && value.len() <= width, "{file}: {field}");
        value
    }

    fn read(json: &Value, width: usize, file: &str) -> Self {
        let n = Self::component(json, "modulus", width, file);
        let mut modulus = vec![0; width];
        modulus[width - n.len()..].copy_from_slice(&n);
        let exponent = Self::component(json, "publicExponent", width, file);
        Self { modulus, exponent }
    }

    fn verify(
        &self,
        algorithm: Hash,
        padding: Padding,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        macro_rules! verify_width {
            ($module:ident, $bytes:literal) => {{
                use rsa::$module::{pkcs1v15, PublicKey};
                let key = PublicKey::from_components(
                    self.modulus.as_slice().try_into().unwrap(),
                    &self.exponent,
                )?;
                // A malformed length is rejected at the safe API's array boundary.
                let signature = signature.try_into().map_err(|_| Error::Invalid)?;
                let mut work = rsa::WorkBudget::new(32_768);
                macro_rules! verify_hash {
                    ($sha:ident) => {{
                        let digest = hash::$sha::digest(message)?;
                        match padding {
                            Padding::V15 => {
                                let mut scratch = [0; pkcs1v15::$sha::verify_workspace_words()];
                                pkcs1v15::$sha::verify(
                                    &key,
                                    &digest,
                                    signature,
                                    &mut scratch,
                                    &mut work,
                                )
                            }
                            Padding::Pss { mgf, salt } => {
                                macro_rules! verify_mgf {
                                    ($mgf:ident) => {{
                                        type Verify =
                                            rsa::pss::Pss<$bytes, rsa::pss::$sha, rsa::pss::$mgf>;
                                        let mut scratch = [0; Verify::verify_workspace_words()];
                                        Verify::verify(
                                            &key,
                                            &digest,
                                            signature,
                                            salt,
                                            &mut scratch,
                                            &mut work,
                                        )
                                    }};
                                }
                                with_hash!(mgf, verify_mgf)
                            }
                        }
                    }};
                }
                with_hash!(algorithm, verify_hash)
            }};
        }
        // Only verification has the 8192-bit width.
        match self.modulus.len() {
            1024 => verify_width!(rsa8192, 1024),
            length => with_width!(length, verify_width),
        }
    }

    #[cfg(feature = "footgun-rsa-raw")]
    fn sign_v15(
        &self,
        private: &[u8],
        algorithm: Hash,
        message: &[u8],
        expected: &[u8],
        location: &str,
    ) {
        macro_rules! sign_width {
            ($module:ident, $bytes:literal) => {{
                use rsa::$module::{pkcs1v15, RawPrivateKey};
                let key = RawPrivateKey::from_components(
                    self.modulus.as_slice().try_into().unwrap(),
                    &self.exponent,
                    private,
                )
                .unwrap();
                let mut encoded = [0; $bytes];
                let mut work = rsa::WorkBudget::new(usize::MAX);
                macro_rules! encode {
                    ($sha:ident) => {{
                        let digest = hash::$sha::digest(message).unwrap();
                        pkcs1v15::$sha::encode(&digest, &mut encoded, &mut work)
                    }};
                }
                assert_eq!(with_hash!(algorithm, encode), Ok(()), "{location}");
                let mut signature = [0; $bytes];
                let mut scratch = [0; RawPrivateKey::raw_workspace_words()];
                let mut entropy = TestBlinding(Some($bytes));
                assert_eq!(
                    key.apply_raw(
                        &encoded,
                        &mut signature,
                        &mut scratch,
                        &mut work,
                        NonZeroUsize::MIN,
                        &mut entropy,
                    ),
                    Ok(()),
                    "{location}"
                );
                assert_eq!(signature.as_slice(), expected, "{location}");
                assert!(entropy.0.is_none(), "{location}");
            }};
        }
        with_width!(self.modulus.len(), sign_width);
    }
}

fn files(family: impl Fn(&str) -> bool) -> Vec<String> {
    corpus("wycheproof/SHA256SUMS")
        .lines()
        .filter_map(|line| {
            let path = line.split_once("  ").unwrap().1;
            let file = path.strip_prefix("testvectors_v1/")?;
            (file.ends_with("_test.json") && family(file)).then(|| path.to_owned())
        })
        .collect()
}

fn document(file: &str) -> Value {
    let data: Value = serde_json::from_str(&corpus(&format!("wycheproof/{file}")))
        .unwrap_or_else(|error| panic!("{file}: {error}"));
    let cases: usize = data["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["tests"].as_array().unwrap().len())
        .sum();
    assert_eq!(data["numberOfTests"].as_u64(), Some(cases as u64), "{file}");
    data
}

fn width(group: &Value) -> Option<usize> {
    let bits = group["keySize"].as_u64().unwrap();
    matches!(bits, 1024 | 2048 | 3072 | 4096).then_some(bits as usize / 8)
}

fn verification_parameters(group: &Value, pss: bool, file: &str) -> Option<(usize, Hash, Padding)> {
    let kind = group["type"].as_str().unwrap();
    assert!(
        if pss {
            matches!(kind, "RsassaPssVerify" | "RsassaPssWithParametersVerify")
        } else {
            kind == "RsassaPkcs1Verify"
        },
        "{file}: {kind}"
    );
    let width = match group["keySize"].as_u64() {
        Some(8192) => 1024,
        _ => width(group)?,
    };
    let hash = Hash::from_vector(&group["sha"])?;
    let padding = if pss {
        if group["mgf"] != "MGF1" {
            return None;
        }
        Padding::Pss {
            mgf: Hash::from_vector(&group["mgfSha"])?,
            salt: group["sLen"].as_u64().unwrap().try_into().unwrap(),
        }
    } else {
        Padding::V15
    };
    Some((width, hash, padding))
}

#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn wycheproof_rsa_signature_verification() {
    let mut counts = [0; 4];
    for file in files(|name| name.starts_with("rsa_pss_") || name.starts_with("rsa_signature_")) {
        let data = document(&file);
        let pss = match data["algorithm"].as_str().unwrap() {
            "RSASSA-PSS" => true,
            "RSASSA-PKCS1-v1_5" => false,
            name => panic!("{file}: unsupported algorithm {name}"),
        };
        for group in data["testGroups"].as_array().unwrap() {
            let cases = group["tests"].as_array().unwrap();
            let parameters = verification_parameters(group, pss, &file);
            let key = parameters.map(|(width, _, _)| Key::read(&group["publicKey"], width, &file));
            for case in cases {
                let location = format!("{file} tcId {}", case["tcId"]);
                let verdict = match case["result"].as_str().unwrap() {
                    "valid" => 0,
                    "invalid" => 1,
                    "acceptable" => 2,
                    name => panic!("{location}: unsupported verdict {name}"),
                };
                let (Some((_, hash, padding)), Some(key)) = (parameters, &key) else {
                    counts[3] += 1;
                    continue;
                };
                if verdict == 2 {
                    // The strict DigestInfo decoder requires the NULL parameter.
                    assert!(!pss, "{location}: unexpected PSS verdict");
                    assert_eq!(
                        case["flags"],
                        serde_json::json!(["MissingNull"]),
                        "{location}"
                    );
                }
                let message = decode_hex(case["msg"].as_str().unwrap(), &location);
                let signature = decode_hex(case["sig"].as_str().unwrap(), &location);
                let result = key.verify(hash, padding, &message, &signature);
                assert_eq!(
                    result,
                    if verdict == 0 {
                        Ok(())
                    } else {
                        Err(Error::Invalid)
                    },
                    "{location}"
                );
                counts[verdict] += 1;
            }
        }
    }
    // Native scope: valid, invalid, deliberate MissingNull rejections, and excluded groups.
    assert_eq!(counts, [1_830, 4_023, 13, 3_833]);
}

#[cfg(feature = "footgun-rsa-raw")]
#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn wycheproof_rsa_signature_generation() {
    let mut counts = [0; 3];
    for file in files(|name| name.starts_with("rsa_pkcs1_") && name.ends_with("_sig_gen_test.json"))
    {
        let data = document(&file);
        assert_eq!(data["algorithm"], "RSASSA-PKCS1-v1_5", "{file}");
        assert_eq!(
            data["schema"], "rsassa_pkcs1_generate_schema_v1.json",
            "{file}"
        );
        for group in data["testGroups"].as_array().unwrap() {
            assert_eq!(group["type"], "RsassaPkcs1Generate", "{file}");
            let parameters = width(group).zip(Hash::from_vector(&group["sha"]));
            let components = parameters.map(|(width, hash)| {
                let fields = &group["privateKey"];
                let key = Key::read(fields, width, &file);
                let private = Key::component(fields, "privateExponent", width, &file);
                (key, private, hash)
            });
            for case in group["tests"].as_array().unwrap() {
                let location = format!("{file} tcId {}", case["tcId"]);
                let verdict = match case["result"].as_str().unwrap() {
                    "valid" => 0,
                    "acceptable" => 1,
                    name => panic!("{location}: unsupported verdict {name}"),
                };
                let Some((key, private, hash)) = &components else {
                    counts[2] += 1;
                    continue;
                };
                let message = decode_hex(case["msg"].as_str().unwrap(), &location);
                // Both supported verdicts specify deterministic signatures byte for byte.
                let expected = decode_hex(case["sig"].as_str().unwrap(), &location);
                key.sign_v15(private, *hash, &message, &expected, &location);
                counts[verdict] += 1;
            }
        }
    }
    assert_eq!(counts, [80, 46, 32]);
}
