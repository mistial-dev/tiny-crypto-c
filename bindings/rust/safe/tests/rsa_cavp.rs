// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex, records};
use tiny_crypto_rust::{hash, rsa, Error};

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn nist_cavp_rsa_signature_verification() {
    let suites = [
        ("SigVer15_186-3.rsp", false, (236, 192, 34)),
        ("SigVerPSS_186-3.rsp", true, (270, 225, 0)),
    ];
    for (name, pss, expected_counts) in suites {
        let file = format!("nist_dss/186-3rsa/{name}");
        let data = corpus(&file);
        let mut modulus = Vec::new();
        let (mut checked, mut rejected, mut odd_hex) = (0, 0, 0);
        for case in records(&data) {
            if case.optional_field("n").is_some() {
                modulus = case.bytes("n");
            }
            let Some(outcome) = case.optional_field("Result") else {
                continue;
            };
            let location = format!("{file}:{}", case.line);
            let expected_valid = match outcome.split_whitespace().next() {
                Some("P") => true,
                Some("F") => false,
                _ => panic!("{location}: unexpected verdict {outcome}"),
            };
            if case.field("Msg").len() % 2 != 0 || case.field("S").len() % 2 != 0 {
                // The native replay skips these records because their hex fields do not encode bytes.
                odd_hex += 1;
                continue;
            }
            let width: usize = case.parameter("mod").parse().unwrap();
            let exponent = case.field("e").trim_start_matches('0');
            let exponent = format!(
                "{exponent:0>width$}",
                width = exponent.len().next_multiple_of(2)
            );
            let exponent = decode_hex(&exponent, &location);
            let signature = case.bytes("S");
            let message = case.bytes("Msg");
            macro_rules! verify {
                ($module:ident, $width:literal) => {{
                    use rsa::$module::{pkcs1v15, PublicKey};
                    let modulus = modulus.as_slice().try_into().unwrap_or_else(|_| {
                        panic!("{location}: unexpected modulus size {}", modulus.len())
                    });
                    let signature = signature.as_slice().try_into().map_err(|_| Error::Invalid);
                    let key_and_signature = PublicKey::from_components(modulus, &exponent)
                        .and_then(|key| signature.map(|signature| (key, signature)));
                    let mut budget = rsa::WorkBudget::new(u32::MAX);
                    macro_rules! with_hash {
                        ($hash:ident) => {{
                            let digest = hash::$hash::digest(&message).unwrap();
                            key_and_signature.and_then(|(key, signature)| {
                                if pss {
                                    use rsa::pss::{$hash, Pss};
                                    type Verify = Pss<$width, $hash, $hash>;
                                    let salt = case.field("SaltVal");
                                    // CAVP encodes the empty salt as 00 for its 3072-bit groups.
                                    let salt_len = if width == 3072 && salt == "00" {
                                        0
                                    } else {
                                        salt.len() / 2
                                    };
                                    let mut scratch = [0; Verify::verify_workspace_words()];
                                    Verify::verify(
                                        &key,
                                        &digest,
                                        signature,
                                        salt_len,
                                        &mut scratch,
                                        &mut budget,
                                    )
                                } else {
                                    let mut scratch =
                                        [0; pkcs1v15::$hash::verify_workspace_words()];
                                    pkcs1v15::$hash::verify(
                                        &key,
                                        &digest,
                                        signature,
                                        &mut scratch,
                                        &mut budget,
                                    )
                                }
                            })
                        }};
                    }
                    match case.field("SHAAlg") {
                        "SHA1" => with_hash!(Sha1),
                        "SHA224" => with_hash!(Sha224),
                        "SHA256" => with_hash!(Sha256),
                        "SHA384" => with_hash!(Sha384),
                        "SHA512" => with_hash!(Sha512),
                        hash => panic!("{location}: unsupported digest {hash}"),
                    }
                }};
            }
            let result = match width {
                1024 => verify!(rsa1024, 128),
                2048 => verify!(rsa2048, 256),
                3072 => verify!(rsa3072, 384),
                _ => panic!("{location}: unsupported modulus width {width}"),
            };
            if expected_valid {
                assert_eq!(result, Ok(()), "{location}");
            } else {
                assert!(
                    matches!(result, Err(Error::Invalid | Error::Argument)),
                    "{location}: {result:?}"
                );
                rejected += 1;
            }
            checked += 1;
        }
        assert_eq!((checked, rejected, odd_hex), expected_counts, "{file}");
    }
}
