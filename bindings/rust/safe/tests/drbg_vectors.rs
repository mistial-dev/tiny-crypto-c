// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, records, Record};
use std::collections::VecDeque;
use tiny_crypto_rust::{
    drbg::{ctr, hash, hmac, Drbg, Options, PredictionResistance},
    Entropy, EntropyError, Error,
};

struct EntropyReplay(VecDeque<Vec<u8>>);

impl Entropy for EntropyReplay {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        let input = self.0.pop_front().ok_or(EntropyError)?;
        if input.len() != output.len() {
            return Err(EntropyError);
        }
        output.copy_from_slice(&input);
        Ok(())
    }
}

type Instantiate = for<'a> fn(&'a mut EntropyReplay, Options<'_>) -> Result<Drbg<'a>, Error>;

const HASH: [(&str, Instantiate); 5] = [
    ("SHA-1", hash::Sha1::instantiate),
    ("SHA-224", hash::Sha224::instantiate),
    ("SHA-256", hash::Sha256::instantiate),
    ("SHA-384", hash::Sha384::instantiate),
    ("SHA-512", hash::Sha512::instantiate),
];
const HMAC: [(&str, Instantiate); 5] = [
    ("SHA-1", hmac::Sha1::instantiate),
    ("SHA-224", hmac::Sha224::instantiate),
    ("SHA-256", hmac::Sha256::instantiate),
    ("SHA-384", hmac::Sha384::instantiate),
    ("SHA-512", hmac::Sha512::instantiate),
];
const CTR: [(&str, Instantiate); 6] = [
    ("AES-128 use df", ctr::Aes128::instantiate_with_df),
    ("AES-192 use df", ctr::Aes192::instantiate_with_df),
    ("AES-256 use df", ctr::Aes256::instantiate_with_df),
    ("AES-128 no df", ctr::Aes128::instantiate_without_df),
    ("AES-192 no df", ctr::Aes192::instantiate_without_df),
    ("AES-256 no df", ctr::Aes256::instantiate_without_df),
];

#[derive(Clone, Copy)]
enum Reseed {
    BeforeEachGenerate,
    AfterInstantiation,
    None,
}

fn run_trial(trial: &Record<'_>, instantiate: Instantiate, reseed: Reseed, file: &str) {
    let context = format!(
        "{file}:{} [{}] COUNT={}",
        trial.line,
        trial.label,
        trial.number("COUNT")
    );
    let nonce = trial.bytes("Nonce");
    let personalization = trial.bytes("PersonalizationString");
    let prediction_resistance = matches!(reseed, Reseed::BeforeEachGenerate);
    let mut entropy = EntropyReplay(VecDeque::from([trial.bytes("EntropyInput")]));
    let additional = trial.repeated_bytes("AdditionalInput");
    assert_eq!(additional.len(), 2, "{context}");
    match reseed {
        Reseed::BeforeEachGenerate => {
            let inputs = trial.repeated_bytes("EntropyInputPR");
            assert_eq!(inputs.len(), 2, "{context}");
            entropy.0.extend(inputs);
        }
        Reseed::AfterInstantiation => entropy.0.push_back(trial.bytes("EntropyInputReseed")),
        Reseed::None => (),
    }

    let mut generator = instantiate(
        &mut entropy,
        Options {
            nonce: &nonce,
            personalization: &personalization,
            prediction_resistance,
            ..Options::default()
        },
    )
    .unwrap_or_else(|error| panic!("{context} instantiate: {error}"));
    if matches!(reseed, Reseed::AfterInstantiation) {
        generator
            .reseed(&trial.bytes("AdditionalInputReseed"))
            .unwrap_or_else(|error| panic!("{context} reseed: {error}"));
    }
    let expected = trial.bytes("ReturnedBits");
    let mut output = vec![0; expected.len()];
    let prediction = if prediction_resistance {
        PredictionResistance::Required
    } else {
        PredictionResistance::Automatic
    };
    for input in additional {
        generator
            .generate(&mut output, &input, prediction)
            .unwrap_or_else(|error| panic!("{context} generate: {error}"));
    }
    assert_eq!(output, expected, "{context}");
    drop(generator);
    assert!(entropy.0.is_empty(), "{context} unused entropy");
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn nist_drbg_vectors() {
    for (directory, reseed) in [
        ("pr_true", Reseed::BeforeEachGenerate),
        ("pr_false", Reseed::AfterInstantiation),
        ("no_reseed", Reseed::None),
    ] {
        for (name, algorithms, unsupported) in [
            ("Hash_DRBG", HASH.as_slice(), ["SHA-512/224", "SHA-512/256"]),
            ("HMAC_DRBG", HMAC.as_slice(), ["SHA-512/224", "SHA-512/256"]),
            (
                "CTR_DRBG",
                CTR.as_slice(),
                ["3KeyTDEA use df", "3KeyTDEA no df"],
            ),
        ] {
            let file = format!("drbg/cavp/{directory}/{name}.rsp");
            let vectors = corpus(&file);
            let mut tested = 0;
            let mut skipped = 0;
            for trial in records(&vectors) {
                if let Some((_, instantiate)) =
                    algorithms.iter().find(|(name, _)| *name == trial.label)
                {
                    run_trial(&trial, *instantiate, reseed, &file);
                    tested += 1;
                } else {
                    assert!(
                        unsupported.contains(&trial.label),
                        "{file} unknown option {}",
                        trial.label
                    );
                    skipped += 1;
                }
            }
            assert_eq!(
                (tested, skipped),
                (algorithms.len() * 240, 2 * 240),
                "{file}"
            );
        }
    }
}
