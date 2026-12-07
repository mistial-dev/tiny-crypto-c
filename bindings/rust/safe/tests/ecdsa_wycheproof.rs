// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex};
use serde_json::Value;
use tiny_crypto_rust::{der, ec, hash, Error};

// Valid and invalid counts from the pinned Wycheproof corpus.
const SHA2_FIXTURES: [(&str, [usize; 2]); 11] = [
    ("secp192r1_sha256", [143, 311]),
    ("secp192r1_sha256_p1363", [142, 88]),
    ("secp256r1_sha256", [174, 310]),
    ("secp256r1_sha256_p1363", [173, 89]),
    ("secp256r1_sha512", [243, 311]),
    ("secp256r1_sha512_p1363", [242, 90]),
    ("secp384r1_sha256", [162, 310]),
    ("secp384r1_sha384", [194, 310]),
    ("secp384r1_sha384_p1363", [193, 87]),
    ("secp384r1_sha512", [231, 311]),
    ("secp384r1_sha512_p1363", [230, 88]),
];

fn fixed_signature<const S: usize>(signature: &[u8], der_encoded: bool) -> Result<[u8; S], Error> {
    if !der_encoded {
        return signature.try_into().map_err(|_| Error::Invalid);
    }
    let pair = der::ecdsa_signature(signature)?;
    let mut raw = [0; S];
    let (r, s) = raw.split_at_mut(S / 2);
    for (output, magnitude) in [(r, pair.r), (s, pair.s)] {
        let start = output
            .len()
            .checked_sub(magnitude.len())
            .ok_or(Error::Invalid)?;
        output[start..].copy_from_slice(magnitude);
    }
    Ok(raw)
}

fn verify_case<const P: usize, const S: usize>(
    point: &[u8],
    digest: &[u8],
    signature: &[u8],
    der_encoded: bool,
    workspace: &mut ec::VerificationWorkspace,
    verify: impl FnOnce(
        &ec::PublicKey<P>,
        &[u8],
        &[u8; S],
        &mut ec::VerificationWorkspace,
        &mut ec::WorkBudget,
    ) -> Result<(), Error>,
) -> Result<(), Error> {
    let key = ec::PublicKey::from_sec1(point.try_into().map_err(|_| Error::Invalid)?)?;
    let signature = fixed_signature(signature, der_encoded)?;
    verify(
        &key,
        digest,
        &signature,
        workspace,
        &mut ec::WorkBudget::new(u32::MAX),
    )
}

#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn verify_sha2_der_and_p1363() {
    let manifest = corpus("wycheproof/SHA256SUMS");
    let mut verified = [0; 2];
    let mut encoding_cases = [0; 2];
    let mut tested_files = 0;
    let mut omitted_curves = [0; 2];
    let mut omitted_hashes = [0; 2];
    let mut workspace = ec::VerificationWorkspace::new();
    for line in manifest.lines() {
        let file = line.split_once("  ").unwrap().1;
        let Some(fixture) = file
            .strip_prefix("testvectors_v1/ecdsa_")
            .and_then(|name| name.strip_suffix("_test.json"))
        else {
            continue;
        };
        let document: Value = serde_json::from_str(&corpus(&format!("wycheproof/{file}")))
            .unwrap_or_else(|error| panic!("{file}: {error}"));
        let groups = document["testGroups"].as_array().unwrap();
        let curve = groups[0]["publicKey"]["curve"].as_str().unwrap();
        let algorithm = groups[0]["sha"].as_str().unwrap();
        let encoding = groups[0]["type"].as_str().unwrap();
        let cases: usize = groups
            .iter()
            .map(|group| group["tests"].as_array().unwrap().len())
            .sum();
        assert_eq!(
            document["numberOfTests"].as_u64(),
            Some(cases as u64),
            "{file}"
        );
        if !matches!(curve, "secp192r1" | "secp256r1" | "secp384r1") {
            omitted_curves[0] += 1;
            omitted_curves[1] += cases;
            continue;
        }
        if !matches!(algorithm, "SHA-224" | "SHA-256" | "SHA-384" | "SHA-512") {
            omitted_hashes[0] += 1;
            omitted_hashes[1] += cases;
            continue;
        }
        let (_, expected) = SHA2_FIXTURES
            .iter()
            .find(|(name, _)| *name == fixture)
            .unwrap_or_else(|| panic!("unlisted SHA-2 fixture {file}"));
        let der_encoded = match encoding {
            "EcdsaVerify" => true,
            "EcdsaP1363Verify" => false,
            _ => panic!("{file}: unexpected encoding {encoding}"),
        };
        assert_eq!(der_encoded, !fixture.ends_with("_p1363"), "{file}");
        let mut counts = [0; 2];
        for group in groups {
            assert_eq!(group["publicKey"]["curve"], curve, "{file}");
            assert_eq!(group["sha"], algorithm, "{file}");
            assert_eq!(group["type"], encoding, "{file}");
            let point = decode_hex(group["publicKey"]["uncompressed"].as_str().unwrap(), file);
            for case in group["tests"].as_array().unwrap() {
                let context = format!("{file} case {}", case["tcId"]);
                let valid = match case["result"].as_str().unwrap() {
                    "valid" => true,
                    "invalid" => false,
                    verdict => panic!("{context}: unexpected verdict {verdict}"),
                };
                let message = decode_hex(case["msg"].as_str().unwrap(), &context);
                let signature = decode_hex(case["sig"].as_str().unwrap(), &context);
                let digest = match algorithm {
                    "SHA-224" => hash::Sha224::digest(&message).unwrap().to_vec(),
                    "SHA-256" => hash::Sha256::digest(&message).unwrap().to_vec(),
                    "SHA-384" => hash::Sha384::digest(&message).unwrap().to_vec(),
                    "SHA-512" => hash::Sha512::digest(&message).unwrap().to_vec(),
                    _ => unreachable!(),
                };
                let result = match curve {
                    "secp192r1" => verify_case(
                        &point,
                        &digest,
                        &signature,
                        der_encoded,
                        &mut workspace,
                        ec::p192::verify_prehashed,
                    ),
                    "secp256r1" => verify_case(
                        &point,
                        &digest,
                        &signature,
                        der_encoded,
                        &mut workspace,
                        ec::p256::verify_prehashed,
                    ),
                    "secp384r1" => verify_case(
                        &point,
                        &digest,
                        &signature,
                        der_encoded,
                        &mut workspace,
                        ec::p384::verify_prehashed,
                    ),
                    _ => unreachable!(),
                };
                let expected = if valid { Ok(()) } else { Err(Error::Invalid) };
                assert_eq!(result, expected, "{context}");
                counts[usize::from(!valid)] += 1;
            }
        }
        assert_eq!(&counts, expected, "{file}");
        eprintln!("{file}: {} valid, {} invalid", counts[0], counts[1]);
        tested_files += 1;
        verified[0] += counts[0];
        verified[1] += counts[1];
        encoding_cases[usize::from(!der_encoded)] += cases;
    }
    assert_eq!(tested_files, SHA2_FIXTURES.len());
    assert_eq!(verified, [2127, 2305]);
    assert_eq!(encoding_cases, [3010, 1422]);
    assert_eq!(omitted_curves, [54, 21811]);
    assert_eq!(omitted_hashes, [8, 3660]);
    eprintln!(
        "Omitted {} cases on other curves and {} SHA3 or SHAKE cases",
        omitted_curves[1], omitted_hashes[1]
    );
}
