// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex, records, Record};
use tiny_crypto_rust::{ec, hash, Error};

fn scalar<const N: usize>(case: &Record<'_>, field: &str) -> Result<[u8; N], Error> {
    let value = case.field(field);
    if value.len() > 2 * N {
        return Err(Error::Invalid);
    }
    let padded = format!("{value:0>width$}", width = 2 * N);
    Ok(
        decode_hex(&padded, format_args!("line {} {field}", case.line))
            .try_into()
            .unwrap(),
    )
}

fn point<const N: usize, const P: usize>(
    case: &Record<'_>,
    x: &str,
    y: &str,
) -> Result<ec::PublicKey<P>, Error> {
    assert_eq!(P, 2 * N + 1);
    let mut bytes = [0; P];
    bytes[0] = 4;
    bytes[1..1 + N].copy_from_slice(&scalar::<N>(case, x)?);
    bytes[1 + N..].copy_from_slice(&scalar::<N>(case, y)?);
    ec::PublicKey::from_sec1(bytes)
}

fn signature<const N: usize, const S: usize>(case: &Record<'_>) -> Result<[u8; S], Error> {
    assert_eq!(S, 2 * N);
    let mut signature = [0; S];
    signature[..N].copy_from_slice(&scalar::<N>(case, "R")?);
    signature[N..].copy_from_slice(&scalar::<N>(case, "S")?);
    Ok(signature)
}

fn verdict(case: &Record<'_>) -> bool {
    match case.field("Result").split_whitespace().next() {
        Some("P") => true,
        Some("F") => false,
        other => panic!("line {} has unknown verdict {other:?}", case.line),
    }
}

fn digest(algorithm: &str, input: &[u8]) -> Vec<u8> {
    match algorithm.trim() {
        "SHA-1" => hash::Sha1::digest(input).unwrap().to_vec(),
        "SHA-224" => hash::Sha224::digest(input).unwrap().to_vec(),
        "SHA-256" => hash::Sha256::digest(input).unwrap().to_vec(),
        "SHA-384" => hash::Sha384::digest(input).unwrap().to_vec(),
        "SHA-512" => hash::Sha512::digest(input).unwrap().to_vec(),
        _ => panic!("unsupported digest {algorithm}"),
    }
}

struct FixedNonce<const N: usize>(Option<[u8; N]>);

impl<const N: usize> ec::Entropy for FixedNonce<N> {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), ec::EntropyError> {
        let bytes = self.0.take().ok_or(ec::EntropyError)?;
        if output.len() != N {
            return Err(ec::EntropyError);
        }
        output.copy_from_slice(&bytes);
        Ok(())
    }
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn nist_cavp_ecdh_agrees_and_derives_the_public_point() {
    let file = "nist_ecccdh/KAS_ECC_CDH_PrimitiveTest.txt";
    let data = corpus(file);
    let mut tested = 0;
    let mut skipped = 0;
    let mut workspace = ec::KeyWorkspace::new();
    for case in records(&data) {
        let location = format!("{file}:{}", case.line);
        macro_rules! run {
            ($curve:ident, $scalar:literal, $point:literal) => {{
                use ec::$curve as curve;
                let private =
                    curve::PrivateKey::from_bytes(scalar::<$scalar>(&case, "dIUT").unwrap());
                let peer = point::<$scalar, $point>(&case, "QCAVSx", "QCAVSy").unwrap();
                let known = point::<$scalar, $point>(&case, "QIUTx", "QIUTy").unwrap();
                let mut budget = ec::WorkBudget::new(u32::MAX);
                let public = curve::derive_public_key(&private, &mut workspace, &mut budget)
                    .unwrap_or_else(|error| panic!("{location}: {error:?}"));
                assert_eq!(public.as_sec1(), known.as_sec1(), "{location}");
                let secret = curve::agree(&private, &peer, &mut workspace, &mut budget)
                    .unwrap_or_else(|error| panic!("{location}: {error:?}"));
                assert_eq!(
                    *secret.as_bytes(),
                    scalar::<$scalar>(&case, "ZIUT").unwrap(),
                    "{location}"
                );
            }};
        }
        match case.group {
            "P-192" => run!(p192, 24, 49),
            "P-256" => run!(p256, 32, 65),
            "P-384" => run!(p384, 48, 97),
            _ => {
                skipped += 1;
                continue;
            }
        }
        tested += 1;
    }
    assert_eq!((tested, skipped), (75, 300));
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn nist_cavp_ecdsa_keys() {
    let mut workspace = ec::KeyWorkspace::new();
    for (name, expected_counts) in [("PKV", (36, 144)), ("KeyPair", (30, 120))] {
        let file = format!("nist_dss/186-4ecdsa/{name}.rsp");
        let data = corpus(&file);
        // Keep curve headers when a key-pair generation method follows them.
        let data = data
            .lines()
            .map(|line| if line.starts_with("[B.") { "" } else { line })
            .collect::<Vec<_>>()
            .join("\n");
        let mut tested = 0;
        let mut skipped = 0;
        for case in records(&data) {
            if case.optional_field("Qx").is_none() {
                continue;
            }
            let location = format!("{file}:{}", case.line);
            macro_rules! run {
                ($curve:ident, $scalar:literal, $point:literal) => {{
                    use ec::$curve as curve;
                    let mut budget = ec::WorkBudget::new(u32::MAX);
                    let public = point::<$scalar, $point>(&case, "Qx", "Qy");
                    if name == "PKV" {
                        let result = public.and_then(|key| {
                            curve::validate_public_key(&key, &mut workspace, &mut budget)
                        });
                        let expected = if verdict(&case) {
                            Ok(())
                        } else {
                            Err(Error::Invalid)
                        };
                        assert_eq!(result, expected, "{location}");
                    } else {
                        let private =
                            curve::PrivateKey::from_bytes(scalar::<$scalar>(&case, "d").unwrap());
                        let derived =
                            curve::derive_public_key(&private, &mut workspace, &mut budget)
                                .unwrap_or_else(|error| panic!("{location}: {error:?}"));
                        assert_eq!(derived.as_sec1(), public.unwrap().as_sec1(), "{location}");
                    }
                }};
            }
            match case.group {
                "P-192" => run!(p192, 24, 49),
                "P-256" => run!(p256, 32, 65),
                "P-384" => run!(p384, 48, 97),
                _ => {
                    skipped += 1;
                    continue;
                }
            }
            tested += 1;
        }
        assert_eq!((tested, skipped), expected_counts, "{file}");
    }
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn nist_cavp_ecdsa_signs_and_verifies() {
    let mut signing = ec::SigningWorkspace::new();
    let mut verification = ec::VerificationWorkspace::new();
    for (name, expected_counts) in [
        ("SigGen.txt", (120, 600, 0)),
        ("SigVer.rsp", (225, 900, 180)),
    ] {
        let file = format!("nist_dss/186-4ecdsa/{name}");
        let data = corpus(&file);
        let (mut tested, mut skipped, mut rejected) = (0, 0, 0);
        for case in records(&data) {
            let (curve, algorithm) = case.group.split_once(',').unwrap();
            if !matches!(curve, "P-192" | "P-256" | "P-384") {
                skipped += 1;
                continue;
            }
            let location = format!("{file}:{}", case.line);
            let hashed = digest(algorithm, &case.bytes("Msg"));
            let generate = name == "SigGen.txt";
            let expected_valid = generate || verdict(&case);
            macro_rules! run {
                ($curve:ident, $scalar:literal, $point:literal, $signature:literal) => {{
                    use ec::$curve as curve;
                    let mut budget = ec::WorkBudget::new(u32::MAX);
                    let public = point::<$scalar, $point>(&case, "Qx", "Qy");
                    let signature = signature::<$scalar, $signature>(&case);
                    if generate {
                        let private =
                            curve::PrivateKey::from_bytes(scalar::<$scalar>(&case, "d").unwrap());
                        let mut entropy = FixedNonce(Some(scalar::<$scalar>(&case, "k").unwrap()));
                        let actual = curve::sign_prehashed(
                            &private,
                            public.as_ref().unwrap(),
                            &hashed,
                            &mut entropy,
                            1,
                            &mut signing,
                            &mut budget,
                        )
                        .unwrap_or_else(|error| panic!("{location}: {error:?}"));
                        assert!(entropy.0.is_none(), "{location}");
                        assert_eq!(actual, *signature.as_ref().unwrap(), "{location}");
                    }
                    let result = public.and_then(|key| {
                        signature.and_then(|signature| {
                            curve::verify_prehashed(
                                &key,
                                &hashed,
                                &signature,
                                &mut verification,
                                &mut budget,
                            )
                        })
                    });
                    let expected = if expected_valid {
                        Ok(())
                    } else {
                        Err(Error::Invalid)
                    };
                    assert_eq!(result, expected, "{location}");
                }};
            }
            match curve {
                "P-192" => run!(p192, 24, 49, 48),
                "P-256" => run!(p256, 32, 65, 64),
                "P-384" => run!(p384, 48, 97, 96),
                _ => unreachable!(),
            }
            tested += 1;
            rejected += usize::from(!expected_valid);
        }
        assert_eq!((tested, skipped, rejected), expected_counts, "{file}");
    }
}
