// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(
    tc_capability = "hmac-sha1-generate-oneshot",
    tc_capability = "hmac-sha1-generate-stream",
    tc_capability = "hmac-sha1-verify",
    tc_capability = "hmac-sha224-generate-oneshot",
    tc_capability = "hmac-sha224-generate-stream",
    tc_capability = "hmac-sha224-verify",
    tc_capability = "hmac-sha256-generate-oneshot",
    tc_capability = "hmac-sha256-generate-stream",
    tc_capability = "hmac-sha256-verify",
    tc_capability = "hmac-sha384-generate-oneshot",
    tc_capability = "hmac-sha384-generate-stream",
    tc_capability = "hmac-sha384-verify",
    tc_capability = "hmac-sha512-generate-oneshot",
    tc_capability = "hmac-sha512-generate-stream",
    tc_capability = "hmac-sha512-verify"
))]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex};
use serde_json::Value;
use tiny_crypto_rust::mac::hmac;

struct Trial {
    context: String,
    key: Vec<u8>,
    message: Vec<u8>,
    tag: Vec<u8>,
    valid: bool,
}

fn check_vectors(bits: u16, counts: [u64; 2], mut check: impl FnMut(Trial)) {
    let file = format!("wycheproof/testvectors_v1/hmac_sha{bits}_test.json");
    let document: Value = serde_json::from_str(&corpus(&file)).unwrap();
    assert_eq!(document["algorithm"], format!("HMACSHA{bits}"), "{file}");
    assert_eq!(document["schema"], "mac_test_schema_v1.json", "{file}");

    let mut checked = [0, 0];
    for group in document["testGroups"].as_array().unwrap() {
        assert_eq!(group["type"], "MacTest", "{file}");
        for case in group["tests"].as_array().unwrap() {
            let context = format!("{file} tcId={}", case["tcId"].as_u64().unwrap());
            let bytes = |field| decode_hex(case[field].as_str().unwrap(), &context);
            let key = bytes("key");
            let message = bytes("msg");
            let tag = bytes("tag");
            assert_eq!(
                (8 * key.len()) as u64,
                group["keySize"].as_u64().unwrap(),
                "{context}"
            );
            assert_eq!(
                (8 * tag.len()) as u64,
                group["tagSize"].as_u64().unwrap(),
                "{context}"
            );
            let valid = match case["result"].as_str().unwrap() {
                "valid" => {
                    checked[0] += 1;
                    true
                }
                "invalid" => {
                    checked[1] += 1;
                    false
                }
                result => panic!("{context}: unexpected verdict {result}"),
            };
            check(Trial {
                context,
                key,
                message,
                tag,
                valid,
            });
        }
    }
    assert_eq!(checked, counts, "{file}");
    assert_eq!(
        checked.iter().sum::<u64>(),
        document["numberOfTests"].as_u64().unwrap(),
        "{file}"
    );
}

macro_rules! hmac_vectors {
    ($test:ident, $algorithm:ident, $bits:literal, $counts:expr, $oneshot:literal, $stream:literal, $verify:literal) => {
        #[cfg(any(tc_capability = $oneshot, tc_capability = $stream, tc_capability = $verify))]
        #[test]
        #[ignore = "requires the checked-out Wycheproof corpus"]
        fn $test() {
            use hmac::$algorithm as Hmac;

            #[cfg(any(tc_capability = $oneshot, tc_capability = $verify))]
            use tiny_crypto_rust::Error;

            check_vectors($bits, $counts, |trial| {
                let Trial {
                    context,
                    key,
                    message,
                    tag,
                    valid,
                } = trial;
                #[cfg(any(tc_capability = $oneshot, tc_capability = $verify))]
                let short = tag.len() < Hmac::MIN_TAG_BYTES;
                assert!(
                    (hmac::SHORT_TAG_MIN_BYTES..=Hmac::TAG_BYTES).contains(&tag.len()),
                    "{context}"
                );

                #[cfg(tc_capability = $oneshot)]
                let full = Hmac::authenticate(&key, &message).unwrap();

                #[cfg(tc_capability = $stream)]
                {
                    let mut authenticator = Hmac::authenticator(&key).unwrap();
                    let (first, last) = message.split_at(message.len() / 2);
                    authenticator.update(first).unwrap();
                    authenticator.update(last).unwrap();
                    let streamed = authenticator.finalize().unwrap();
                    #[cfg(tc_capability = $oneshot)]
                    assert_eq!(streamed, full, "{context}");
                    #[cfg(not(tc_capability = $oneshot))]
                    assert_eq!(streamed[..tag.len()] == tag, valid, "{context}");
                }

                #[cfg(tc_capability = $oneshot)]
                {
                    assert_eq!(full[..tag.len()] == tag, valid, "{context}");
                    let mut truncated = vec![0xa5; tag.len()];
                    if short {
                        assert_eq!(
                            Hmac::authenticate_into(&key, &message, &mut truncated),
                            Err(Error::Argument),
                            "{context}"
                        );
                        assert!(truncated.iter().all(|&byte| byte == 0xa5), "{context}");
                        #[cfg(tc_footgun_short_tags)]
                        Hmac::authenticate_short_tag(&key, &message, &mut truncated).unwrap();
                    } else {
                        Hmac::authenticate_into(&key, &message, &mut truncated).unwrap();
                    }
                    if !short || cfg!(tc_footgun_short_tags) {
                        assert_eq!(truncated, &full[..tag.len()], "{context}");
                    }
                }

                #[cfg(tc_capability = $verify)]
                {
                    let expected = if valid { Ok(()) } else { Err(Error::Invalid) };
                    if short {
                        assert_eq!(
                            Hmac::verify(&key, &message, &tag),
                            Err(Error::Argument),
                            "{context}"
                        );
                        #[cfg(tc_footgun_short_tags)]
                        assert_eq!(
                            Hmac::verify_short_tag(&key, &message, &tag),
                            expected,
                            "{context}"
                        );
                    } else {
                        assert_eq!(Hmac::verify(&key, &message, &tag), expected, "{context}");
                    }
                }
            });
        }
    };
}

hmac_vectors!(
    hmac_sha1,
    Sha1,
    1,
    [66, 104],
    "hmac-sha1-generate-oneshot",
    "hmac-sha1-generate-stream",
    "hmac-sha1-verify"
);
hmac_vectors!(
    hmac_sha224,
    Sha224,
    224,
    [66, 106],
    "hmac-sha224-generate-oneshot",
    "hmac-sha224-generate-stream",
    "hmac-sha224-verify"
);
hmac_vectors!(
    hmac_sha256,
    Sha256,
    256,
    [66, 108],
    "hmac-sha256-generate-oneshot",
    "hmac-sha256-generate-stream",
    "hmac-sha256-verify"
);
hmac_vectors!(
    hmac_sha384,
    Sha384,
    384,
    [66, 108],
    "hmac-sha384-generate-oneshot",
    "hmac-sha384-generate-stream",
    "hmac-sha384-verify"
);
hmac_vectors!(
    hmac_sha512,
    Sha512,
    512,
    [66, 108],
    "hmac-sha512-generate-oneshot",
    "hmac-sha512-generate-stream",
    "hmac-sha512-verify"
);
