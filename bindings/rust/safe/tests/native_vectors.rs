// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex, records};
use serde_json::Value;
use tiny_crypto_rust::{
    aead::{ccm, eax, gcm},
    block, hash, keywrap,
    mac::hmac,
    modes, Error,
};

#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn eax_wycheproof_seals_and_opens() {
    let document: Value =
        serde_json::from_str(&corpus("wycheproof/testvectors_v1/aes_eax_test.json")).unwrap();
    let mut counts = [[0; 2]; 3];
    for group in document["testGroups"].as_array().unwrap() {
        let (width, index) = match group["keySize"].as_u64().unwrap() {
            128 => (128, 0),
            192 => (192, 1),
            256 => (256, 2),
            other => panic!("unexpected AES-EAX key width {other}"),
        };
        assert_eq!(group["tagSize"].as_u64(), Some(128));
        for case in group["tests"].as_array().unwrap() {
            let id = case["tcId"].as_u64().unwrap();
            let bytes = |field: &str| {
                decode_hex(
                    case[field].as_str().unwrap(),
                    format_args!("AES-EAX tcId {id} {field}"),
                )
            };
            let valid = match case["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                other => panic!("AES-EAX tcId {id} has result {other}"),
            };
            let (key, nonce, aad) = (bytes("key"), bytes("iv"), bytes("aad"));
            let (message, ciphertext) = (bytes("msg"), bytes("ct"));
            let tag = eax::Tag::from_bytes(&bytes("tag")).unwrap();
            assert_eq!(key.len() * 8, width, "AES-EAX tcId {id}");
            assert_eq!(group["ivSize"].as_u64(), Some(nonce.len() as u64 * 8));
            assert_eq!(message.len(), ciphertext.len(), "AES-EAX tcId {id}");

            macro_rules! check {
                ($key_type:ty) => {{
                    let key = <$key_type>::new(key.try_into().unwrap());
                    if valid {
                        let mut sealed = vec![0xa5; message.len()];
                        let actual = key
                            .seal_into(&nonce, &aad, &message, &mut sealed, eax::TagLength::FULL)
                            .unwrap_or_else(|error| panic!("AES-EAX tcId {id} seal: {error:?}"));
                        assert_eq!(sealed, ciphertext, "AES-EAX tcId {id} ciphertext");
                        assert_eq!(actual, tag, "AES-EAX tcId {id} tag");
                    }

                    let mut output = vec![0xa5; ciphertext.len() + 1];
                    let mut payload = ciphertext.clone();
                    let opened = key.open_into(&nonce, &aad, &ciphertext, &mut output, &tag);
                    let in_place = key.open_in_place(&nonce, &aad, &mut payload, &tag);
                    let (status, expected) = if valid {
                        (Ok(()), message)
                    } else {
                        (Err(Error::Invalid), vec![0; ciphertext.len()])
                    };
                    assert_eq!(opened, status, "AES-EAX tcId {id} open");
                    assert_eq!(in_place, status, "AES-EAX tcId {id} open in place");
                    assert_eq!(output[..ciphertext.len()], expected, "AES-EAX tcId {id}");
                    assert_eq!(payload, expected, "AES-EAX tcId {id} in-place payload");
                    assert_eq!(output[ciphertext.len()], 0xa5, "AES-EAX tcId {id} tail");
                }};
            }
            match width {
                128 => check!(eax::Aes128),
                192 => check!(eax::Aes192),
                256 => check!(eax::Aes256),
                _ => unreachable!(),
            }
            counts[index][usize::from(!valid)] += 1;
        }
    }
    assert_eq!(counts, [[65, 27], [47, 27], [47, 27]]);
    assert_eq!(document["numberOfTests"].as_u64(), Some(240));
}

fn check_key_wrap(
    algorithm: &str,
    width: usize,
    wrap: impl Fn(&[u8], &[u8], &mut [u8]) -> Result<usize, Error>,
    unwrap: impl Fn(&[u8], &[u8], &mut [u8]) -> Result<usize, Error>,
) {
    let file = format!("aes/kw/{algorithm}_AE_{width}.txt");
    let data = corpus(&file);
    let cases = records(&data);
    assert_eq!(cases.len(), 500, "{file}");
    for case in cases {
        let key = case.bytes("K");
        let plain = case.bytes("P");
        let cipher = case.bytes("C");
        let mut output = vec![0xa5; cipher.len() + 1];
        let produced = wrap(&key, &plain, &mut output);
        assert_eq!(produced, Ok(cipher.len()), "{file}:{}", case.line);
        assert_eq!(output[..cipher.len()], cipher, "{file}:{}", case.line);
        assert_eq!(output[cipher.len()], 0xa5, "{file}:{}", case.line);
    }

    let file = format!("aes/kw/{algorithm}_AD_{width}.txt");
    let data = corpus(&file);
    let cases = records(&data);
    assert_eq!(cases.len(), 500, "{file}");
    let mut rejected = 0;
    for case in cases {
        let key = case.bytes("K");
        let cipher = case.bytes("C");
        let capacity = cipher.len() - 8;
        let mut output = vec![0xa5; capacity + 1];
        let produced = unwrap(&key, &cipher, &mut output);
        if case.failed {
            assert_eq!(produced, Err(Error::Invalid), "{file}:{}", case.line);
            assert_eq!(
                output[..capacity],
                vec![0; capacity],
                "{file}:{}",
                case.line
            );
            rejected += 1;
        } else {
            let plain = case.bytes("P");
            assert_eq!(produced, Ok(plain.len()), "{file}:{}", case.line);
            assert_eq!(output[..plain.len()], plain, "{file}:{}", case.line);
        }
        assert_eq!(output[capacity], 0xa5, "{file}:{}", case.line);
    }
    assert_eq!(rejected, 100, "{file}");
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn key_wrap_cavp_wraps_and_unwraps() {
    macro_rules! check {
        ($key:ty, $width:literal, $algorithm:literal, $wrap:ident, $unwrap:ident) => {
            check_key_wrap(
                $algorithm,
                $width,
                |key, plain, output| {
                    <$key>::new(key.try_into().unwrap())
                        .$wrap(plain, output)
                        .map(|bytes| bytes.len())
                },
                |key, cipher, output| {
                    <$key>::new(key.try_into().unwrap())
                        .$unwrap(cipher, output)
                        .map(|bytes| bytes.len())
                },
            );
        };
    }
    check!(keywrap::Aes128, 128, "KW", wrap_into, unwrap_into);
    check!(keywrap::Aes192, 192, "KW", wrap_into, unwrap_into);
    check!(keywrap::Aes256, 256, "KW", wrap_into, unwrap_into);
    check!(
        keywrap::Aes128,
        128,
        "KWP",
        wrap_padded_into,
        unwrap_padded_into
    );
    check!(
        keywrap::Aes192,
        192,
        "KWP",
        wrap_padded_into,
        unwrap_padded_into
    );
    check!(
        keywrap::Aes256,
        256,
        "KWP",
        wrap_padded_into,
        unwrap_padded_into
    );
}

fn run_sha<const N: usize>(name: &str, digest: impl Fn(&[u8]) -> [u8; N]) {
    for category in ["ShortMsg", "LongMsg"] {
        let file = format!("hash/cavp/sha/{name}{category}.rsp");
        let data = corpus(&file);
        for case in records(&data) {
            let mut message = case.bytes("Msg");
            let bits = case.number("Len");
            assert_eq!(bits % 8, 0, "{file}:{}", case.line);
            if bits == 0 {
                message.clear();
            }
            assert_eq!(message.len(), bits / 8, "{file}:{}", case.line);
            assert_eq!(
                digest(&message).as_slice(),
                case.bytes("MD"),
                "{file}:{}",
                case.line
            );
        }
    }

    let file = format!("hash/cavp/sha/{name}Monte.rsp");
    let data = corpus(&file);
    let mut cases = records(&data).into_iter();
    let seed: [u8; N] = cases.next().unwrap().bytes("Seed").try_into().unwrap();
    let mut previous = seed;
    let mut message = [0; 192];
    let mut checked = 0;
    for (expected_count, case) in cases.enumerate() {
        assert_eq!(case.number("COUNT"), expected_count, "{file}:{}", case.line);
        let mut history = [previous; 3];
        for _ in 0..1000 {
            for (destination, source) in message[..3 * N].chunks_exact_mut(N).zip(&history) {
                destination.copy_from_slice(source);
            }
            history.rotate_left(1);
            history[2] = digest(&message[..3 * N]);
        }
        previous = history[2];
        assert_eq!(
            previous.as_slice(),
            case.bytes("MD"),
            "{file}:{}",
            case.line
        );
        checked += 1;
    }
    assert_eq!(checked, 100, "{file}");
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn sha_cavp_short_long_and_monte() {
    run_sha("SHA1", |message| hash::Sha1::digest(message).unwrap());
    run_sha("SHA224", |message| hash::Sha224::digest(message).unwrap());
    run_sha("SHA256", |message| hash::Sha256::digest(message).unwrap());
    run_sha("SHA384", |message| hash::Sha384::digest(message).unwrap());
    run_sha("SHA512", |message| hash::Sha512::digest(message).unwrap());
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn hmac_cavp_generates_and_verifies_every_tag() {
    let file = "hash/cavp/hmac/HMAC.rsp";
    let data = corpus(file);
    let mut checked = 0;
    for case in records(&data) {
        let key = case.bytes("Key");
        let message = case.bytes("Msg");
        let mut tag = case.bytes("Mac");
        assert_eq!(key.len(), case.number("Klen"), "{file}:{}", case.line);
        assert_eq!(tag.len(), case.number("Tlen"), "{file}:{}", case.line);
        macro_rules! check {
            ($hmac:ty) => {{
                let actual = <$hmac>::authenticate(&key, &message).unwrap();
                assert_eq!(&actual[..tag.len()], tag, "{file}:{}", case.line);
                let verify = if tag.len() < <$hmac>::MIN_TAG_BYTES {
                    <$hmac>::verify_short_tag
                } else {
                    <$hmac>::verify
                };
                assert_eq!(verify(&key, &message, &tag), Ok(()), "{file}:{}", case.line);
                tag[0] ^= 1;
                assert_eq!(
                    verify(&key, &message, &tag),
                    Err(Error::Invalid),
                    "{file}:{}",
                    case.line
                );
            }};
        }
        match case.group {
            "L=20" => check!(hmac::Sha1),
            "L=28" => check!(hmac::Sha224),
            "L=32" => check!(hmac::Sha256),
            "L=48" => check!(hmac::Sha384),
            "L=64" => check!(hmac::Sha512),
            other => panic!("{file}:{} unexpected group {other}", case.line),
        }
        checked += 1;
    }
    assert_eq!(checked, 1575, "{file}");
}

fn gcm_tag_length(bytes: usize) -> gcm::TagLength {
    match bytes {
        4 => gcm::TagLength::Short4,
        8 => gcm::TagLength::Short8,
        12 => gcm::TagLength::Bytes12,
        13 => gcm::TagLength::Bytes13,
        14 => gcm::TagLength::Bytes14,
        15 => gcm::TagLength::Bytes15,
        16 => gcm::TagLength::Bytes16,
        _ => panic!("unexpected GCM tag size {bytes}"),
    }
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn gcm_cavp_checks_every_seal_and_open() {
    for (width, expected_failures) in [(128, 4011), (192, 3978), (256, 3919)] {
        for (prefix, open) in [("gcmEncryptExtIV", false), ("gcmDecrypt", true)] {
            let file = format!("aes/cavp/gcm/{prefix}{width}.rsp");
            let data = corpus(&file);
            let cases = records(&data);
            assert_eq!(cases.len(), 7875, "{file}");
            let mut failures = 0;
            for case in cases {
                let key = case.bytes("Key");
                let iv = case.bytes("IV");
                let nonce = gcm::Nonce::new(&iv).unwrap();
                let aad = case.bytes("AAD");
                let mut ciphertext = case.bytes("CT");
                let tag = gcm::Tag::from_bytes(&case.bytes("Tag")).unwrap();
                macro_rules! check {
                    ($aes:ty) => {{
                        let cipher = <$aes>::new(key.try_into().unwrap());
                        if open {
                            let result = cipher.open_in_place(nonce, &aad, &mut ciphertext, &tag);
                            if case.failed {
                                failures += 1;
                                assert!(
                                    case.optional_field("PT").is_none(),
                                    "{file}:{}",
                                    case.line
                                );
                                assert_eq!(result, Err(Error::Invalid), "{file}:{}", case.line);
                            } else {
                                assert_eq!(result, Ok(()), "{file}:{}", case.line);
                                assert_eq!(ciphertext, case.bytes("PT"), "{file}:{}", case.line);
                            }
                        } else {
                            assert!(!case.failed, "{file}:{}", case.line);
                            let mut payload = case.bytes("PT");
                            let length = gcm_tag_length(tag.as_bytes().len());
                            let actual = cipher.seal_in_place(nonce, &aad, &mut payload, length);
                            assert_eq!(actual, Ok(tag), "{file}:{}", case.line);
                            assert_eq!(payload, ciphertext, "{file}:{}", case.line);
                        }
                    }};
                }
                match width {
                    128 => check!(gcm::Aes128),
                    192 => check!(gcm::Aes192),
                    256 => check!(gcm::Aes256),
                    _ => unreachable!(),
                }
            }
            assert_eq!(failures, if open { expected_failures } else { 0 }, "{file}");
        }
    }
}

#[derive(Clone, Copy)]
enum AesMode {
    Ecb,
    Cbc,
    Ofb,
}

fn run_aes_message(
    input: &mut [u8],
    expected: &[u8],
    iv: [u8; 16],
    mode: AesMode,
    intermediates: Option<&[&str]>,
    location: &str,
    mut apply: impl FnMut(&mut [u8]) -> Result<(), Error>,
) {
    if let Some(intermediates) = intermediates {
        let mut previous = [0; 16];
        assert_eq!(intermediates.len(), 5, "{location}");
        for step in 0..1000 {
            apply(input).unwrap_or_else(|error| panic!("{location}, step {step}: {error:?}"));
            if let Some(value) = intermediates.get(step) {
                let actual: String = input.iter().map(|byte| format!("{byte:02x}")).collect();
                assert_eq!(&actual, value, "{location}, step {step}");
            }
            if step < 999 && !matches!(mode, AesMode::Ecb) {
                let next = if step == 0 { iv } else { previous };
                previous.copy_from_slice(input);
                input.copy_from_slice(&next);
            }
        }
    } else {
        apply(input).unwrap_or_else(|error| panic!("{location}: {error:?}"));
    }
    assert_eq!(input, expected, "{location}");
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn aes_cavp_block_cbc_and_ofb() {
    let mut checked = 0;
    for (name, mode) in [
        ("ECB", AesMode::Ecb),
        ("CBC", AesMode::Cbc),
        ("OFB", AesMode::Ofb),
    ] {
        for width in [128, 192, 256] {
            for category in ["GFSbox", "KeySbox", "VarKey", "VarTxt", "MMT", "MCT"] {
                let file = format!(
                    "aes/cavp/{}/{name}{category}{width}.rsp",
                    name.to_lowercase()
                );
                let data = corpus(&file);
                let cases = records(&data);
                let monte = category == "MCT";
                let trace = if monte {
                    corpus(&format!("aes/cavp/{name}MCT{width}.txt"))
                } else {
                    String::new()
                };
                let mut traces = trace.lines().filter_map(|line| {
                    let (name, value) = line.trim().split_once('=')?;
                    name.starts_with("Intermediate Vaue ")
                        .then_some(value.trim())
                });
                for case in cases {
                    let location = format!("{file}:{}", case.line);
                    let encrypt = match case.group {
                        "ENCRYPT" => true,
                        "DECRYPT" => false,
                        other => panic!("{location}: unknown direction {other}"),
                    };
                    let next_trace: Vec<_> =
                        traces.by_ref().take(if monte { 5 } else { 0 }).collect();
                    let trace = monte.then_some(next_trace.as_slice());
                    let plaintext = case.bytes("PLAINTEXT");
                    let ciphertext = case.bytes("CIPHERTEXT");
                    let (mut input, expected) = if encrypt {
                        (plaintext, ciphertext)
                    } else {
                        (ciphertext, plaintext)
                    };
                    let key = case.bytes("KEY");
                    let iv = if matches!(mode, AesMode::Ecb) {
                        [0; 16]
                    } else {
                        case.bytes("IV").try_into().unwrap()
                    };
                    macro_rules! check {
                        ($block:ty, $modes:ty) => {{
                            let key = &key.try_into().unwrap();
                            match mode {
                                AesMode::Ecb => {
                                    let cipher = <$block>::new(key).unwrap();
                                    run_aes_message(
                                        &mut input,
                                        &expected,
                                        iv,
                                        mode,
                                        trace,
                                        &location,
                                        |input| {
                                            let blocks = input.chunks_exact_mut(16);
                                            assert_eq!(
                                                blocks.len() * 16,
                                                expected.len(),
                                                "{location}"
                                            );
                                            for block in blocks {
                                                let block = block.try_into().unwrap();
                                                if encrypt {
                                                    cipher.encrypt_block(block)?;
                                                } else {
                                                    cipher.decrypt_block(block)?;
                                                }
                                            }
                                            Ok(())
                                        },
                                    );
                                }
                                AesMode::Cbc => {
                                    let cipher = <$modes>::new(key).unwrap();
                                    if encrypt {
                                        let mut stream = cipher.cbc_encryptor(iv);
                                        run_aes_message(
                                            &mut input,
                                            &expected,
                                            iv,
                                            mode,
                                            trace,
                                            &location,
                                            |input| stream.encrypt_in_place(input),
                                        );
                                    } else {
                                        let mut stream = cipher.cbc_decryptor(iv);
                                        run_aes_message(
                                            &mut input,
                                            &expected,
                                            iv,
                                            mode,
                                            trace,
                                            &location,
                                            |input| stream.decrypt_in_place(input),
                                        );
                                    }
                                }
                                AesMode::Ofb => {
                                    let cipher = <$modes>::new(key).unwrap();
                                    let mut stream = cipher.ofb(iv);
                                    run_aes_message(
                                        &mut input,
                                        &expected,
                                        iv,
                                        mode,
                                        trace,
                                        &location,
                                        |input| stream.apply_keystream(input),
                                    );
                                }
                            }
                        }};
                    }
                    match width {
                        128 => check!(block::Aes128, modes::Aes128),
                        192 => check!(block::Aes192, modes::Aes192),
                        256 => check!(block::Aes256, modes::Aes256),
                        _ => unreachable!(),
                    }
                    checked += 1;
                }
                assert!(
                    traces.next().is_none(),
                    "unused intermediate steps for {file}"
                );
            }
        }
    }
    assert_eq!(checked, 8214);
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn ccm_cavp_checks_every_seal_and_open() {
    let mut checked = 0;
    let mut failures = 0;
    for width in [128, 192, 256] {
        for category in ["DVPT", "VADT", "VNT", "VPT", "VTT"] {
            let file = format!("aes/cavp/ccm/{category}{width}.rsp");
            let data = corpus(&file);
            let (mut key, mut iv) = (Vec::new(), Vec::new());
            let (mut aad_len, mut payload_len, mut iv_len, mut tag_len) = (0, 0, 0, 0);
            for case in records(&data) {
                for (field, length) in [
                    ("Alen", &mut aad_len),
                    ("Plen", &mut payload_len),
                    ("Nlen", &mut iv_len),
                    ("Tlen", &mut tag_len),
                ] {
                    let header = case
                        .group
                        .split(',')
                        .filter_map(|entry| entry.split_once('='))
                        .find(|(name, _)| name.trim() == field)
                        .map(|(_, number)| number.trim());
                    if let Some(number) = case.optional_field(field).or(header) {
                        *length = number.parse().unwrap();
                    }
                }
                if case.optional_field("Key").is_some() {
                    key = case.bytes("Key");
                }
                if case.optional_field("Nonce").is_some() {
                    iv = case.bytes("Nonce");
                }
                if case.optional_field("Count").is_none() {
                    continue;
                }
                let location = format!("{file}:{}", case.line);
                let mut aad = case.bytes("Adata");
                if aad_len == 0 {
                    aad.clear();
                }
                assert_eq!(aad.len(), aad_len, "{location}");
                assert_eq!(iv.len(), iv_len, "{location}");
                let nonce = ccm::Nonce::new(&iv).unwrap();
                let combined = case.bytes("CT");
                assert_eq!(combined.len(), payload_len + tag_len, "{location}");
                let (expected_ciphertext, tag_bytes) = combined.split_at(payload_len);
                let tag = ccm::Tag::from_bytes(tag_bytes).unwrap();
                let payload = || {
                    let mut payload = case.bytes("Payload");
                    if payload_len == 0 {
                        payload.clear();
                    }
                    assert_eq!(payload.len(), payload_len, "{location}");
                    payload
                };
                macro_rules! check {
                    ($aes:ty) => {{
                        let cipher = <$aes>::new(key.as_slice().try_into().unwrap());
                        if category == "DVPT" {
                            let mut ciphertext = expected_ciphertext.to_vec();
                            let result = cipher.open_in_place(nonce, &aad, &mut ciphertext, &tag);
                            match case.field("Result") {
                                "Pass" => {
                                    assert_eq!(result, Ok(()), "{location}");
                                    assert_eq!(ciphertext, payload(), "{location}");
                                }
                                "Fail" => {
                                    failures += 1;
                                    assert_eq!(result, Err(Error::Invalid), "{location}");
                                    assert!(ciphertext.iter().all(|byte| *byte == 0), "{location}");
                                }
                                other => panic!("{location}: unexpected result {other}"),
                            }
                        } else {
                            let mut plaintext = payload();
                            let length = ccm::TagLength::try_from(tag_len).unwrap();
                            let actual_tag =
                                cipher.seal_in_place(nonce, &aad, &mut plaintext, length);
                            assert_eq!(actual_tag, Ok(tag), "{location}");
                            assert_eq!(plaintext, expected_ciphertext, "{location}");
                        }
                    }};
                }
                match width {
                    128 => check!(ccm::Aes128),
                    192 => check!(ccm::Aes192),
                    256 => check!(ccm::Aes256),
                    _ => unreachable!(),
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 2880);
    assert_eq!(failures, 480);
}
