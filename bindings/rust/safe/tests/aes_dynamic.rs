// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_aes_dynamic)]

#[cfg(tc_aes_dynamic_cmac_generate)]
use tiny_crypto_rust::aes_dynamic::Cmac;
#[cfg(tc_aes_dynamic_key)]
use tiny_crypto_rust::aes_dynamic::Key;
use tiny_crypto_rust::Error;

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

const WIDTHS: [&str; 3] = ["128", "192", "256"];

macro_rules! selected {
    ($operation:ident, $width:expr) => {
        match $width {
            "128" => cfg!($operation = "128"),
            "192" => cfg!($operation = "192"),
            "256" => cfg!($operation = "256"),
            _ => unreachable!(),
        }
    };
}

fn key_is_selected(width: &str) -> bool {
    selected!(tc_aes_dynamic_block_encrypt, width)
        || selected!(tc_aes_dynamic_block_decrypt, width)
        || selected!(tc_aes_dynamic_cbc_encrypt, width)
        || selected!(tc_aes_dynamic_cbc_decrypt, width)
        || selected!(tc_aes_dynamic_cmac_verify, width)
}

#[test]
fn schedule_only_reserves_space_for_dynamic_aes_and_piv() {
    let needs_schedule = |width| {
        key_is_selected(width)
            || selected!(tc_aes_dynamic_cmac_generate, width)
            || (width == "128" && cfg!(tc_capability = "piv-sm-cs2"))
            || (width == "256" && cfg!(tc_capability = "piv-sm-cs7"))
    };
    let schedule_bytes = if needs_schedule("256") {
        240
    } else if needs_schedule("192") {
        208
    } else {
        176
    };
    // Native state has one byte each for the round count and key-valid flag.
    assert_eq!(
        core::mem::size_of::<tiny_crypto_c_sys::TC_AES_dynamic_key>(),
        schedule_bytes + 2
    );
}

#[cfg(tc_aes_dynamic_key)]
#[test]
fn expands_only_selected_key_lengths() {
    let raw = [0; 32];
    for (width, bytes) in WIDTHS.into_iter().zip([16, 24, 32]) {
        let result = Key::new(&raw[..bytes]);
        if key_is_selected(width) {
            assert_eq!(result.unwrap().key_bits(), bytes * 8);
        } else {
            assert_eq!(result.err(), Some(Error::Unsupported));
        }
    }
    assert_eq!(Key::new(&raw[..15]).err(), Some(Error::Argument));
}

#[cfg(any(tc_aes_dynamic_block_encrypt, tc_aes_dynamic_block_decrypt))]
#[test]
fn block_known_answers_and_unavailable_widths() {
    let raw: [u8; 32] = core::array::from_fn(|i| i as u8);
    let plain = hex("00112233445566778899aabbccddeeff");
    let ciphertext = [
        hex("69c4e0d86a7b0430d8cdb78070b4c55a"),
        hex("dda97ca4864cdfe06eaf70a0ec0d7191"),
        hex("8ea2b7ca516745bfeafc49904b496089"),
    ];
    for ((width, bytes), expected) in WIDTHS.into_iter().zip([16, 24, 32]).zip(ciphertext) {
        if !key_is_selected(width) {
            continue;
        }
        let key = Key::new(&raw[..bytes]).unwrap();
        #[cfg(tc_aes_dynamic_block_encrypt)]
        {
            let mut block = plain;
            let result = key.encrypt_block(&mut block);
            if selected!(tc_aes_dynamic_block_encrypt, width) {
                result.unwrap();
                assert_eq!(block, expected);
            } else {
                assert_eq!(result, Err(Error::Unsupported));
                assert_eq!(block, plain);
            }
        }
        #[cfg(tc_aes_dynamic_block_decrypt)]
        {
            let mut block = expected;
            let result = key.decrypt_block(&mut block);
            if selected!(tc_aes_dynamic_block_decrypt, width) {
                result.unwrap();
                assert_eq!(block, plain);
            } else {
                assert_eq!(result, Err(Error::Unsupported));
                assert_eq!(block, expected);
            }
        }
    }
}

#[cfg(any(
    tc_aes_dynamic_cbc_encrypt,
    tc_aes_dynamic_cbc_decrypt,
    tc_aes_dynamic_cmac_generate,
    tc_aes_dynamic_cmac_verify
))]
const KEYS: [&str; 3] = [
    "2b7e151628aed2a6abf7158809cf4f3c",
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
];

#[cfg(any(
    tc_aes_dynamic_cbc_encrypt,
    tc_aes_dynamic_cbc_decrypt,
    tc_aes_dynamic_cmac_generate,
    tc_aes_dynamic_cmac_verify
))]
fn raw_key(text: &str) -> ([u8; 32], usize) {
    let mut key = [0; 32];
    let len = text.len() / 2;
    for (output, i) in key.iter_mut().zip(0..len) {
        *output = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    (key, len)
}

#[cfg(any(tc_aes_dynamic_cbc_encrypt, tc_aes_dynamic_cbc_decrypt))]
#[test]
fn cbc_chains_blocks_and_checks_length() {
    let first_iv = hex("000102030405060708090a0b0c0d0e0f");
    let plain: [u8; 32] = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    let ciphertext = [
        hex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"),
        hex("4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a"),
        hex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"),
    ];
    for ((width, raw), expected) in WIDTHS.into_iter().zip(KEYS).zip(ciphertext) {
        if !key_is_selected(width) {
            continue;
        }
        let (raw, len) = raw_key(raw);
        let key = Key::new(&raw[..len]).unwrap();
        #[cfg(tc_aes_dynamic_cbc_encrypt)]
        check_cbc(
            first_iv,
            plain,
            expected,
            selected!(tc_aes_dynamic_cbc_encrypt, width),
            |iv, data| key.encrypt_cbc_in_place(iv, data),
            &expected[16..],
        );
        #[cfg(tc_aes_dynamic_cbc_decrypt)]
        check_cbc(
            first_iv,
            expected,
            plain,
            selected!(tc_aes_dynamic_cbc_decrypt, width),
            |iv, data| key.decrypt_cbc_in_place(iv, data),
            &expected[16..],
        );
    }
}

#[cfg(any(tc_aes_dynamic_cbc_encrypt, tc_aes_dynamic_cbc_decrypt))]
fn check_cbc(
    first_iv: [u8; 16],
    input: [u8; 32],
    expected: [u8; 32],
    enabled: bool,
    operation: impl Fn(&mut [u8; 16], &mut [u8]) -> Result<(), Error>,
    final_iv: &[u8],
) {
    let mut iv = first_iv;
    let mut data = input;
    if enabled {
        assert_eq!(operation(&mut iv, &mut data[..15]), Err(Error::Argument));
        assert_eq!(data, input);
        assert_eq!(iv, first_iv);
        operation(&mut iv, &mut []).unwrap();
        assert_eq!(iv, first_iv);
        operation(&mut iv, &mut data[..16]).unwrap();
        operation(&mut iv, &mut data[16..]).unwrap();
        assert_eq!(data, expected);
        assert_eq!(iv, final_iv);
    } else {
        assert_eq!(operation(&mut iv, &mut data), Err(Error::Unsupported));
        assert_eq!(data, input);
        assert_eq!(iv, first_iv);
    }
}

#[cfg(any(tc_aes_dynamic_cmac_generate, tc_aes_dynamic_cmac_verify))]
#[test]
fn cmac_streaming_and_verification() {
    let message: [u8; 16] = hex("6bc1bee22e409f96e93d7e117393172a");
    let tags = [
        hex("070a16b46b4d4144f79bdd9dd04a287c"),
        hex("9e99a7bf31e710900662f65e617c5184"),
        hex("28a7023f452e8f82bd4bf28d8c37c35c"),
    ];
    for ((width, raw), expected) in WIDTHS.into_iter().zip(KEYS).zip(tags) {
        let (raw, len) = raw_key(raw);
        #[cfg(tc_aes_dynamic_cmac_generate)]
        {
            let result = Cmac::new(&raw[..len]);
            if selected!(tc_aes_dynamic_cmac_generate, width) {
                let mut mac = result.unwrap();
                mac.update(&message[..5]).unwrap();
                mac.update(&[]).unwrap();
                mac.update(&message[5..]).unwrap();
                assert_eq!(mac.finalize().unwrap(), expected);
            } else {
                assert_eq!(result.err(), Some(Error::Unsupported));
            }
        }
        #[cfg(tc_aes_dynamic_cmac_verify)]
        if key_is_selected(width) {
            let key = Key::new(&raw[..len]).unwrap();
            let result = key.verify_cmac(&message, &expected);
            if selected!(tc_aes_dynamic_cmac_verify, width) {
                assert_eq!(result, Ok(()));
                let mut wrong = expected;
                wrong[15] ^= 1;
                assert_eq!(key.verify_cmac(&message, &wrong), Err(Error::Invalid));
            } else {
                assert_eq!(result, Err(Error::Unsupported));
            }
        }
    }
    #[cfg(tc_aes_dynamic_cmac_generate)]
    assert_eq!(Cmac::new(&[0; 15]).err(), Some(Error::Argument));
}
