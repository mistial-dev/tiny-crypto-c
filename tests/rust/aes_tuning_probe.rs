// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(not(feature = "runtime-sbox"), forbid(unsafe_code))]

use tiny_crypto_rust::{
    aead::gcm::{Aes128, Nonce, TagLength},
    block, BUILD_REPORT,
};

#[cfg(feature = "hardware-ghash")]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(feature = "hardware-ghash")]
static GHASH_CALLS: AtomicUsize = AtomicUsize::new(0);

/// SP 800-38D Algorithm 1, for testing the platform hook on a host.
#[cfg(feature = "hardware-ghash")]
fn reference_multiply(left: &[u8; 16], right: &[u8; 16]) -> [u8; 16] {
    GHASH_CALLS.fetch_add(1, Ordering::Relaxed);
    let mut product = [0; 16];
    let mut value = *right;
    for byte in left {
        for bit in (0..8).rev() {
            let mask = 0u8.wrapping_sub((byte >> bit) & 1);
            for (p, v) in product.iter_mut().zip(value) {
                *p ^= v & mask;
            }
            let reduction = 0xe1 & 0u8.wrapping_sub(value[15] & 1);
            for index in (1..16).rev() {
                value[index] = (value[index] >> 1) | (value[index - 1] << 7);
            }
            value[0] = (value[0] >> 1) ^ reduction;
        }
    }
    product
}

#[cfg(feature = "hardware-ghash")]
tiny_crypto_rust::define_ghash_provider!(reference_multiply);

fn main() {
    let key_bytes = [0; 16];
    #[cfg(feature = "runtime-sbox")]
    {
        assert!(block::Aes128::new(&key_bytes).is_err());
        // This process starts the tables before it shares AES with any caller.
        unsafe { tiny_crypto_rust::initialize_aes_sbox() };
    }

    let block_key = block::Aes128::new(&key_bytes).unwrap();
    let mut block = [0; 16];
    block_key.encrypt_block(&mut block).unwrap();
    assert_eq!(
        block,
        [
            0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
            0x2b, 0x2e,
        ]
    );
    block_key.decrypt_block(&mut block).unwrap();
    assert_eq!(block, [0; 16]);

    let key = Aes128::new(&key_bytes);
    let nonce = Nonce::new(&[0; 12]).unwrap();
    let mut ciphertext = [0; 16];
    let tag = key
        .seal_in_place(nonce, &[], &mut ciphertext, TagLength::FULL)
        .unwrap();
    assert_eq!(
        ciphertext,
        [
            0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
            0xfe, 0x78,
        ]
    );
    assert_eq!(
        tag.as_bytes(),
        [
            0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57,
            0xbd, 0xdf,
        ]
    );

    let mut stream = key.sealer(nonce, TagLength::FULL).unwrap();
    let mut streamed = [0; 16];
    stream.update(&mut streamed[..7]).unwrap();
    stream.update(&mut streamed[7..]).unwrap();
    assert_eq!(streamed, ciphertext);
    assert_eq!(stream.finalize().unwrap().as_bytes(), tag.as_bytes());

    key.open_in_place(nonce, &[], &mut ciphertext, &tag, TagLength::FULL)
        .unwrap();
    assert_eq!(ciphertext, [0; 16]);

    #[cfg(feature = "hardware-ghash")]
    assert_eq!(GHASH_CALLS.load(Ordering::Relaxed), 6);
    print!("{BUILD_REPORT}");
}
