// SPDX-License-Identifier: GPL-2.0-or-later

use tiny_crypto_c_sys as sys;

pub const HASHES: [(&str, sys::TC_hash_algorithm, usize); 5] = [
    ("Sha1", sys::TC_hash_algorithm_TC_HASH_SHA1, 20),
    ("Sha224", sys::TC_hash_algorithm_TC_HASH_SHA224, 28),
    ("Sha256", sys::TC_hash_algorithm_TC_HASH_SHA256, 32),
    ("Sha384", sys::TC_hash_algorithm_TC_HASH_SHA384, 48),
    ("Sha512", sys::TC_hash_algorithm_TC_HASH_SHA512, 64),
];

pub fn vector<const N: usize>(vectors: &str, hash: &str, mgf: &str) -> [u8; N] {
    let width = (8 * N).to_string();
    let encoded = vectors
        .lines()
        .map(str::split_whitespace)
        .find_map(|mut words| {
            if words.next()? == width && words.next()? == hash && words.next()? == mgf {
                words.next()
            } else {
                None
            }
        })
        .expect("RSA padding test vector");
    core::array::from_fn(|i| u8::from_str_radix(&encoded[2 * i..2 * i + 2], 16).unwrap())
}
