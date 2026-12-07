// SPDX-License-Identifier: GPL-2.0-or-later

pub fn decode(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub fn components(bits: &str) -> impl Iterator<Item = Vec<u8>> + '_ {
    include_str!("../rsa_key_inspection.vectors")
        .lines()
        .find_map(|line| line.strip_prefix(bits)?.strip_prefix(' '))
        .unwrap()
        .split_whitespace()
        .map(decode)
}
