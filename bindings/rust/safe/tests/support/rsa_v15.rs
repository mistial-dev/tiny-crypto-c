// SPDX-License-Identifier: GPL-2.0-or-later
pub fn vector<const N: usize, const H: usize>(
    bits: &str,
    hash: &str,
) -> ([u8; N], Vec<u8>, [u8; H], [u8; N]) {
    fn decode(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    let mut fields = include_str!("../rsa_v15_verify.vectors")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::split_whitespace)
        .find(|fields| {
            let mut prefix = fields.clone();
            prefix.next() == Some(bits) && prefix.next() == Some(hash)
        })
        .unwrap()
        .skip(2);
    let mut read = || decode(fields.next().unwrap());
    (
        read().try_into().unwrap(),
        read(),
        read().try_into().unwrap(),
        read().try_into().unwrap(),
    )
}
