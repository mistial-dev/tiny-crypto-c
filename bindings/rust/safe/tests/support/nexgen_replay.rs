// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_rust::{
    piv::{Transport, TransportError},
    Entropy, EntropyError,
};

pub fn hex(encoded: &str) -> Vec<u8> {
    encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub struct Replay(pub std::vec::IntoIter<(Vec<u8>, Vec<u8>)>);
impl Transport for Replay {
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        let (expected, answer) = self.0.next().expect("unexpected APDU");
        assert_eq!(command, expected);
        response[..answer.len()].copy_from_slice(&answer);
        Ok(answer.len())
    }
}

pub struct FixtureEntropy<'a>(pub std::slice::Iter<'a, Vec<u8>>);

impl Entropy for FixtureEntropy<'_> {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        bytes.copy_from_slice(self.0.next().expect("unexpected entropy draw"));
        Ok(())
    }
}
