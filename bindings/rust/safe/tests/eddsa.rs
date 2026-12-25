// SPDX-License-Identifier: GPL-2.0-or-later
//! Ed25519 and Ed448 verification through the native provider, with the
//! RFC 8032 section 7 vectors.
#![cfg(all(
    tc_x509_native_provider,
    any(tc_capability = "ed25519", tc_capability = "ed448")
))]

use core::num::NonZeroU32;
use tiny_crypto_rust::{
    x509::{
        AlgorithmIdentifier, MessagePart, NativeVerifier, PublicKey, PublicKeyKind,
        SignatureBudget, SignedMessage,
    },
    Error,
};

fn hex(input: &str) -> Vec<u8> {
    if input == "-" {
        return Vec::new();
    }
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn rfc8032_signatures_verify_and_altered_messages_fail() {
    let vectors = include_str!("../../../../tests/vectors/eddsa/rfc8032.vectors");
    let mut verified = 0;
    let mut verifier = NativeVerifier::default();
    for line in vectors.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<_> = line.split(' ').collect();
        // The provider verifies with an empty context (RFC 8410 section 6).
        if fields.len() != 7 || fields[4] != "-" {
            continue;
        }
        let (oid, kind, bits): (&[u8], _, _) = match fields[0] {
            "ed25519" if cfg!(tc_capability = "ed25519") => {
                (b"\x2b\x65\x70", PublicKeyKind::Ed25519, 255)
            }
            "ed448" if cfg!(tc_capability = "ed448") => {
                (b"\x2b\x65\x71", PublicKeyKind::Ed448, 448)
            }
            _ => continue,
        };
        let algorithm = AlgorithmIdentifier {
            oid,
            parameters: None,
        };
        let (public_key, mut message, signature) = (hex(fields[1]), hex(fields[2]), hex(fields[3]));
        let key = PublicKey {
            algorithm,
            kind,
            encoded_key: &public_key,
            bits: NonZeroU32::new(bits),
        };
        for expected in [Ok(()), Err(Error::Invalid)] {
            let parts = [MessagePart::new(&message)];
            let signed = SignedMessage {
                parts: &parts,
                algorithm,
                signature: &signature,
            };
            let mut budget = SignatureBudget::new(1_000_000);
            assert_eq!(
                verifier.verify_message(&signed, &key, &mut budget),
                expected,
                "{}",
                fields[6]
            );
            message.push(0);
        }
        verified += 1;
    }
    assert!(verified > 0);
}
