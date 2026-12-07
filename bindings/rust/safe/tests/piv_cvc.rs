// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "piv-cvc-read")]

use tiny_crypto_rust::{
    piv::cvc::{Certificate, Curve, Signature, Subject},
    Error,
};

#[test]
fn rejects_incomplete_and_unrecognized_encodings() {
    for malformed in [&[0x7f, 0x21, 5, 0x5f, 0x29][..], &[0x7f, 0x21, 0]] {
        assert_eq!(Certificate::read(malformed), Err(Error::Invalid));
    }
    let unknown_profile = [0x7f, 0x21, 4, 0x5f, 0x29, 1, 0x81];
    assert_eq!(Certificate::read(&unknown_profile), Err(Error::Unsupported));
}

#[test]
#[ignore = "requires the checked-out PIV corpus"]
fn reads_card_and_intermediate_captures() {
    use std::{env, fs, path::PathBuf};

    let root = PathBuf::from(env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"));
    for number in 1..=9 {
        let base = root.join(format!("piv/cvc/sd33_card{number:02}_sm_cvc_7f21"));
        let input = fs::read(base.with_extension("bin")).unwrap();
        let metadata: serde_json::Value =
            serde_json::from_slice(&fs::read(base.with_extension("json")).unwrap()).unwrap();
        let certificate = Certificate::read(&input).unwrap();
        assert_eq!(hex(certificate.issuer), metadata["iin"]);
        assert_eq!(hex(certificate.public_key), metadata["public_key_raw_hex"]);
        let Subject::Card(uuid) = certificate.subject else {
            panic!("card {number}: expected a card UUID");
        };
        assert_eq!(hex(uuid), metadata["guid"]);
        let width = match certificate.curve {
            Curve::P256 => 32,
            Curve::P384 => 48,
        };
        assert_eq!(certificate.public_key.len(), 2 * width + 1);
        let Signature::Ecdsa { der, r, s } = certificate.signature else {
            panic!("card {number}: expected an ECDSA signature");
        };
        assert!(r.len() <= width && s.len() <= width);
        assert!(der.starts_with(&[0x30]));
        assert!(certificate.signed_data.starts_with(&[0x5f, 0x29]));

        assert_eq!(
            Certificate::read(&input[..input.len() - 1]),
            Err(Error::Invalid)
        );
    }

    let input =
        fs::read(root.join("piv/vci_trust_anchors/card-3-intermediate/intermediate-cvc-7f21.bin"))
            .unwrap();
    let certificate = Certificate::read(&input).unwrap();
    assert!(matches!(certificate.subject, Subject::Intermediate(_)));
    let Signature::RsaSha256(signature) = certificate.signature else {
        panic!("expected a PKCS #1 signature");
    };
    assert_eq!(signature.len(), 256);
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02X}").unwrap();
    }
    text
}
