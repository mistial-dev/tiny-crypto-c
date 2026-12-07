// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "x509-ocsp-request")]

use std::{env, fs, path::PathBuf};
use tiny_crypto_rust::{
    x509::ocsp::{CertId, IssuerHashes, Request},
    Error,
};

const CERT_ID: CertId<'_> = CertId {
    issuer: IssuerHashes::Sha1 {
        name: &[0x11; 20],
        key: &[0x22; 20],
    },
    serial: &[0, 0x80],
};

#[test]
fn writes_complete_request_and_preserves_unused_output() {
    let request = Request {
        cert_id: CERT_ID,
        nonce: &[],
    };
    let expected = [
        b"\x30\x43\x30\x41\x30\x3f\x30\x3d\x30\x3b\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14".as_slice(),
        &[0x11; 20],
        b"\x04\x14",
        &[0x22; 20],
        b"\x02\x02\x00\x80",
    ]
    .concat();
    let mut output = [0xa5; 128];
    let expected_len = request.encoded_size().unwrap();
    assert_eq!(expected_len, expected.len());
    assert_eq!(request.encode(&mut []), Err(Error::Limit));
    assert_eq!(
        request.encode(&mut output[..expected_len - 1]),
        Err(Error::Limit)
    );
    assert_eq!(output, [0xa5; 128]);
    assert_eq!(request.encode(&mut output).unwrap(), expected);
    assert!(output[expected_len..].iter().all(|&byte| byte == 0xa5));
}

#[test]
fn encodes_nonce_and_rejects_invalid_serial_or_nonce() {
    for nonce in [&[0xcc; 32][..], &[0xdd; 128][..]] {
        let request = Request {
            cert_id: CERT_ID,
            nonce,
        };
        let mut output = [0; 256];
        let der = request.encode(&mut output).unwrap();
        assert_eq!(der.len(), request.encoded_size().unwrap());
        let nonce_extension = if nonce.len() == 32 {
            b"\xa2\x33\x30\x31\x30\x2f\x06\x09\x2b\x06\x01\x05\x05\x07\x30\x01\x02\x04\x22\x04\x20"
                .as_slice()
        } else {
            b"\xa2\x81\x97\x30\x81\x94\x30\x81\x91\x06\x09\x2b\x06\x01\x05\x05\x07\x30\x01\x02\x04\x81\x83\x04\x81\x80"
        };
        // The nonce extension follows the cert ID, including its serial.
        let nonce_offset = der.len() - nonce.len();
        assert_eq!(&der[nonce_offset..], nonce);
        assert_eq!(
            &der[nonce_offset - nonce_extension.len()..nonce_offset],
            nonce_extension
        );
    }

    let mut output = [0xa5; 256];
    for nonce in [&[0xaa; 31][..], &[0xbb; 129][..]] {
        let request = Request {
            cert_id: CERT_ID,
            nonce,
        };
        assert_eq!(request.encoded_size(), Err(Error::Argument));
        assert_eq!(request.encode(&mut output), Err(Error::Argument));
    }
    for serial in [&[][..], &[0], &[0x80], &[0, 0x7f]] {
        let request = Request {
            cert_id: CertId { serial, ..CERT_ID },
            nonce: &[],
        };
        assert_eq!(request.encoded_size(), Err(Error::Invalid));
        assert_eq!(request.encode(&mut output), Err(Error::Invalid));
    }
    assert_eq!(output, [0xa5; 256]);
}

#[test]
#[ignore = "requires the repository's OCSP vectors"]
fn matches_both_sd33_request_fixtures() {
    let root = PathBuf::from(env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"));
    let fixtures = root.join("x509/ocsp/sd33");
    let sha1 = fs::read(fixtures.join("card01_request_sha1.der")).unwrap();
    let sha256 = fs::read(fixtures.join("card01_request_sha256.der")).unwrap();
    let sha1 = (
        IssuerHashes::Sha1 {
            name: sha1[23..43].try_into().unwrap(),
            key: sha1[45..65].try_into().unwrap(),
        },
        sha1.as_slice(),
    );
    let sha256 = (
        IssuerHashes::Sha256 {
            name: sha256[27..59].try_into().unwrap(),
            key: sha256[61..93].try_into().unwrap(),
        },
        sha256.as_slice(),
    );
    for (issuer, expected) in [sha1, sha256] {
        let request = Request {
            cert_id: CertId {
                issuer,
                serial: &[0, 0xc9],
            },
            nonce: &[],
        };
        let mut output = [0; 128];
        assert_eq!(request.encoded_size().unwrap(), expected.len());
        assert_eq!(request.encode(&mut output).unwrap(), expected);
    }
}
