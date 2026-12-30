// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_cms_signers)]

use tiny_crypto_rust::{
    cms::{read_signer_info, EnvelopeEncoding, SignerIdentifier, Signers},
    tlv::{Frames, Limits},
    Error,
};

#[path = "support/c_byte_fixture.rs"]
mod c_byte_fixture;

const LIMITS: Limits = Limits {
    max_input: 128,
    max_value: 128,
    max_elements: 64,
    max_depth: 12,
};
const WORK: usize = 4096;

// Match the identifier and unknown attribute examples from tests/cms/signer.c.
const KEY_ID: &[u8] = b"\x80\x01\xaa";
const ALGORITHM: &[u8] = b"\x30\x04\x06\x02\x2a\x03";
const SIGNED_ATTRIBUTES: &[u8] = b"\xa0\x0b\x30\x09\x06\x02\x2a\x03\x31\x03\x04\x01\xcc";
const ISSUER: &[u8] = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";

#[cfg(tc_capability = "cms-signers-der")]
const PROFILE: EnvelopeEncoding = EnvelopeEncoding::Der;
#[cfg(not(tc_capability = "cms-signers-der"))]
const PROFILE: EnvelopeEncoding = EnvelopeEncoding::Ber;

fn wrap(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let length = contents.iter().map(|value| value.len()).sum::<usize>();
    let mut bytes = vec![tag, u8::try_from(length).unwrap()];
    for item in contents {
        bytes.extend_from_slice(item);
    }
    bytes
}

fn key_identifier_signer(ski: &[u8], signature: &[u8]) -> Vec<u8> {
    wrap(
        0x30,
        &[
            &[2, 1, 3],
            ski,
            ALGORITHM,
            SIGNED_ATTRIBUTES,
            ALGORITHM,
            signature,
        ],
    )
}

#[test]
fn reads_signer_identifier_and_borrows_attributes() {
    let signature = [4, 1, 0xbb];
    let encoded = key_identifier_signer(KEY_ID, &signature);
    let mut frames = Frames::<12>::new();
    let mut work = tiny_crypto_rust::WorkBudget::new(WORK);
    let signer = read_signer_info(&encoded, PROFILE, LIMITS, &mut frames, &mut work).unwrap();
    assert_eq!(
        signer.identifier,
        SignerIdentifier::SubjectKeyIdentifier(KEY_ID)
    );
    assert_eq!(signer.signature, signature);
    assert_eq!(
        signer.signature.as_ptr(),
        encoded[encoded.len() - 3..].as_ptr()
    );
    let attributes = signer.signed_attributes.unwrap();
    assert_eq!(attributes, SIGNED_ATTRIBUTES);
    assert_eq!(attributes.as_ptr(), encoded[14..].as_ptr());
    assert_eq!(signer.unsigned_attributes, None);
    assert_eq!(signer.digest_algorithm.oid, &[0x2a, 3]);
    assert_eq!(signer.signature_algorithm.parameters, None);

    let identifier = wrap(0x30, &[ISSUER, &[2, 2, 0, 0x80]]);
    let encoded = wrap(
        0x30,
        &[&[2, 1, 1], &identifier, ALGORITHM, ALGORITHM, &signature],
    );
    let mut work = tiny_crypto_rust::WorkBudget::new(WORK);
    let signer = read_signer_info(&encoded, PROFILE, LIMITS, &mut frames, &mut work).unwrap();
    assert_eq!(
        signer.identifier,
        SignerIdentifier::IssuerAndSerial {
            issuer: ISSUER,
            serial: &[0, 0x80],
            serial_negative: false,
        }
    );
}

#[test]
#[ignore = "requires the checked-out native CMS fixture"]
fn enumerates_the_signer_from_the_native_signed_data_fixture() {
    let encoded = c_byte_fixture::read_bytes("cms/signed_data_issuer.inc").unwrap();
    let set = &encoded[48..];
    let mut frames = Frames::<12>::new();
    let mut work = tiny_crypto_rust::WorkBudget::new(WORK);
    let mut signers = Signers::new(set, PROFILE, LIMITS, &mut frames, &mut work).unwrap();
    let signer = signers.next(&mut frames, &mut work).unwrap().unwrap();
    assert_eq!(signer.encoded, &set[2..]);
    assert_eq!(signer.signature, &[4, 1, 0x78]);
    assert_eq!(
        signer.identifier,
        SignerIdentifier::IssuerAndSerial {
            issuer: &encoded[57..81],
            serial: &[1],
            serial_negative: false,
        }
    );
    assert_eq!(signers.next(&mut frames, &mut work), Ok(None));
}

#[test]
fn collection_borrows_stable_records_and_retries_after_work_limit() {
    let a = key_identifier_signer(KEY_ID, &[4, 1, 0xbb]);
    let b = key_identifier_signer(KEY_ID, &[4, 1, 0xcc]);
    let encoded = wrap(0x31, &[&a, &b]);
    let mut frames = Frames::<12>::new();
    let mut work = tiny_crypto_rust::WorkBudget::new(WORK);
    let mut signers = Signers::new(&encoded, PROFILE, LIMITS, &mut frames, &mut work).unwrap();
    assert_eq!(
        signers.next(&mut frames, &mut tiny_crypto_rust::WorkBudget::new(0)),
        Err(Error::Limit)
    );
    let first = signers.next(&mut frames, &mut work).unwrap().unwrap();
    let second = signers.next(&mut frames, &mut work).unwrap().unwrap();
    assert_eq!(
        signers.next(&mut frames, &mut tiny_crypto_rust::WorkBudget::new(0)),
        Ok(None)
    );
    assert_eq!(first.encoded, a);
    assert_eq!(first.encoded.as_ptr(), encoded[2..].as_ptr());
    assert_eq!(second.encoded, b);
    assert_eq!(first.signed_attributes, second.signed_attributes);

    let mut work = tiny_crypto_rust::WorkBudget::new(WORK);
    let mut empty = Signers::new(&[0x31, 0], PROFILE, LIMITS, &mut frames, &mut work).unwrap();
    assert_eq!(
        empty.next(&mut frames, &mut tiny_crypto_rust::WorkBudget::new(0)),
        Ok(None)
    );

    let mut invalid = a;
    invalid[4] = 1;
    let malformed = wrap(0x31, &[&invalid]);
    let mut work = tiny_crypto_rust::WorkBudget::new(WORK);
    let mut cursor = Signers::new(&malformed, PROFILE, LIMITS, &mut frames, &mut work).unwrap();
    for _ in 0..2 {
        assert_eq!(cursor.next(&mut frames, &mut work), Err(Error::Invalid));
    }
}

#[test]
fn constructed_octets_and_indefinite_collection_follow_the_profile() {
    let ski = [0xa0, 0x80, 4, 1, 0xaa, 0, 0];
    let signature = [0x24, 0x80, 4, 1, 0xbb, 4, 1, 0xcc, 0, 0];
    let encoded = key_identifier_signer(&ski, &signature);
    let mut frames = Frames::<12>::new();
    #[cfg(tc_capability = "cms-signers-der")]
    {
        let mut work = tiny_crypto_rust::WorkBudget::new(WORK);
        assert!(read_signer_info(
            &encoded,
            EnvelopeEncoding::Der,
            LIMITS,
            &mut frames,
            &mut work
        )
        .is_err());
    }
    #[cfg(tc_capability = "cms-signers-ber")]
    {
        let set = [&[0x31, 0x80][..], encoded.as_slice(), &[0, 0]].concat();
        let mut work = tiny_crypto_rust::WorkBudget::new(WORK);
        let mut signers =
            Signers::new(&set, EnvelopeEncoding::Ber, LIMITS, &mut frames, &mut work).unwrap();
        let signer = signers.next(&mut frames, &mut work).unwrap().unwrap();
        assert_eq!(
            signer.identifier,
            SignerIdentifier::SubjectKeyIdentifier(&ski)
        );
        assert_eq!(signer.signature, signature);
        assert_eq!(signer.signed_attributes, Some(SIGNED_ATTRIBUTES));
        assert_eq!(
            signers.next(&mut frames, &mut tiny_crypto_rust::WorkBudget::new(0)),
            Ok(None)
        );
    }
}
