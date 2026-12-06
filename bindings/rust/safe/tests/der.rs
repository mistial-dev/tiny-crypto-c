// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_der)]

use tiny_crypto_rust::{der, Error};

#[cfg(tc_capability = "der-integer")]
#[test]
fn signed_integer_preserves_its_sign_octet() {
    let bytes = [2, 2, 0xFF, 0x7F];
    let integer = der::integer(&bytes).unwrap();
    assert!(integer.is_negative());
    assert_eq!(integer.twos_complement(), &bytes[2..]);
    assert_eq!(integer.twos_complement().as_ptr(), bytes[2..].as_ptr());
    assert_eq!(der::integer(&[2, 2, 0xFF, 0x80]), Err(Error::Invalid));
    assert_eq!(der::integer(&[2, 1, 1, 0]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-positive-integer")]
#[test]
fn positive_integer_returns_unsigned_magnitude() {
    assert_eq!(der::positive_integer(&[2, 2, 0, 0xFF]), Ok(&[0xFF][..]));
    assert_eq!(der::positive_integer(&[2, 1, 0]), Err(Error::Invalid));
    assert_eq!(der::positive_integer(&[2, 1, 0xFF]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-integer-contents")]
#[test]
fn integer_contents_requires_a_minimal_signed_encoding() {
    assert_eq!(der::validate_integer_contents(&[0, 0x80]), Ok(()));
    assert_eq!(
        der::validate_integer_contents(&[0, 0x7F]),
        Err(Error::Invalid)
    );
    assert_eq!(der::validate_integer_contents(&[]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-uint32")]
#[test]
fn uint32_checks_complete_encoding_and_range() {
    assert_eq!(
        der::uint32(&[2, 5, 0, 0xFF, 0xFF, 0xFF, 0xFF]),
        Ok(u32::MAX)
    );
    assert_eq!(der::uint32(&[2, 5, 1, 0, 0, 0, 0]), Err(Error::Limit));
    assert_eq!(der::uint32(&[2, 2, 1]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-uint32-contents")]
#[test]
fn uint32_contents_checks_sign_and_range() {
    assert_eq!(der::uint32_contents(&[0, 0x80]), Ok(128));
    assert_eq!(der::uint32_contents(&[0x80]), Err(Error::Invalid));
    assert_eq!(der::uint32_contents(&[1, 0, 0, 0, 0]), Err(Error::Limit));
}

#[cfg(tc_capability = "der-bit-string")]
#[test]
fn bit_string_checks_the_unused_tail() {
    let bytes = [3, 2, 3, 0xA0];
    let bits = der::bit_string(&bytes).unwrap();
    assert_eq!((bits.bytes(), bits.unused_bits()), (&[0xA0][..], 3));
    assert_eq!(bits.bytes().as_ptr(), bytes[3..].as_ptr());
    assert_eq!(der::bit_string(&[3, 2, 3, 0xA1]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-oid")]
#[test]
fn oid_preserves_encoded_arcs() {
    assert_eq!(
        der::oid(&[6, 3, 0x2A, 0x86, 0x48]),
        Ok(&[0x2A, 0x86, 0x48][..])
    );
    assert_eq!(der::oid(&[6, 2, 0x2A, 0x80]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-oid-contents")]
#[test]
fn oid_contents_handles_large_arcs_and_rejects_leading_zeroes() {
    assert_eq!(
        der::validate_oid_contents(&[0x88, 0x80, 0x80, 0x80, 0x80, 0x01]),
        Ok(())
    );
    assert_eq!(
        der::validate_oid_contents(&[0x80, 0x01]),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "der-boolean")]
#[test]
fn boolean_requires_der_true() {
    assert_eq!(der::boolean(&[1, 1, 0]), Ok(false));
    assert_eq!(der::boolean(&[1, 1, 0xFF]), Ok(true));
    assert_eq!(der::boolean(&[1, 1, 1]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-null")]
#[test]
fn null_requires_empty_contents() {
    assert_eq!(der::null(&[5, 0]), Ok(()));
    assert_eq!(der::null(&[5, 1, 0]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-sequence")]
#[test]
fn sequence_requires_the_constructed_tag() {
    assert_eq!(der::sequence(&[0x30, 2, 5, 0]), Ok(&[5, 0][..]));
    assert_eq!(der::sequence(&[0x10, 2, 5, 0]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-set")]
#[test]
fn set_returns_members_without_interpreting_their_schema() {
    assert_eq!(der::set(&[0x31, 2, 5, 0]), Ok(&[5, 0][..]));
    assert_eq!(der::set(&[0x30, 2, 5, 0]), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-algorithm-identifier")]
#[test]
fn algorithm_distinguishes_absent_parameters_from_null() {
    let absent = der::algorithm_identifier(&[0x30, 3, 6, 1, 0x2A]).unwrap();
    assert_eq!(absent.parameters, None);
    let with_null = der::algorithm_identifier(&[0x30, 5, 6, 1, 0x2A, 5, 0]).unwrap();
    assert_eq!(with_null.oid, &[0x2A]);
    assert_eq!(with_null.parameters, Some(&[5, 0][..]));
    assert_eq!(
        der::algorithm_identifier(&[0x30, 7, 6, 1, 0x2A, 5, 0, 5, 0]),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "der-subject-public-key")]
#[test]
fn spki_requires_a_byte_aligned_payload() {
    let input = [0x30, 9, 0x30, 3, 6, 1, 0x2A, 3, 2, 0, 0xAA];
    let key = der::subject_public_key(&input).unwrap();
    assert_eq!(key.algorithm.oid, &[0x2A]);
    assert_eq!(key.key, &[0xAA]);
    let mut unaligned = input;
    unaligned[9] = 1;
    assert_eq!(der::subject_public_key(&unaligned), Err(Error::Invalid));
}

#[cfg(tc_capability = "der-private-key-info")]
#[test]
fn pkcs8_checks_version_and_preserves_the_value() {
    let mut bytes = [0x30, 11, 2, 1, 0, 0x30, 3, 6, 1, 0x2A, 4, 1, 0xAA];
    let key = der::private_key_info(&bytes).unwrap();
    assert_eq!(key.key, &[0xAA]);
    assert_eq!(key.attributes, None);
    assert!(key.public_key.is_none());
    bytes[4] = 1;
    assert_eq!(der::private_key_info(&bytes).err(), Some(Error::Invalid));
    bytes[4] = 2;
    assert_eq!(
        der::private_key_info(&bytes).err(),
        Some(Error::Unsupported)
    );
}

#[cfg(tc_capability = "der-rsa-public")]
#[test]
fn pkcs1_public_key_preserves_both_magnitudes() {
    let key = der::rsa_public_key(&[0x30, 7, 2, 2, 0, 0x91, 2, 1, 3]).unwrap();
    assert_eq!((key.modulus, key.exponent), (&[0x91][..], &[3][..]));
    assert_eq!(
        der::rsa_public_key(&[0x30, 6, 2, 1, 0, 2, 1, 3]),
        Err(Error::Invalid)
    );
}

// This small RSA key is for exercising the DER format and policy only.
#[cfg(any(
    tc_capability = "der-rsa-private",
    tc_capability = "der-rsa-key-read",
    tc_capability = "der-rsa-key-signature-check"
))]
const PKCS1: [u8; 29] = [
    0x30, 27, 2, 1, 0, 2, 1, 55, 2, 1, 3, 2, 1, 27, 2, 1, 5, 2, 1, 11, 2, 1, 3, 2, 1, 7, 2, 1, 1,
];

#[cfg(tc_capability = "der-rsa-private")]
#[test]
fn pkcs1_private_key_checks_version_and_fields() {
    let key = der::rsa_private_key(&PKCS1).unwrap();
    assert_eq!(key.modulus, &[55]);
    assert_eq!(key.prime2, &[11]);
    assert_eq!(key.coefficient, &[1]);
    let mut multi = PKCS1;
    multi[4] = 1;
    assert_eq!(der::rsa_private_key(&multi).err(), Some(Error::Unsupported));
}

#[cfg(tc_capability = "der-ecdsa-signature")]
#[test]
fn ecdsa_pair_requires_positive_components() {
    let pair = der::ecdsa_signature(&[0x30, 7, 2, 2, 0, 0xFF, 2, 1, 2]).unwrap();
    assert_eq!((pair.r, pair.s), (&[0xFF][..], &[2][..]));
    assert_eq!(
        der::ecdsa_signature(&[0x30, 6, 2, 1, 0xFF, 2, 1, 2]),
        Err(Error::Invalid)
    );
}

#[cfg(any(
    tc_capability = "der-rsa-key-read",
    tc_capability = "der-rsa-key-signature-check"
))]
fn rsa_pkcs8(pss: bool) -> [u8; 51] {
    let mut output = [0; 51];
    let header = [
        0x30,
        49,
        2,
        1,
        0,
        0x30,
        13,
        6,
        9,
        0x2A,
        0x86,
        0x48,
        0x86,
        0xF7,
        0x0D,
        1,
        1,
        if pss { 10 } else { 1 },
        if pss { 0x30 } else { 5 },
        0,
        4,
        29,
    ];
    output[..header.len()].copy_from_slice(&header);
    output[header.len()..].copy_from_slice(&PKCS1);
    output
}

#[cfg(tc_capability = "der-rsa-key-read")]
#[test]
fn rsa_pkcs8_import_preserves_components_and_algorithm() {
    let input = rsa_pkcs8(false);
    let key = der::rsa_private_key_info(&input).unwrap();
    assert_eq!(key.algorithm, der::RsaKeyAlgorithm::RsaEncryption);
    assert_eq!(key.components.modulus, &[55]);
    assert_eq!(key.container.key, &PKCS1);
    let input = rsa_pkcs8(true);
    assert_eq!(
        der::rsa_private_key_info(&input).unwrap().algorithm,
        der::RsaKeyAlgorithm::RsassaPss
    );
    assert_eq!(
        der::rsa_private_key_info(&input[..50]).err(),
        Some(Error::Invalid)
    );
}

#[cfg(tc_capability = "der-rsa-key-signature-check")]
#[test]
fn rsa_signature_policy_enforces_pss_digest_and_minimum_salt() {
    use der::{RsaSignature, SignatureHash};
    let restricted = rsa_pkcs8(true);
    let regular = rsa_pkcs8(false);
    let pss = |hash, salt_len| RsaSignature::Pss {
        hash,
        mgf1_hash: SignatureHash::Sha1,
        salt_len,
    };
    assert_eq!(
        der::check_rsa_signature(&regular, RsaSignature::Pkcs1v15),
        Ok(())
    );
    assert_eq!(
        der::check_rsa_signature(&restricted, RsaSignature::Pkcs1v15),
        Err(Error::Invalid)
    );
    assert_eq!(
        der::check_rsa_signature(&restricted, pss(SignatureHash::Sha1, 20)),
        Ok(())
    );
    assert_eq!(
        der::check_rsa_signature(&restricted, pss(SignatureHash::Sha1, 19)),
        Err(Error::Invalid)
    );
    assert_eq!(
        der::check_rsa_signature(&restricted, pss(SignatureHash::Sha256, 20)),
        Err(Error::Invalid)
    );
}
