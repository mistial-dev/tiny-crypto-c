// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_lds)]

use tiny_crypto_rust::{
    lds::{self, Frames, Limits, WorkBudget},
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 512,
    max_value: 512,
    max_elements: 32,
    max_depth: 8,
};
const WORK: usize = 100_000;
#[cfg(any(
    tc_capability = "lds-read",
    tc_capability = "lds-read-content",
    tc_capability = "lds-hash-find",
    tc_capability = "lds-hash-check-sha256"
))]
const SHA256: &[u8] = &[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];

fn field(tag: u8, value: &[u8]) -> Vec<u8> {
    let count = u8::try_from(value.len()).unwrap();
    let mut encoded = vec![tag];
    if count >= 128 {
        encoded.push(0x81);
    }
    encoded.push(count);
    encoded.extend_from_slice(value);
    encoded
}

fn security_object(oid: &[u8], digest: &[u8], version: u8, second_group: u8) -> Vec<u8> {
    let mut body = vec![2, 1, version];
    body.extend(field(0x30, oid));
    let mut groups = Vec::new();
    for group in [1, second_group] {
        let mut entry = vec![2, 1, group];
        entry.extend(field(4, digest));
        groups.extend(field(0x30, &entry));
    }
    body.extend(field(0x30, &groups));
    if version == 1 {
        body.extend(field(
            0x30,
            &[
                0x13, 4, b'0', b'1', b'0', b'8', 0x13, 6, b'0', b'4', b'0', b'0', b'0', b'0',
            ],
        ));
    }
    field(0x30, &body)
}

#[cfg(tc_capability = "lds-read")]
#[test]
fn der_object_borrows_fields_and_rejects_duplicate_groups() {
    let encoded = security_object(SHA256, &[1; 32], 1, 16);
    let mut scratch = Frames::<8>::new();
    let mut work = WorkBudget::new(WORK);
    let parsed = lds::SecurityObject::read_der(&encoded, LIMITS, &mut scratch, &mut work).unwrap();
    assert_eq!(parsed.encoded().as_ptr(), encoded.as_ptr());
    assert_eq!(
        parsed.digest_algorithm(),
        tiny_crypto_rust::DigestAlgorithm::Sha256
    );
    assert_eq!(
        parsed
            .groups()
            .map(lds::GroupNumber::get)
            .collect::<Vec<_>>(),
        [1, 16]
    );
    assert_eq!(
        parsed.version(),
        lds::Version::V1 {
            lds: "0108",
            unicode: "040000"
        }
    );
    assert!(work.remaining() < WORK);
    let duplicate = security_object(SHA256, &[1; 32], 0, 1);
    assert_eq!(
        lds::SecurityObject::read_der(&duplicate, LIMITS, &mut scratch, &mut work).err(),
        Some(Error::Invalid)
    );
    assert_eq!(
        lds::SecurityObject::read_der(&encoded, LIMITS, &mut scratch, &mut WorkBudget::new(0))
            .err(),
        Some(Error::Limit)
    );
}

#[cfg(tc_capability = "lds-read-content")]
#[test]
fn octet_reader_borrows_single_chunks_and_coalesces_fragmented_ber() {
    let encoded = security_object(SHA256, &[0; 32], 0, 16);
    let primitive = field(4, &encoded);
    let mut frames = Frames::<8>::new();
    let mut work = WorkBudget::new(WORK);
    let parsed =
        lds::SecurityObject::read_content(&primitive, &mut [], LIMITS, &mut frames, &mut work)
            .unwrap();
    assert_eq!(parsed.version(), lds::Version::V0);
    assert_eq!(parsed.encoded().as_ptr(), primitive[2..].as_ptr());
    let mut fragmented = vec![0x24, 0x80];
    fragmented.extend(field(4, &encoded[..12]));
    fragmented.extend(field(4, &encoded[12..]));
    fragmented.extend([0, 0]);
    assert_eq!(
        lds::SecurityObject::read_content(&fragmented, &mut [], LIMITS, &mut frames, &mut work)
            .err(),
        Some(Error::Limit)
    );
    let mut scratch = vec![0; fragmented.len()];
    let start = scratch.as_ptr();
    let parsed = lds::SecurityObject::read_content(
        &fragmented,
        &mut scratch,
        LIMITS,
        &mut frames,
        &mut work,
    )
    .unwrap();
    assert_eq!(parsed.encoded(), encoded);
    assert_eq!(parsed.encoded().as_ptr(), start);
}

#[cfg(tc_capability = "lds-hash-find")]
#[test]
fn digest_lookup_returns_a_borrowed_digest_or_absence() {
    let input = security_object(SHA256, &[0xA5; 32], 0, 16);
    let mut frames = Frames::<8>::new();
    let mut work = WorkBudget::new(WORK);
    let find = |group, frames: &mut _, work: &mut _| {
        lds::find_group_hash(
            &input,
            lds::GroupNumber::new(group).unwrap(),
            LIMITS,
            frames,
            work,
        )
    };
    assert_eq!(find(16, &mut frames, &mut work), Ok(Some(&[0xA5; 32][..])));
    assert_eq!(find(15, &mut frames, &mut work), Ok(None));
    assert_eq!(
        find(16, &mut frames, &mut WorkBudget::new(0)),
        Err(Error::Limit)
    );
    assert!(lds::GroupNumber::new(0).is_none());
    assert!(lds::GroupNumber::new(17).is_none());
}

#[cfg(tc_lds_hash_check)]
fn openssl_digest_case(oid: &[u8], hex: &str) {
    let digest: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&hex[start..start + 2], 16).unwrap())
        .collect();
    let input = security_object(oid, &digest, 0, 16);
    let mut frames = Frames::<8>::new();
    let mut work = WorkBudget::new(WORK);
    let mut check = |object: &[u8], group, parts: &[lds::DataPart<'_>]| {
        lds::check_group_hash(
            object,
            lds::GroupNumber::new(group).unwrap(),
            parts,
            LIMITS,
            &mut frames,
            &mut work,
        )
    };
    let parts = |last| [lds::DataPart::new(b"a"), lds::DataPart::new(last)];
    assert_eq!(
        check(&input, 16, &parts(b"bc")),
        Ok(Some(tiny_crypto_rust::Verdict::Pass))
    );
    assert_eq!(
        check(&input, 1, &parts(b"bd")),
        Ok(Some(tiny_crypto_rust::Verdict::Fail))
    );
    assert_eq!(check(&input, 2, &parts(b"bc")), Ok(None));
    let group = lds::GroupNumber::new(1).unwrap();
    assert_eq!(
        lds::check_group_hash(
            &input,
            group,
            &parts(b"bc"),
            LIMITS,
            &mut frames,
            &mut WorkBudget::new(0)
        ),
        Err(Error::Limit)
    );
}

#[cfg(tc_capability = "lds-hash-check-sha1")]
#[test]
fn check_sha1() {
    openssl_digest_case(
        &[6, 5, 0x2B, 0x0E, 3, 2, 0x1A],
        "a9993e364706816aba3e25717850c26c9cd0d89d",
    );
}

#[cfg(tc_capability = "lds-hash-check-sha224")]
#[test]
fn check_sha224() {
    openssl_digest_case(
        &[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 4],
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    );
}

#[cfg(tc_capability = "lds-hash-check-sha256")]
#[test]
fn check_sha256() {
    openssl_digest_case(
        SHA256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
}

#[cfg(tc_capability = "lds-hash-check-sha384")]
#[test]
fn check_sha384() {
    openssl_digest_case(&[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2],
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
}

#[cfg(tc_capability = "lds-hash-check-sha512")]
#[test]
fn check_sha512() {
    openssl_digest_case(&[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3],
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
}

#[cfg(all(
    tc_capability = "lds-hash-check-sha256",
    tc_capability = "sha384",
    not(tc_capability = "lds-hash-check-sha384")
))]
#[test]
fn sha384_provider_alone_does_not_enable_sha384_group_checks() {
    let sha384 = [6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2];
    let input = security_object(&sha384, &[1; 48], 0, 16);
    let group = lds::GroupNumber::new(1).unwrap();
    assert_eq!(
        lds::check_group_hash(
            &input,
            group,
            &[],
            LIMITS,
            &mut Frames::<8>::new(),
            &mut WorkBudget::new(WORK)
        ),
        Err(Error::Unsupported)
    );
}
