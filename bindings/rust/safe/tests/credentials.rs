// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_aamva, tc_fascn, tc_twic_uuid, tc_twic_tpk, tc_twic_crypto))]

use tiny_crypto_rust::{credentials, Error};

#[cfg(tc_capability = "aamva-subfile")]
#[test]
fn aamva_directory_borrows_the_requested_subfile() {
    let payload = b"@\n\x1e\rANSI 999999100002ID00410003ZT00440007ID\rZT\nZTA\r";
    let find = credentials::aamva::find_subfile;
    let zt = find(payload, b"ZT").unwrap().unwrap();
    assert_eq!(zt, b"ZT\nZTA\r");
    assert_eq!(zt.as_ptr(), payload[44..].as_ptr());
    assert_eq!(find(payload, b"DL"), Ok(None));
    assert_eq!(find(&payload[..50], b"ZT"), Err(Error::Invalid));
}

#[cfg(tc_capability = "aamva-field")]
#[test]
fn aamva_distinguishes_empty_from_absent_and_repeated_fields() {
    use credentials::aamva::find_field;
    let file = b"ZT\nZTA012345\nZTB\r";
    assert_eq!(find_field(file, b"ZTA"), Ok(Some("012345")));
    assert_eq!(find_field(file, b"ZTB"), Ok(Some("")));
    assert_eq!(find_field(file, b"ZTC"), Ok(None));
    assert_eq!(find_field(b"ZT\nZTA1\nZTA2\r", b"ZTA"), Err(Error::Invalid));
}

// PACS TIG v2.3, Figures 8–10.
#[cfg(any(tc_capability = "fascn-read", tc_capability = "fascn-write"))]
const FASCN_BYTES: [u8; 25] = [
    0xd0, 0x43, 0x94, 0x58, 0x21, 0x0c, 0x2c, 0x19, 0xa0, 0x84, 0x6d, 0x83, 0x68, 0x5a, 0x10, 0x82,
    0x10, 0x8c, 0xe7, 0x39, 0x84, 0x10, 0x8c, 0xa3, 0xfc,
];

#[cfg(any(tc_capability = "fascn-read", tc_capability = "fascn-write"))]
const FASCN: credentials::fascn::Fascn = credentials::fascn::Fascn {
    agency: 32,
    system: 1,
    credential: 92446,
    series: 0,
    issue: 1,
    person: 1_112_223_333,
    category: 1,
    organization: 1223,
    association: 2,
};

#[cfg(tc_capability = "fascn-read")]
#[test]
fn fascn_validates_parity() {
    use credentials::fascn::Fascn;
    assert_eq!(Fascn::decode(&FASCN_BYTES), Ok(FASCN));
    let mut corrupt = FASCN_BYTES;
    corrupt[7] ^= 0x01;
    assert_eq!(Fascn::decode(&corrupt), Err(Error::Invalid));
    assert_eq!(Fascn::decode(&corrupt[..24]), Err(Error::Invalid));
}

#[cfg(tc_capability = "fascn-write")]
#[test]
fn fascn_encodes_fixed_widths_and_rejects_overflow() {
    use credentials::fascn::Fascn;
    assert_eq!(FASCN.encode(), Ok(FASCN_BYTES));
    assert_eq!(
        (Fascn {
            agency: 10_000,
            ..FASCN
        })
        .encode(),
        Err(Error::Argument)
    );
}

// TWIC Part 2 v5, Appendix D, for 7099-1055-048796.
#[cfg(tc_twic_uuid)]
const NEXGEN: [u8; 16] = [
    0x91, 0xbe, 0x20, 0x94, 0xf6, 0xdc, 0x53, 0x49, 0x80, 0, 0x40, 0x90, 0xe4, 0x9e, 0x50, 0x5c,
];

#[cfg(tc_capability = "twic-uuid-read")]
#[test]
fn nexgen_uuid_validates_the_fixed_namespace() {
    use credentials::twic::NexgenUuid;
    assert_eq!(
        NexgenUuid::decode(&NEXGEN).unwrap().number(),
        70_991_055_048_796
    );
    let mut corrupt = NEXGEN;
    corrupt[7] ^= 0x01;
    assert_eq!(NexgenUuid::decode(&corrupt), Err(Error::Invalid));
}

#[cfg(tc_capability = "twic-uuid-write")]
#[test]
fn nexgen_uuid_encodes_the_decimal_number() {
    use credentials::twic::NexgenUuid;
    assert_eq!(NexgenUuid::encode(70_991_055_048_796), Ok(NEXGEN));
    assert_eq!(
        NexgenUuid::encode(100_000_000_000_000),
        Err(Error::Argument)
    );
}

#[cfg(tc_capability = "twic-uuid-match")]
#[test]
fn nexgen_uuid_compares_three_fascn_fields() {
    use credentials::{fascn::Fascn, twic::NexgenUuid};
    let mut fascn = Fascn {
        agency: 7099,
        system: 1055,
        credential: 48796,
        person: 0,
        organization: 0,
        series: 0,
        issue: 0,
        category: 0,
        association: 0,
    };
    assert_eq!(
        NexgenUuid::matches_fascn(&NEXGEN, &fascn),
        Ok(tiny_crypto_rust::Verdict::Pass)
    );
    fascn.credential = 48795;
    assert_eq!(
        NexgenUuid::matches_fascn(&NEXGEN, &fascn),
        Ok(tiny_crypto_rust::Verdict::Fail)
    );
    fascn.agency = 10_000;
    assert_eq!(
        NexgenUuid::matches_fascn(&NEXGEN, &fascn),
        Err(Error::Invalid)
    );
}

#[cfg(any(tc_capability = "twic-tpk-card", tc_capability = "twic-tpk-contents"))]
const DFC101: [u8; 28] = [
    0xdf, 0xc1, 1, 24, 0xc0, 16, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0xc1, 1, 8,
    0xc2, 1, 0,
];

#[cfg(tc_capability = "twic-tpk-card")]
#[test]
fn card_tpk_checks_the_tag_and_reserved_index() {
    use credentials::twic::PrivacyKey;
    assert_eq!(
        PrivacyKey::from_card(&DFC101).unwrap().as_bytes(),
        &DFC101[6..22]
    );
    let mut corrupt = DFC101;
    corrupt[27] = 1;
    assert_eq!(PrivacyKey::from_card(&corrupt).err(), Some(Error::Invalid));
    assert_eq!(
        PrivacyKey::from_card(&DFC101[4..]).err(),
        Some(Error::Invalid)
    );
}

#[cfg(tc_capability = "twic-tpk-barcode")]
#[test]
fn barcode_tpk_accepts_the_documented_transposed_prefix() {
    use credentials::twic::PrivacyKey;
    let hex = "DCF10118C010000102030405060708090A0B0C0D0E0FC10108C20100";
    assert_eq!(
        PrivacyKey::from_barcode(hex).unwrap().as_bytes(),
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
    );
    assert_eq!(
        PrivacyKey::from_barcode(&hex[..hex.len() - 1]).err(),
        Some(Error::Invalid)
    );
}

#[cfg(tc_capability = "twic-tpk-contents")]
#[test]
fn tpk_contents_require_the_expected_cipher_and_three_fields() {
    use credentials::twic::PrivacyKey;
    assert_eq!(
        PrivacyKey::from_contents(&DFC101[4..]).unwrap().as_bytes(),
        &DFC101[6..22]
    );
    let mut corrupt = DFC101;
    corrupt[24] = 9;
    assert_eq!(
        PrivacyKey::from_contents(&corrupt[4..]).err(),
        Some(Error::Unsupported)
    );
    assert_eq!(
        PrivacyKey::from_contents(&DFC101[4..25]).err(),
        Some(Error::Invalid)
    );
}

#[cfg(tc_twic_crypto)]
const KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

#[cfg(tc_twic_crypto)]
const CIPHERTEXT: [u8; 16] = [
    0x78, 0xd7, 0x4a, 0x51, 0x63, 0x67, 0x6a, 0x2a, 0xf4, 0x70, 0x49, 0xe0, 0xcd, 0xa2, 0x1d, 0xb5,
];

#[cfg(tc_capability = "twic-object-encrypt")]
#[test]
fn twic_object_encrypt_matches_openssl_and_preserves_unused_capacity() {
    use credentials::twic::PrivacyKey;
    let key = PrivacyKey::new(&KEY);
    let mut output = [0xee; 24];
    let cleartext = b"TWIC synthetic";
    output[..cleartext.len()].copy_from_slice(cleartext);
    let before = output;
    assert_eq!(PrivacyKey::encrypted_len(16), Ok(32));
    assert_eq!(PrivacyKey::encrypted_len(usize::MAX), Err(Error::Limit));
    assert_eq!(
        key.encrypt_in_place(&mut output[..15], cleartext.len()),
        Err(Error::Limit)
    );
    assert_eq!(output, before);
    assert_eq!(
        key.encrypt_in_place(&mut output, cleartext.len()),
        Ok(&CIPHERTEXT[..])
    );
    assert_eq!(&output[16..], &[0xee; 8]);
}

#[cfg(tc_capability = "twic-object-decrypt")]
#[test]
fn twic_object_decrypt_rejects_bad_padding_and_clears_output() {
    use credentials::twic::PrivacyKey;
    let key = PrivacyKey::new(&KEY);
    let mut ciphertext = CIPHERTEXT;
    assert_eq!(
        key.decrypt_in_place(&mut ciphertext[..15]),
        Err(Error::Argument)
    );
    assert_eq!(ciphertext, CIPHERTEXT);
    assert_eq!(
        key.decrypt_in_place(&mut ciphertext),
        Ok(&b"TWIC synthetic"[..])
    );
    assert_eq!(&ciphertext[14..], &[0, 0]);
    // An independently encrypted zero block has a zero padding length.
    let mut invalid = [
        0xc6, 0xa1, 0x3b, 0x37, 0x87, 0x8f, 0x5b, 0x82, 0x6f, 0x4f, 0x81, 0x62, 0xa1, 0xc8, 0xd8,
        0x79,
    ];
    assert_eq!(key.decrypt_in_place(&mut invalid), Err(Error::Invalid));
    assert_eq!(invalid, [0; 16]);
}
