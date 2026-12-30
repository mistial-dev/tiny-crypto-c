// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(tc_capability = "blowfish")]
#[test]
fn blowfish_published_block() {
    use tiny_crypto_rust::legacy_ciphers::Blowfish;
    let cipher = Blowfish::new(&[0; 8]).unwrap();
    let mut block = [0; 8];
    cipher.encrypt(&mut block).unwrap();
    assert_eq!(block, [0x4e, 0xf9, 0x97, 0x45, 0x61, 0x98, 0xdd, 0x78]);
    cipher.decrypt(&mut block).unwrap();
    assert_eq!(block, [0; 8]);
}

#[cfg(tc_capability = "blowfish")]
#[test]
fn blowfish_published_cbc() {
    use tiny_crypto_rust::legacy_ciphers::Blowfish;
    let key = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96,
        0x87,
    ];
    let mut iv = [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
    let mut blocks = [
        0x6b, 0x77, 0xb4, 0xd6, 0x30, 0x06, 0xde, 0xe6, 0x05, 0xb1, 0x56, 0xe2, 0x74, 0x03, 0x97,
        0x93,
    ];
    Blowfish::new(&key)
        .unwrap()
        .cbc_decrypt(&mut iv, &mut blocks)
        .unwrap();
    assert_eq!(&blocks, b"7654321 Now is t");
    assert_eq!(iv, [0x05, 0xb1, 0x56, 0xe2, 0x74, 0x03, 0x97, 0x93]);
}

#[cfg(tc_capability = "lrp")]
#[test]
fn lrp_an12304_eval() {
    use tiny_crypto_rust::legacy_ciphers::Lrp;
    let key = [
        0x56, 0x78, 0x26, 0xb8, 0xda, 0x8e, 0x76, 0x84, 0x32, 0xa9, 0x54, 0x8d, 0xbe, 0x4a, 0xa3,
        0xa0,
    ];
    let ctx = Lrp::new(&key, 2).unwrap();
    assert_eq!(
        ctx.eval(&[0x13, 0x59], 4, true).unwrap(),
        [
            0x1b, 0xa2, 0xc0, 0xc5, 0x78, 0x99, 0x6b, 0xc4, 0x97, 0xdd, 0x18, 0x1c, 0x68, 0x85,
            0xa9, 0xdd
        ]
    );
}

#[cfg(tc_capability = "blowfish")]
#[test]
fn blowfish_prepares_in_caller_storage() {
    use tiny_crypto_rust::legacy_ciphers::BlowfishStorage;
    let mut storage = BlowfishStorage::new();
    let mut block = [0; 8];
    storage
        .prepare(&[0; 8])
        .unwrap()
        .encrypt(&mut block)
        .unwrap();
    assert_eq!(block, [0x4e, 0xf9, 0x97, 0x45, 0x61, 0x98, 0xdd, 0x78]);
    assert!(storage.prepare(&[]).is_err());
}
