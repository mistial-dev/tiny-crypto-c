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
