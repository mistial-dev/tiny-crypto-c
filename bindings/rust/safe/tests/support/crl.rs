// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_rust::tlv::Limits;

pub const NAME: &[u8] = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";
const DATE: &[u8] = b"\x17\x0d260101000000Z";

pub const LIMITS: Limits = Limits {
    max_input: 256,
    max_value: 256,
    max_elements: 128,
    max_depth: 16,
};

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag, u8::try_from(value.len()).unwrap()];
    bytes.extend(value);
    bytes
}

pub fn crl(hash: u8, critical_extension: bool) -> Vec<u8> {
    // Reuse the issuer, dates, entry and signature from the native source_hash fixtures.
    let mut algorithm = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00".to_vec();
    algorithm[12] = hash;
    let revoked = tlv(0x30, &tlv(0x30, &[b"\x02\x01\x07", DATE].concat()));
    let extensions: &[u8] = if critical_extension {
        b"\xa0\x10\x30\x0e\x30\x0c\x06\x03\x2a\x03\x63\x01\x01\xff\x04\x02\x05\x00"
    } else {
        &[]
    };
    let tbs = tlv(
        0x30,
        &[
            b"\x02\x01\x01".as_slice(),
            &algorithm,
            NAME,
            DATE,
            &revoked,
            extensions,
        ]
        .concat(),
    );
    tlv(0x30, &[&tbs[..], &algorithm, b"\x03\x02\x00\x01"].concat())
}
