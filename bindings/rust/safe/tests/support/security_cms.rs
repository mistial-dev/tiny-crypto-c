// SPDX-License-Identifier: GPL-2.0-or-later
pub fn der_value(encoded: &[u8], tag: u8) -> (&[u8], &[u8]) {
    assert_eq!(encoded[0], tag);
    let first = encoded[1] as usize;
    let (header, length) = if first < 128 {
        (2, first)
    } else {
        let header = 2 + (first & 0x7f);
        let length = encoded[2..header]
            .iter()
            .fold(0, |value, &byte| (value << 8) | usize::from(byte));
        (header, length)
    };
    (
        &encoded[header..header + length],
        &encoded[header + length..],
    )
}

#[cfg(tc_capability = "cms-verify-ber")]
pub fn chunk_attached_content(encoded: &[u8]) -> Vec<u8> {
    let (content_info, _) = der_value(encoded, 0x30);
    let (_, wrapper) = der_value(content_info, 0x06);
    let (wrapper_contents, _) = der_value(wrapper, 0xa0);
    let (signed_data, _) = der_value(wrapper_contents, 0x30);
    let (_, digest_set) = der_value(signed_data, 0x02);
    let (_, encapsulated) = der_value(digest_set, 0x31);
    let (encapsulated_contents, signers) = der_value(encapsulated, 0x30);
    let (_, econtent) = der_value(encapsulated_contents, 0x06);
    let (attached, _) = der_value(econtent, 0xa0);
    let (content, _) = der_value(attached, 0x04);
    // Preserve SignerInfo bytes. Only the enveloped OCTET STRING is re-encoded.
    let mut ber = [0x30, 0x80].to_vec();
    ber.extend_from_slice(&content_info[..content_info.len() - wrapper.len()]);
    ber.extend_from_slice(&[0xa0, 0x80, 0x30, 0x80]);
    ber.extend_from_slice(&signed_data[..signed_data.len() - encapsulated.len()]);
    ber.extend_from_slice(&[0x30, 0x80]);
    ber.extend_from_slice(&encapsulated_contents[..encapsulated_contents.len() - econtent.len()]);
    ber.extend_from_slice(&[0xa0, 0x80, 0x24, 0x80]);
    for part in content.chunks(64) {
        ber.extend_from_slice(&[0x04, u8::try_from(part.len()).unwrap()]);
        ber.extend_from_slice(part);
    }
    ber.extend_from_slice(&[0; 6]);
    ber.extend_from_slice(signers);
    ber.extend_from_slice(&[0; 6]);
    ber
}
