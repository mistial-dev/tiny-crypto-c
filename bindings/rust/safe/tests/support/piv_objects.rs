// SPDX-License-Identifier: GPL-2.0-or-later

use tiny_crypto_rust::Error;

fn vector(relative: &str) -> Vec<u8> {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT")
        .expect("set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory");
    let path = std::path::PathBuf::from(root).join("piv").join(relative);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[cfg(tc_capability = "piv-object-ccc")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn capability_container_borrows_the_gsa_test_card_fields() {
    use tiny_crypto_rust::piv::objects::{CardCapabilityContainer, ContainerEncoding};

    let input = vector("icam_cards/01_Golden_PIV/7_CCC.bin");
    let ccc = CardCapabilityContainer::read(&input, ContainerEncoding::Contents).unwrap();
    assert_eq!(ccc.card_identifier, &input[2..23]);
    assert_eq!(ccc.card_identifier.as_ptr(), input[2..].as_ptr());
    assert_eq!(ccc.container_version, Some(0x21));
    assert_eq!(ccc.grammar_version, Some(0x21));
    assert_eq!(ccc.pkcs15, Some(0x11));
    assert_eq!(ccc.data_model, 0x10);
    assert_eq!(ccc.access_control_rules.len(), 17);
    assert_eq!(
        CardCapabilityContainer::read(&input, ContainerEncoding::Container),
        Err(Error::Invalid)
    );

    let mut container = vec![0x53, u8::try_from(input.len()).unwrap()];
    container.extend_from_slice(&input);
    assert_eq!(
        CardCapabilityContainer::read(&container, ContainerEncoding::Container),
        Ok(ccc)
    );
    container.pop();
    assert_eq!(
        CardCapabilityContainer::read(&container, ContainerEncoding::Container),
        Err(Error::Truncated)
    );
}

#[cfg(tc_capability = "piv-object-key-history")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn key_history_reads_counts_and_borrows_the_url_from_sd33_card03() {
    use tiny_crypto_rust::piv::objects::{ContainerEncoding, KeyHistory};

    let input = vector("sd33/card03/key_history_5FC10C.bin");
    let history = KeyHistory::read(&input, ContainerEncoding::Container).unwrap();
    assert_eq!((history.on_card, history.off_card), (7, 2));
    let url = history.url.unwrap();
    assert_eq!(url.len(), 87);
    assert!(url.starts_with("http://smime2.nist.gov/8"));
    assert_eq!(url.as_ptr(), input[10..].as_ptr());

    let no_url = vector("sd33/card02/key_history_5FC10C.bin");
    let history = KeyHistory::read(&no_url, ContainerEncoding::Container).unwrap();
    assert_eq!(
        (history.on_card, history.off_card, history.url),
        (4, 0, None)
    );
    let mut invalid = no_url;
    invalid[7] = 1;
    assert_eq!(
        KeyHistory::read(&invalid, ContainerEncoding::Container),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "piv-object-bit-group")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn bit_group_borrows_finger_templates_in_card_order() {
    use tiny_crypto_rust::piv::objects::BitGroup;

    let empty = vector("synthetic/empty_bit_group.bin");
    assert!(BitGroup::read(&empty).unwrap().templates().is_empty());
    assert!(matches!(
        BitGroup::read(&empty[..empty.len() - 1]),
        Err(Error::Truncated)
    ));

    let mut input = [
        0x7f, 0x61, 11, 0x02, 1, 2, 0x7f, 0x60, 1, 10, 0x7f, 0x60, 1, 20,
    ];
    let group = BitGroup::read(&input).unwrap();
    assert_eq!(group.templates(), &[&[10][..], &[20][..]]);
    assert_eq!(group.templates()[0].as_ptr(), input[9..].as_ptr());
    assert_eq!(group.templates()[1].as_ptr(), input[13..].as_ptr());
    input[5] = 1;
    assert!(matches!(BitGroup::read(&input), Err(Error::Invalid)));
}

#[cfg(tc_capability = "piv-object-pairing-code")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn pairing_code_borrows_eight_ascii_digits_in_either_framing() {
    use tiny_crypto_rust::piv::objects::{ContainerEncoding, PairingCode};

    let mut input = vector("synthetic/pairing_code.bin");
    for (bytes, framing) in [
        (&input[..], ContainerEncoding::Container),
        (&input[2..], ContainerEncoding::Contents),
    ] {
        let code = PairingCode::read(bytes, framing).unwrap();
        assert_eq!(code.as_ascii_digits(), b"14159265");
        assert_eq!(code.as_ascii_digits().as_ptr(), input[4..].as_ptr());
    }
    input[4] = b'A';
    assert!(matches!(
        PairingCode::read(&input, ContainerEncoding::Container),
        Err(Error::Invalid)
    ));
}
