// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(
    tc_capability = "apdu-command",
    tc_capability = "apdu-response",
    tc_capability = "apdu-status"
))]

#[cfg(tc_capability = "apdu-command")]
#[test]
fn encodes_short_and_extended_commands() {
    use core::num::NonZeroU32;
    use tiny_crypto_rust::{
        apdu::{Command, LengthFormat},
        Error,
    };

    let mut out = [0x5a; 300];
    let header = Command::new(0, 0xa4, [4, 0]);
    assert_eq!(
        header.encode(LengthFormat::Short, &mut out).unwrap(),
        [0, 0xa4, 4, 0]
    );
    let command = header
        .with_data(&[0xa0, 0])
        .expecting(NonZeroU32::new(256).unwrap());
    let expected = [0, 0xa4, 4, 0, 2, 0xa0, 0, 0];
    for format in [LengthFormat::Short, LengthFormat::Extended] {
        assert_eq!(command.encoded_len(format).unwrap(), expected.len());
        assert_eq!(command.encode(format, &mut out).unwrap(), expected);
        assert_eq!(out[expected.len()], 0x5a);
    }

    out.fill(0x5a);
    assert_eq!(
        command.encode(LengthFormat::Short, &mut out[..7]),
        Err(Error::Limit)
    );
    assert_eq!(out, [0x5a; 300]);
    let payload = [0xe5; 256];
    let command = header
        .with_data(&payload)
        .expecting(NonZeroU32::new(65_536).unwrap());
    assert_eq!(
        command.encode(LengthFormat::Short, &mut out),
        Err(Error::Argument)
    );
    assert_eq!(out, [0x5a; 300]);
    assert_eq!(command.encoded_len(LengthFormat::Extended).unwrap(), 265);
    let encoded = command.encode(LengthFormat::Extended, &mut out).unwrap();
    assert_eq!(&encoded[..7], &[0, 0xa4, 4, 0, 0, 1, 0]);
    assert_eq!(&encoded[7..263], &payload);
    assert_eq!(&encoded[263..], &[0, 0]);

    assert_eq!(
        Command::new(0x80, 0, [0; 2]).encoded_len(LengthFormat::Short),
        Err(Error::Unsupported)
    );
    assert_eq!(
        Command::new(0x10, 0, [0; 2]).encoded_len(LengthFormat::Short),
        Err(Error::Argument)
    );
}

#[cfg(tc_capability = "apdu-response")]
#[test]
fn parses_borrowed_response_and_rejects_invalid_wire_data() {
    use tiny_crypto_rust::{apdu::Response, Error};

    let message = [0xde, 0xad, 0x62, 0x81];
    let response = Response::parse(&message).unwrap();
    assert_eq!(response.data(), &message[..2]);
    assert_eq!(response.data().as_ptr(), message.as_ptr());
    assert_eq!(response.status().to_bytes(), [0x62, 0x81]);
    assert!(Response::parse(&[0x6a, 0x82]).unwrap().data().is_empty());
    for invalid in [
        &[][..],
        &[0x90][..],
        &[0, 0][..],
        &[0x60, 0][..],
        &[0x11, 0x6a, 0x82][..],
    ] {
        assert_eq!(Response::parse(invalid), Err(Error::Invalid));
    }
}

#[cfg(tc_capability = "apdu-status")]
#[test]
fn classifies_interindustry_statuses() {
    use tiny_crypto_rust::apdu::{StatusClass, StatusWord};

    for (bytes, class) in [
        ([0x90, 0], StatusClass::Success),
        ([0x61, 2], StatusClass::MoreData),
        ([0x63, 0xc1], StatusClass::Warning),
        ([0x65, 0x81], StatusClass::Execution),
        ([0x6c, 8], StatusClass::WrongLength),
        ([0x6a, 0x82], StatusClass::Checking),
        ([0x91, 0xa2], StatusClass::Proprietary),
        ([0x60, 0], StatusClass::Invalid),
    ] {
        assert_eq!(StatusWord::from_bytes(bytes).classify(), class);
    }
}

#[cfg(any(tc_capability = "apdu-command", tc_capability = "apdu-channel"))]
#[test]
fn command_fields_are_readable() {
    use tiny_crypto_rust::apdu::Command;

    let header = Command::new(0x84, 0xca, [0x9f, 0x7f]);
    assert_eq!(
        (header.class(), header.instruction(), header.parameters()),
        (0x84, 0xca, [0x9f, 0x7f])
    );
    assert_eq!(header.expected(), None);
    let expected = core::num::NonZeroU32::new(5).unwrap();
    assert_eq!(header.expecting(expected).expected(), Some(expected));
}
