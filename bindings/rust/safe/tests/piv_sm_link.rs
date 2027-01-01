// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_piv_sm_link,
    tc_capability = "piv-select",
    tc_capability = "piv-verify-status"
))]

use core::num::NonZeroUsize;
use tiny_crypto_rust::{
    piv::{
        secure::{
            SecureScratch, SessionStorage, Suite, Workspace, COMMAND_SCRATCH_BYTES,
            KEY_RESPONSE_BYTES,
        },
        CardError, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, PinReference,
        Reference, Transport, TransportError, Verification, SHORT_COMMAND_SCRATCH_BYTES,
    },
    Entropy, EntropyError, Error,
};

const SELECT: &[u8] = b"\x00\xa4\x04\x00\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x00";
const SELECTED: &[u8] = b"\x61\x16\x4f\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x79\x07\x4f\x05\xa0\x00\x00\x03\x08\x90\x00";
const VERIFY: Reference = Reference::Pin(PinReference::Application);

struct ScalarOne;

impl Entropy for ScalarOne {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        bytes.fill(0);
        *bytes.last_mut().unwrap() = 1;
        Ok(())
    }
}

#[derive(Default)]
struct Script {
    apdus: Vec<(Vec<u8>, Vec<u8>)>,
    sent: usize,
    panic_on: Option<usize>,
}

impl Script {
    fn add(&mut self, command: impl Into<Vec<u8>>, response: impl Into<Vec<u8>>) {
        self.apdus.push((command.into(), response.into()));
    }
}

impl Transport for Script {
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        let index = self.sent;
        self.sent += 1;
        if self.panic_on == Some(index) {
            response.fill(0xa5);
            if command.starts_with(&[0x00, 0x87]) {
                panic!("key establishment transport panic");
            }
            assert_eq!(&command[..2], &[0x0c, 0xcb]);
            panic!("protected GET DATA transport panic");
        }
        match self.apdus.get(index) {
            Some((expected, answer)) if command == expected && response.len() >= answer.len() => {
                response[..answer.len()].copy_from_slice(answer);
                Ok(answer.len())
            }
            _ => Err(TransportError),
        }
    }
}

fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let length = u8::try_from(bytes.len()).unwrap();
    let mut encoded = vec![tag];
    if length >= 128 {
        encoded.push(0x81);
    }
    encoded.push(length);
    encoded.extend_from_slice(bytes);
    encoded
}

fn fixture(bits: u16) -> [Vec<u8>; 10] {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root");
    let path = std::path::PathBuf::from(root)
        .join("piv/synthetic/sm")
        .join(format!("p{bits}.txt"));
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| {
            (0..line.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&line[index..index + 2], 16).unwrap())
                .collect()
        })
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Case {
    Success,
    RejectPeer,
    BadConfirmation,
    BadResponse,
    Unwind,
    EstablishmentUnwind,
    #[cfg(tc_capability = "piv-get-data")]
    TransportUnwind,
}

fn exercise(suite: Suite, suite_byte: u8, bits: u16, case: Case) {
    let [point, cvc, nonce, mut confirmation, command_tag, mut response_tag, ..] = fixture(bits);
    let host_key = [[0; 9].as_slice(), &point].concat();
    let establishment = tlv(0x7c, &[tlv(0x81, &host_key), vec![0x82, 0]].concat());
    let key_request = [
        &[
            0,
            0x87,
            suite_byte,
            4,
            u8::try_from(establishment.len()).unwrap(),
        ],
        establishment.as_slice(),
        &[0],
    ]
    .concat();
    if case == Case::BadConfirmation {
        confirmation[0] ^= 1;
    }
    let card = [&[0][..], &nonce, &confirmation, &cvc].concat();
    let key_response = [tlv(0x7c, &tlv(0x82, &card)), vec![0x90, 0]].concat();
    let mut script = Script::default();
    script.add(SELECT, SELECTED);
    script.add(key_request, key_response);
    if matches!(case, Case::Success | Case::BadResponse) {
        if case == Case::BadResponse {
            response_tag[0] ^= 1;
        }
        let command = [&[0x0c, 0x20, 0, 0x80, 10, 0x8e, 8][..], &command_tag, &[0]].concat();
        let answer = [&[0x99, 2, 0x90, 0, 0x8e, 8][..], &response_tag, &[0x90, 0]].concat();
        script.add(command, answer);
    }
    // Once the protected scope exits, the caller may explicitly issue a
    // plaintext command again. It must not reuse the old session pointer.
    #[cfg(not(tc_capability = "piv-get-data"))]
    let uninterrupted = case != Case::EstablishmentUnwind;
    #[cfg(tc_capability = "piv-get-data")]
    let uninterrupted = !matches!(case, Case::TransportUnwind | Case::EstablishmentUnwind);
    #[cfg(tc_capability = "piv-get-data")]
    if case == Case::TransportUnwind {
        script.panic_on = Some(script.apdus.len());
    }
    if case == Case::EstablishmentUnwind {
        script.panic_on = Some(1);
    }
    if uninterrupted {
        script.add([0x00, 0x20, 0, 0x80], [0x90, 0]);
    }
    let mut link_storage = LinkWorkspace::new();
    let mut link_scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut key_response = [0; KEY_RESPONSE_BYTES];
    let mut sm_scratch = [0; COMMAND_SCRATCH_BYTES];
    let mut session = SessionStorage::new();
    let mut workspace = Workspace::new();
    let mut link = Link::new(
        &mut link_storage,
        &mut script,
        &mut link_scratch,
        LinkOptions::new(
            Interface::Contact,
            LengthFormat::Short,
            NonZeroUsize::new(10).unwrap(),
        ),
    )
    .unwrap();
    link.select_piv(&mut key_response).unwrap();
    assert_eq!(
        link.with_secure_messaging(
            suite,
            &[0; 8],
            &mut ScalarOne,
            SecureScratch {
                session: &mut session,
                crypto: &mut workspace,
                key_response: &mut key_response,
                command: &mut sm_scratch[..COMMAND_SCRATCH_BYTES - 1],
            },
            |_| panic!("short command scratch must not reach peer validation"),
            |_| panic!("short command scratch must not start a session"),
        ),
        Err::<(), _>(CardError::Library(Error::Limit))
    );

    fn validate<'a>(
        received: &'a [u8],
        expected: &[u8],
        point: &[u8],
        reject: bool,
    ) -> Result<&'a [u8], Error> {
        if reject || received != expected {
            return Err(Error::Invalid);
        }
        let offset = received
            .windows(point.len())
            .position(|value| value == point)
            .ok_or(Error::Invalid)?;
        Ok(&received[offset..offset + point.len()])
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        link.with_secure_messaging(
            suite,
            &[0; 8],
            &mut ScalarOne,
            SecureScratch {
                session: &mut session,
                crypto: &mut workspace,
                key_response: &mut key_response,
                command: &mut sm_scratch,
            },
            |received| {
                assert!(case != Case::EstablishmentUnwind);
                validate(received, &cvc, &point, case == Case::RejectPeer)
            },
            |protected| {
                assert!(protected.peer_matches(&cvc).passed());
                match case {
                    Case::Success => {
                        assert_eq!(protected.verify_status(VERIFY), Ok(Verification::Verified))
                    }
                    Case::BadResponse => {
                        assert_eq!(
                            protected.verify_status(VERIFY),
                            Err(CardError::Library(Error::Invalid))
                        );
                        assert_eq!(protected.verify_status(VERIFY), Err(CardError::Refused));
                    }
                    #[cfg(tc_capability = "piv-get-data")]
                    Case::TransportUnwind => {
                        let mut response = [0xff; 258];
                        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let _ = protected.get_data(&[0x7e], &mut response);
                        }));
                        assert_eq!(
                            panic.unwrap_err().downcast_ref::<&str>(),
                            Some(&"protected GET DATA transport panic")
                        );
                        assert_eq!(response, [0; 258]);
                        assert!(matches!(
                            protected.get_data(&[0x7e], &mut response),
                            Err(CardError::Refused)
                        ));
                    }
                    Case::Unwind => panic!("leave the protected scope"),
                    _ => panic!("peer was never authorized"),
                }
                Ok(())
            },
        )
    }));
    match case {
        Case::Unwind => assert!(result.is_err()),
        Case::EstablishmentUnwind => {
            assert_eq!(
                result.unwrap_err().downcast_ref::<&str>(),
                Some(&"key establishment transport panic")
            );
            assert_eq!(key_response, [0; KEY_RESPONSE_BYTES]);
        }
        Case::RejectPeer | Case::BadConfirmation => {
            assert_eq!(result.unwrap(), Err(CardError::Library(Error::Invalid)));
        }
        _ => assert_eq!(result.unwrap(), Ok(())),
    }
    #[cfg(tc_capability = "piv-link-state")]
    {
        let info = link.info().unwrap();
        assert_eq!(info.selected, Some(tiny_crypto_rust::piv::CardProfile::Piv));
        assert!(!info.pin_verified);
        assert!(!info.secure_messaging);
        assert!(!info.secure_messaging_lost);
        assert!(!info.virtual_contact);
    }
    if uninterrupted {
        assert_eq!(link.verify_status(VERIFY), Ok(Verification::Verified));
    } else {
        assert_eq!(link.verify_status(VERIFY), Err(CardError::Transport));
    }
    drop(link);
    assert_eq!(
        script.sent,
        script.apdus.len() + usize::from(!uninterrupted && case != Case::EstablishmentUnwind)
    );
}

#[test]
#[ignore = "requires the checked-in synthetic PIV secure messaging transcript"]
fn protected_apdus_and_scope_cleanup() {
    for (suite, byte, bits) in [
        #[cfg(tc_capability = "piv-sm-cs2")]
        (Suite::Cs2, 0x27, 256),
        #[cfg(tc_capability = "piv-sm-cs7")]
        (Suite::Cs7, 0x2e, 384),
    ] {
        for case in [
            Case::Success,
            Case::RejectPeer,
            Case::BadConfirmation,
            Case::BadResponse,
            Case::Unwind,
            #[cfg(tc_capability = "piv-get-data")]
            Case::TransportUnwind,
        ] {
            exercise(suite, byte, bits, case);
        }
    }
}

#[test]
#[ignore = "requires the checked-in synthetic PIV secure messaging transcript"]
fn establishment_unwind_stops_and_clears_the_link() {
    #[cfg(tc_capability = "piv-sm-cs2")]
    exercise(Suite::Cs2, 0x27, 256, Case::EstablishmentUnwind);
    #[cfg(tc_capability = "piv-sm-cs7")]
    exercise(Suite::Cs7, 0x2e, 384, Case::EstablishmentUnwind);
}
