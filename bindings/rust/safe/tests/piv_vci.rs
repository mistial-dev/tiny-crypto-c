// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(tc_piv_vci, tc_capability = "piv-select"))]

use std::{collections::BTreeMap, path::PathBuf};
use tiny_crypto_rust::{
    piv::{
        secure::{
            ProtectedLink, SecureScratch, SessionStorage, Suite, VciMode, VciPolicy, Workspace,
            COMMAND_SCRATCH_BYTES, DISCOVERY_RESPONSE_BYTES, KEY_RESPONSE_BYTES,
        },
        CardError, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport,
        TransportError, SHORT_COMMAND_SCRATCH_BYTES,
    },
    Entropy, EntropyError, Error,
};

const PAIRING_CODE: &[u8; 8] = b"65135275";
type Exchange = (Vec<u8>, Vec<u8>);

struct ScalarOne;

impl Entropy for ScalarOne {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        bytes.fill(0);
        *bytes.last_mut().ok_or(EntropyError)? = 1;
        Ok(())
    }
}

struct Replay {
    exchanges: Vec<Exchange>,
    consumed: usize,
    interrupt: Option<usize>,
}

impl Transport for Replay {
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        let (expected, answer) = self.exchanges.get(self.consumed).ok_or(TransportError)?;
        if self.interrupt == Some(self.consumed) {
            assert_eq!(command, expected);
            self.consumed += 1;
            response.fill(0xa5);
            panic!("VCI transport interrupted");
        }
        if command != expected || response.len() < answer.len() {
            return Err(TransportError);
        }
        response[..answer.len()].copy_from_slice(answer);
        self.consumed += 1;
        Ok(answer.len())
    }
}

fn hex(encoded: &str) -> Vec<u8> {
    (0..encoded.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&encoded[index..index + 2], 16).unwrap())
        .collect()
}

struct Fixture {
    suite: Suite,
    select: Exchange,
    transcript: BTreeMap<String, Exchange>,
    point: Vec<u8>,
    certificate: Vec<u8>,
}

fn fixtures() -> impl Iterator<Item = Fixture> {
    let root = PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"));
    let directory = root.join("piv/synthetic/sm");
    [
        #[cfg(tc_capability = "piv-sm-cs2")]
        (256, Suite::Cs2, "27"),
        #[cfg(tc_capability = "piv-sm-cs7")]
        (384, Suite::Cs7, "2e"),
    ]
    .into_iter()
    .map(move |(width, suite, suite_id)| {
        let pairs = std::fs::read_to_string(directory.join(format!("vci-p{width}.txt"))).unwrap();
        let transcript = pairs
            .lines()
            .map(|line| {
                let mut columns = line.split_ascii_whitespace();
                let name = columns.next().unwrap().to_owned();
                let command = hex(columns.next().unwrap());
                let response = hex(columns.next().unwrap());
                assert!(columns.next().is_none());
                (name, (command, response))
            })
            .collect();
        let seed = std::fs::read_to_string(directory.join(format!("p{width}.txt"))).unwrap();
        let mut seed = seed.lines();
        let select = (
            hex("00a404000ba00000030800001000010000"),
            hex(&format!(
                "612a4f0ba00000030800001000010079074f05a000000308500a49442d4f6e6520504956\
                 ac068001{suite_id}0601007f6608020203f802027fff9000"
            )),
        );
        Fixture {
            suite,
            select,
            transcript,
            point: hex(seed.next().unwrap()),
            certificate: hex(seed.next().unwrap()),
        }
    })
}

fn replay(
    fixture: &Fixture,
    exchanges: impl IntoIterator<Item = Exchange>,
    run: impl FnOnce(&mut ProtectedLink<'_, '_, Replay>) -> Result<(), CardError>,
) {
    replay_with_interrupt(fixture, exchanges, None, run);
}

fn replay_with_interrupt(
    fixture: &Fixture,
    exchanges: impl IntoIterator<Item = Exchange>,
    interrupt: Option<usize>,
    run: impl FnOnce(&mut ProtectedLink<'_, '_, Replay>) -> Result<(), CardError>,
) {
    let mut io = Replay {
        exchanges: [
            fixture.select.clone(),
            fixture.transcript["handshake"].clone(),
        ]
        .into_iter()
        .chain(exchanges)
        .collect(),
        consumed: 0,
        interrupt,
    };
    let options = LinkOptions::new(
        Interface::Contactless,
        LengthFormat::Short,
        16.try_into().unwrap(),
    );
    let mut link_workspace = LinkWorkspace::new();
    let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut select_response = [0; 64];
    let mut session = SessionStorage::new();
    let mut crypto = Workspace::new();
    let mut key_response = [0; KEY_RESPONSE_BYTES];
    let mut command = [0; COMMAND_SCRATCH_BYTES];
    {
        let mut link = Link::new(&mut link_workspace, &mut io, &mut scratch, options).unwrap();
        link.select_piv(&mut select_response).unwrap();
        link.with_secure_messaging(
            fixture.suite,
            &[0; 8],
            &mut ScalarOne,
            SecureScratch {
                session: &mut session,
                crypto: &mut crypto,
                key_response: &mut key_response,
                command: &mut command,
            },
            |cvc| {
                if cvc != fixture.certificate {
                    return Err(Error::Invalid);
                }
                let offset = cvc
                    .windows(fixture.point.len())
                    .position(|point| point == fixture.point)
                    .ok_or(Error::Invalid)?;
                Ok(&cvc[offset..offset + fixture.point.len()])
            },
            run,
        )
        .unwrap();
    }
    assert_eq!(io.consumed, io.exchanges.len());
    assert!(command.iter().all(|byte| *byte == 0));
}

#[test]
#[ignore = "requires the synthetic PIV SM transcript fixtures"]
fn policy_controls_protected_pairing() {
    for fixture in fixtures() {
        let transcript = &fixture.transcript;
        replay(
            &fixture,
            [
                transcript["pairing_policy"].clone(),
                transcript["pairing_accepted"].clone(),
            ],
            |protected| {
                let mut short = [0; DISCOVERY_RESPONSE_BYTES - 1];
                assert!(matches!(
                    protected.read_vci_discovery(&mut short),
                    Err(CardError::Library(Error::Limit))
                ));
                let mut scratch = [0; DISCOVERY_RESPONSE_BYTES];
                let mut discovery = protected.read_vci_discovery(&mut scratch)?;
                assert_eq!(discovery.policy(), VciPolicy::PairingRequired);
                assert_eq!(discovery.establish(None), Err(Error::Argument.into()));
                assert_eq!(
                    discovery.establish(Some(b"1234567A")),
                    Err(Error::Argument.into())
                );
                assert_eq!(discovery.establish(Some(PAIRING_CODE))?, VciMode::Paired);
                Ok(())
            },
        );
        replay(
            &fixture,
            [transcript["pairing_waived"].clone()],
            |protected| {
                let mut scratch = [0; DISCOVERY_RESPONSE_BYTES];
                let mut discovery = protected.read_vci_discovery(&mut scratch)?;
                assert_eq!(discovery.policy(), VciPolicy::WithoutPairing);
                assert_eq!(discovery.establish(None)?, VciMode::WithoutPairing);
                assert_eq!(
                    discovery.establish(Some(PAIRING_CODE))?,
                    VciMode::WithoutPairing
                );
                Ok(())
            },
        );
        replay(&fixture, [transcript["vci_absent"].clone()], |protected| {
            let mut scratch = [0; DISCOVERY_RESPONSE_BYTES];
            let mut discovery = protected.read_vci_discovery(&mut scratch)?;
            assert_eq!(discovery.policy(), VciPolicy::Unavailable);
            assert_eq!(discovery.establish(None), Err(Error::Unsupported.into()));
            Ok(())
        });
    }
}

#[test]
#[ignore = "requires the synthetic PIV SM transcript fixtures"]
fn inner_rejection_allows_retry_and_outer_failures_end_session() {
    for fixture in fixtures() {
        let transcript = &fixture.transcript;
        let discovery = &transcript["pairing_policy"];
        replay(
            &fixture,
            [
                discovery.clone(),
                transcript["pairing_rejected"].clone(),
                transcript["pairing_retry"].clone(),
            ],
            |protected| {
                let mut scratch = [0; DISCOVERY_RESPONSE_BYTES];
                let mut discovery = protected.read_vci_discovery(&mut scratch)?;
                assert_eq!(
                    discovery.establish(Some(PAIRING_CODE)),
                    Err(CardError::Status(0x6300))
                );
                assert_eq!(discovery.establish(Some(PAIRING_CODE))?, VciMode::Paired);
                Ok(())
            },
        );
        let (verify, mut bad_mac) = transcript["pairing_accepted"].clone();
        bad_mac[6] ^= 1;
        for (reply, expected) in [
            (vec![0x69, 0x88], CardError::Status(0x6988)),
            (bad_mac, Error::Invalid.into()),
        ] {
            replay(
                &fixture,
                [discovery.clone(), (verify.clone(), reply)],
                |protected| {
                    let mut scratch = [0; DISCOVERY_RESPONSE_BYTES];
                    let mut discovery = protected.read_vci_discovery(&mut scratch)?;
                    assert_eq!(discovery.establish(Some(PAIRING_CODE)), Err(expected));
                    assert_eq!(
                        discovery.establish(Some(PAIRING_CODE)),
                        Err(CardError::Refused)
                    );
                    assert!(!protected.peer_matches(&fixture.certificate).passed());
                    Ok(())
                },
            );
        }
    }
}

#[test]
#[ignore = "requires the synthetic PIV SM transcript fixtures"]
fn transport_interruptions_end_vci_session() {
    for fixture in fixtures() {
        for pairing in [false, true] {
            let transcript = &fixture.transcript;
            let mut exchanges = vec![transcript["pairing_policy"].clone()];
            if pairing {
                exchanges.push(transcript["pairing_accepted"].clone());
            }
            replay_with_interrupt(
                &fixture,
                exchanges,
                Some(2 + usize::from(pairing)),
                |protected| {
                    let mut scratch = [0; DISCOVERY_RESPONSE_BYTES];
                    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let mut discovery = protected.read_vci_discovery(&mut scratch)?;
                        discovery.establish(Some(PAIRING_CODE))
                    }))
                    .unwrap_err();
                    assert_eq!(
                        panic.downcast_ref::<&str>(),
                        Some(&"VCI transport interrupted")
                    );
                    if !pairing {
                        assert_eq!(scratch, [0; DISCOVERY_RESPONSE_BYTES]);
                    }
                    assert!(matches!(
                        protected.read_vci_discovery(&mut scratch),
                        Err(CardError::Refused)
                    ));
                    Ok(())
                },
            );
        }
    }
}
