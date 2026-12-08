// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_twic_nexgen_key_proof)]

use tiny_crypto_rust::{
    piv::{
        key_proof::{NexgenPadding, NexgenRequest, NexgenRoute, WorkBudget, Workspace},
        CardError, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport,
        TransportError, SHORT_COMMAND_SCRATCH_BYTES,
    },
    tlv::Limits,
    x509::{read_certificate, Certificate, CertificateWorkspace},
    Entropy, EntropyError, Error,
};

#[path = "support/x509_fixture.rs"]
mod x509_fixture;

#[cfg(all(
    tc_capability = "piv-select",
    tc_capability = "twic-select",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_rsa_verify_pss,
    tc_twic_nexgen_key_proof_v15,
    tc_twic_nexgen_key_proof_pss
))]
#[path = "support/nexgen_replay.rs"]
mod nexgen_replay;

fn parse_certificate(bytes: &[u8]) -> Certificate<'_> {
    let limits = Limits {
        max_input: bytes.len(),
        max_value: bytes.len(),
        max_elements: 512,
        max_depth: 16,
    };
    read_certificate(bytes, limits, &mut CertificateWorkspace::<16, 32>::new()).unwrap()
}

fn link_options() -> LinkOptions {
    LinkOptions::new(
        Interface::Contactless,
        LengthFormat::Short,
        20.try_into().unwrap(),
    )
}

struct NoEntropy;
impl Entropy for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
        panic!("proof drew entropy before completing its checks");
    }
}

#[test]
fn unselected_link_refuses_before_work_or_entropy() {
    struct NoExchange;
    impl Transport for NoExchange {
        fn exchange(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, TransportError> {
            panic!("unselected proof exchanged an APDU");
        }
    }
    #[cfg(tc_twic_nexgen_key_proof_v15)]
    let padding = NexgenPadding::Pkcs1v15;
    #[cfg(not(tc_twic_nexgen_key_proof_v15))]
    let padding = NexgenPadding::Pss;
    let encoded = x509_fixture::certificate(1);
    let mut link_workspace = LinkWorkspace::new();
    let mut transport = NoExchange;
    let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut link = Link::new(
        &mut link_workspace,
        &mut transport,
        &mut command,
        link_options(),
    )
    .unwrap();
    let mut work = WorkBudget::new(4096);
    let result = link.prove_twic_nexgen_key(
        NexgenRequest {
            certificate: &parse_certificate(&encoded),
            route: NexgenRoute::TwicApplication,
            padding,
        },
        &mut NoEntropy,
        &mut Workspace::new(),
        &mut work,
        |_, _, _| Err(Error::Invalid),
    );
    assert_eq!(result, Err(CardError::Refused));
    assert_eq!(work.remaining(), 4096);
}

#[cfg(all(
    tc_capability = "piv-select",
    tc_capability = "twic-select",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_rsa_verify_pss,
    tc_twic_nexgen_key_proof_v15,
    tc_twic_nexgen_key_proof_pss
))]
mod replay {
    use super::*;
    use std::path::PathBuf;
    use tiny_crypto_rust::{piv::TwicCompatibility, x509::NativeVerifier};

    use crate::nexgen_replay::{hex, FixtureEntropy, Replay};

    struct FailingEntropy;
    impl Entropy for FailingEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            assert_eq!(bytes.len(), 127);
            bytes.fill(0xff);
            Err(EntropyError)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Scenario {
        Valid,
        ChangedSignature,
        Interrupted,
    }

    struct ProofTransport {
        replay: Replay,
        interrupt: bool,
    }

    impl Transport for ProofTransport {
        fn exchange(
            &mut self,
            command: &[u8],
            response: &mut [u8],
        ) -> Result<usize, TransportError> {
            if self.interrupt && command.starts_with(&[0x00, 0x87]) {
                panic!("transport interrupted the final challenge fragment");
            }
            self.replay.exchange(command, response)
        }
    }

    fn prove(padding: NexgenPadding, route: NexgenRoute, scenario: Scenario) {
        let root =
            PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"))
                .join("twic/synthetic/nexgen");
        let encoded = std::fs::read(root.join("card.der")).unwrap();
        let certificate = parse_certificate(&encoded);
        let filename = match padding {
            NexgenPadding::Pkcs1v15 => "key-proof-pkcs1v15.txt",
            NexgenPadding::Pss => "key-proof-pss.txt",
        };
        let transcript = std::fs::read_to_string(root.join(filename)).unwrap();
        let [seed, salt, digest, first, last, head, mut tail] =
            <[Vec<u8>; 7]>::try_from(transcript.lines().map(hex).collect::<Vec<_>>()).unwrap();
        assert_eq!(seed.len(), 127);
        assert_eq!(
            salt.len(),
            if padding == NexgenPadding::Pss { 32 } else { 0 }
        );
        let entropy_data = if salt.is_empty() {
            vec![seed]
        } else {
            vec![seed, salt]
        };
        if scenario == Scenario::ChangedSignature {
            tail[0] ^= 1;
        }
        let select = match route {
            NexgenRoute::TwicApplication => (
                hex("00a4040009a0000003672000000100"),
                hex("61144f0ba00000036720000001010379054f03a000007f660802020400020208009000"),
            ),
            NexgenRoute::PivAlternate => (
                hex("00a404000ba00000030800001000010000"),
                hex("61144f0ba00000030800001000010079054f03a000009000"),
            ),
        };
        let exchanges = vec![
            select,
            (first, hex("9000")),
            (last, head),
            (hex("00c0000008"), tail),
        ];
        let mut transport = ProofTransport {
            replay: Replay(exchanges.into_iter()),
            interrupt: scenario == Scenario::Interrupted,
        };
        let mut entropy = FixtureEntropy(entropy_data.iter());
        let mut crypto = NativeVerifier::default();
        let mut work = WorkBudget::new(1_000_000);
        let mut workspace = Workspace::new();
        {
            let mut link_workspace = LinkWorkspace::new();
            let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
            let mut link = Link::new(
                &mut link_workspace,
                &mut transport,
                &mut command,
                link_options(),
            )
            .unwrap();
            let mut response = [0; 512];
            let other_route = match route {
                NexgenRoute::TwicApplication => {
                    link.select_twic(TwicCompatibility::Strict, &mut response)
                        .unwrap();
                    NexgenRoute::PivAlternate
                }
                NexgenRoute::PivAlternate => {
                    link.select_piv(&mut response).unwrap();
                    NexgenRoute::TwicApplication
                }
            };
            let request = |route| NexgenRequest {
                certificate: &certificate,
                route,
                padding,
            };
            assert_eq!(
                link.prove_twic_nexgen_key(
                    request(other_route),
                    &mut entropy,
                    &mut workspace,
                    &mut work,
                    |_, _, _| panic!("wrong application invoked the verifier")
                ),
                Err(CardError::Refused),
            );
            assert_eq!(work.remaining(), 1_000_000);
            assert_eq!(entropy.0.len(), entropy_data.len());
            let mut limited = WorkBudget::new(253);
            assert_eq!(
                link.prove_twic_nexgen_key(
                    request(route),
                    &mut entropy,
                    &mut workspace,
                    &mut limited,
                    |_, _, _| panic!("exhausted proof invoked the verifier")
                ),
                Err(CardError::Library(Error::Limit)),
            );
            assert_eq!(entropy.0.len(), entropy_data.len());
            let mut failed = WorkBudget::new(1_000_000);
            assert_eq!(
                link.prove_twic_nexgen_key(
                    request(route),
                    &mut FailingEntropy,
                    &mut workspace,
                    &mut failed,
                    |_, _, _| panic!("failed entropy invoked the verifier"),
                ),
                Err(CardError::Library(Error::Entropy)),
            );
            assert_eq!(failed.remaining(), 1_000_000 - 127);
            if scenario == Scenario::Interrupted {
                let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    link.prove_twic_nexgen_key(
                        request(route),
                        &mut entropy,
                        &mut workspace,
                        &mut work,
                        |_, _, _| panic!("signature verification ran after interrupted transport"),
                    )
                }));
                assert!(interrupted.is_err());
                assert!(link.select_piv(&mut response).is_err());
                drop(link);
                assert_eq!(transport.replay.0.len(), 2);
                return;
            }
            let mut attempts = 0;
            let result = link.prove_twic_nexgen_key(
                request(route),
                &mut entropy,
                &mut workspace,
                &mut work,
                |signed, key, budget| {
                    attempts += 1;
                    assert_eq!(signed.digest, digest);
                    assert_eq!(*key, certificate.public_key());
                    crypto.verify_digest(signed, key, budget)
                },
            );
            assert_eq!(
                result,
                if scenario == Scenario::ChangedSignature {
                    Err(CardError::Library(Error::Invalid))
                } else {
                    Ok(())
                }
            );
            assert_eq!(attempts, 1);
        }
        assert_eq!(entropy.0.len(), 0);
        assert_eq!(transport.replay.0.len(), 0);
    }

    #[test]
    fn legacy_application_refuses_before_work_or_entropy() {
        let select = (
            hex("00a4040009a0000003672000000100"),
            hex("61164f0ba00000036720000001010179074f05a0000003677f660802020400020208009000"),
        );
        let mut replay = Replay(vec![select].into_iter());
        let mut link_workspace = LinkWorkspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut link = Link::new(
            &mut link_workspace,
            &mut replay,
            &mut command,
            link_options(),
        )
        .unwrap();
        link.select_twic(TwicCompatibility::Strict, &mut [0; 64])
            .unwrap();
        let encoded = x509_fixture::certificate(1);
        let mut work = WorkBudget::new(4096);
        assert_eq!(
            link.prove_twic_nexgen_key(
                NexgenRequest {
                    certificate: &parse_certificate(&encoded),
                    route: NexgenRoute::TwicApplication,
                    padding: NexgenPadding::Pkcs1v15,
                },
                &mut NoEntropy,
                &mut Workspace::new(),
                &mut work,
                |_, _, _| panic!("Legacy proof invoked the verifier"),
            ),
            Err(CardError::Library(Error::Unsupported)),
        );
        assert_eq!(work.remaining(), 4096);
    }

    #[test]
    #[ignore = "replays a checked-in synthetic TWIC NEXGEN vector"]
    fn interrupted_challenge_stops_the_link() {
        prove(
            NexgenPadding::Pss,
            NexgenRoute::TwicApplication,
            Scenario::Interrupted,
        );
    }

    #[test]
    #[ignore = "replays checked-in synthetic TWIC NEXGEN vectors"]
    fn hashes_a_full_challenge_with_each_padding_and_route() {
        prove(
            NexgenPadding::Pkcs1v15,
            NexgenRoute::TwicApplication,
            Scenario::Valid,
        );
        prove(
            NexgenPadding::Pss,
            NexgenRoute::PivAlternate,
            Scenario::Valid,
        );
        prove(
            NexgenPadding::Pss,
            NexgenRoute::TwicApplication,
            Scenario::ChangedSignature,
        );
    }
}
