// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "twic-legacy-authenticate-live",
    tc_capability = "piv-key-proof-rsa2048-pkcs1v15",
    tc_capability = "x509-trust-anchor-info",
    tc_capability = "x509-path-discover",
    tc_capability = "x509-signature-native-message",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256"
))]

use std::{fs, path::PathBuf};
use tiny_crypto_rust::{
    cms::path::{
        trust::{Options as CmsOptions, Scratch as CmsScratch},
        SignerWorkspace,
    },
    piv::{
        key_proof,
        legacy_authentication::{
            AuthenticationError, Cancellation, Execution, LiveReads, Policy, Scratch,
        },
        CardError, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport,
        TransportError, TwicCompatibility, SHORT_COMMAND_SCRATCH_BYTES,
    },
    tlv::Limits,
    twic_ccl::{Publication, SnapshotSlot, SnapshotStore},
    x509::{
        crl_index::{Index, RecordSlot},
        path::{
            AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage,
            PathWorkspace, SearchWorkspace,
        },
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{Context, Evidence, EvidencePolicy},
        trust_anchor::TrustAnchors,
        CertificateWorkspace, NativeVerifier, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Entropy, EntropyError, Error,
};
#[cfg(tc_legacy_live_biometric)]
use tiny_crypto_rust::{
    credentials::twic::PrivacyKey,
    piv::{biometric_authentication::RecordFormat, legacy_authentication::Fingerprint},
};

const LIMITS: Limits = Limits {
    max_input: 8192,
    max_value: 8192,
    max_elements: 256,
    max_depth: 24,
};
const CAPACITY: PathCapacity = PathCapacity {
    frames: 24,
    extension_oids: 32,
    name_scalars: 128,
    name_attributes: 16,
    policy_nodes: 64,
    policy_edges: 128,
    policy_expected: 128,
    policy_mappings: 16,
    policies: 32,
    certificates: 3,
};
const WORK: usize = 100_000_000;
const SECURITY: u16 = 0x9000;
const SECURITY_GET_DATA: &[u8] = b"\x00\xcb\x3f\xff\x05\x5c\x03\xdf\xc1\x0f\x00";

fn directory() -> PathBuf {
    PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"))
        .join("twic/synthetic/legacy")
}

struct Replay {
    exchanges: Vec<(Vec<u8>, Vec<u8>)>,
    position: usize,
    mismatch: bool,
}

impl Replay {
    fn read(name: &str) -> Self {
        let hex = |text: &str| {
            assert_eq!(text.len() % 2, 0);
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
                .collect()
        };
        let exchanges = fs::read_to_string(directory().join(name))
            .unwrap()
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                let (command, response) = line.split_once(' ').unwrap();
                (hex(command), hex(response))
            })
            .collect();
        Self {
            exchanges,
            position: 0,
            mismatch: false,
        }
    }

    fn retain_validation_steps(&mut self) {
        // TPK and follow-up availability probes belong to the native inventory
        // test. The credential route keeps the stored encrypted value.
        self.exchanges.retain(|(command, response)| {
            command != b"\x00\xcb\x3f\xff\x05\x5c\x03\xdf\xc1\x01\x00" || response == &[0x6a, 0x81]
        });
        let security = self.security_step();
        let after_security = security
            + 1
            + self.exchanges[security + 1..]
                .iter()
                .take_while(|(command, _)| command[1] == 0xc0)
                .count();
        let piv_select = after_security
            + self.exchanges[after_security..]
                .iter()
                .position(|(command, _)| command[1] == 0xa4)
                .unwrap();
        // The native transcript probes extra containers outside the required evidence.
        self.exchanges.drain(after_security..piv_select);
        let prove = self
            .exchanges
            .iter()
            .position(|(command, _)| command[1] == 0x87)
            .unwrap();
        let after_proof = prove
            + self.exchanges[prove..]
                .iter()
                .position(|(command, _)| command[1] == 0xcb)
                .unwrap();
        self.exchanges.truncate(after_proof);
    }

    fn security_step(&self) -> usize {
        self.exchanges
            .iter()
            .position(|(command, _)| command == SECURITY_GET_DATA)
            .unwrap()
    }

    fn apply(&mut self, fault: Fault) {
        let start = self.security_step();
        match fault {
            Fault::None | Fault::Listed | Fault::ExpiredAtCompletion => {}
            #[cfg(tc_legacy_live_biometric)]
            Fault::SignedFingerprint | Fault::ShortFingerprint | Fault::WrongPrivacyKey => {}
            #[cfg(tc_legacy_live_biometric)]
            Fault::AlteredFingerprint => {
                let start = self
                    .exchanges
                    .iter()
                    .position(|(command, _)| command.ends_with(b"\xdf\xc1\x03\x00"))
                    .unwrap();
                let (command, response) = &mut self.exchanges[start + 1];
                assert_eq!(command[1], 0xc0);
                assert_eq!(response[4], 0xbc);
                response[16] ^= 1;
            }
            Fault::MissingSecurity => {
                self.exchanges[start].1 = vec![0x6a, 0x82];
                let end = self.exchanges[start + 1..]
                    .iter()
                    .take_while(|(command, _)| command[1] == 0xc0)
                    .count();
                self.exchanges.drain(start + 1..start + 1 + end);
            }
            Fault::MalformedSecurity => {
                let response = &mut self.exchanges[start + 1].1;
                assert_eq!(&response[..2], [0x53, 0x82]);
                assert_eq!(response[4], 0xba);
                // Keep the GET DATA response intact but remove the required map tag.
                response[4] = 0xbb;
            }
            _ => {
                assert!(fault.invalidates_proof());
                let negative = Self::read("apdu-ga-invalid.txt");
                let commands = &negative.exchanges[1..];
                let start = self.exchanges.len() - commands.len();
                for (step, (expected, response)) in self.exchanges[start..].iter_mut().zip(commands)
                {
                    assert_eq!(&step.0, expected);
                    step.1.clone_from(response);
                }
            }
        }
    }
}

impl Transport for Replay {
    fn exchange(&mut self, apdu: &[u8], output: &mut [u8]) -> Result<usize, TransportError> {
        let Some((expected, response)) = self.exchanges.get(self.position) else {
            self.mismatch = true;
            return Err(TransportError);
        };
        if expected != apdu || response.len() > output.len() {
            self.mismatch = true;
            return Err(TransportError);
        }
        self.position += 1;
        output[..response.len()].copy_from_slice(response);
        Ok(response.len())
    }
}

struct FixtureEntropy;

impl Entropy for FixtureEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        if output.len() != 32 {
            return Err(EntropyError);
        }
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = 0x5a ^ index as u8;
        }
        Ok(())
    }
}

fn link_options(interface: Interface) -> LinkOptions {
    LinkOptions::new(interface, LengthFormat::Short, 256.try_into().unwrap())
}

fn date() -> UtcTime {
    UtcTime::new(2026, 9, 9, 0, 0, 0).unwrap()
}

#[derive(Clone, Copy)]
enum Fault {
    None,
    #[cfg(tc_legacy_live_biometric)]
    SignedFingerprint,
    #[cfg(tc_legacy_live_biometric)]
    ShortFingerprint,
    #[cfg(tc_legacy_live_biometric)]
    WrongPrivacyKey,
    #[cfg(tc_legacy_live_biometric)]
    AlteredFingerprint,
    MissingSecurity,
    MalformedSecurity,
    InvalidProof,
    #[cfg(tc_legacy_live_biometric)]
    FingerprintInvalidProof,
    Listed,
    ExpiredAtCompletion,
}

impl Fault {
    fn invalidates_proof(&self) -> bool {
        #[cfg(tc_legacy_live_biometric)]
        if matches!(self, Self::FingerprintInvalidProof) {
            return true;
        }
        matches!(self, Self::InvalidProof)
    }
}

fn replay(interface: Interface, name: &str, fault: Fault) -> Result<(), AuthenticationError> {
    let fixture = directory();
    let read = |name| fs::read(fixture.join(name)).unwrap();
    let mut transcript = Replay::read(name);
    transcript.retain_validation_steps();
    transcript.apply(fault);

    let roots = read("trust-anchors.der");
    let mut parser = CertificateWorkspace::<24, 32>::new();
    let mut anchor = TrustAnchors::new(&roots, LIMITS, &mut parser)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    anchor.allows_crl_signing = true;
    let anchors = [AnchorRecord::new(anchor)];
    let root = read("root.der");
    let issuer = read("issuer.der");
    let candidates = [CertificateDer::new(&issuer), CertificateDer::new(&root)];
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    let root_crl = read("root-crl.der");
    let issuer_crl = read("issuer-crl.der");
    let mut records = [RecordSlot::new(), RecordSlot::new()];
    let mut index = Index::new(&mut records);
    for crl in [&root_crl, &issuer_crl] {
        index
            .push_der(
                crl,
                LIMITS,
                &mut parser,
                &mut tiny_crypto_rust::WorkBudget::new(WORK),
            )
            .unwrap();
    }
    let at = date();
    let path = PathOptions::new(at, LIMITS, 3, LIMITS.max_input, WORK);
    let trust = tiny_crypto_rust::x509::trust::Policy {
        certificate: path,
        revocation: revocation::Options {
            signer_policy: path,
            max_candidate_bytes: LIMITS.max_input,
            delta_policy: DeltaPolicy::CompleteOnly,
            order_policy: OrderPolicy::Number,
            clock_skew_seconds: 0,
            max_age_seconds: 0,
            require_no_rev_avail_evidence: false,
        },
        evidence: EvidencePolicy::Required,
        max_candidates: 8,
    };
    let card = Context::new(source, &index, trust).unwrap();
    let content = Context::new(source, &index, trust).unwrap();
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut held_path = [const { CertificateDer::new(&[]) }; 3];
    let mut revocation = revocation::Workspace::<2, 4, 3, 32>::new();
    let mut signer = SignerWorkspace::<8>::new();
    let mut proof = key_proof::Workspace::new();
    let mut verifier = NativeVerifier::default();

    let now = u64::try_from(at.to_unix_seconds()).unwrap();
    let publication = Publication {
        published_at: now - 10,
        received_at: now - 8,
    };
    let chuid = read("signed-chuid.bin");
    let fascn: [u8; 25] = if matches!(fault, Fault::Listed) {
        // The synthetic container begins 53 <len> 30 19 followed by FASC-N.
        assert_eq!(&chuid[4..6], &[0x30, 0x19]);
        chuid[6..31].try_into().unwrap()
    } else {
        [0x11; 25]
    };
    let mut slots = [SnapshotSlot::new()];
    let store = SnapshotStore::new(&mut slots);
    store
        .prepare(&fascn, 1, publication)
        .unwrap()
        .publish(0)
        .unwrap();
    let snapshot = store.acquire().unwrap();
    let cancellation = Cancellation {
        snapshot: &snapshot,
        max_age: 60,
        minimum_publication: publication.published_at,
        max_reads: 2,
    };

    let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut workspace = LinkWorkspace::new();
    let mut clock_calls = 0;
    let result = {
        let mut link = Link::new(
            &mut workspace,
            &mut transcript,
            &mut command,
            link_options(interface),
        )
        .unwrap();
        let mut response = [0; 256];
        #[cfg(tc_capability = "twic-select")]
        {
            let app = link
                .select_twic(TwicCompatibility::Strict, &mut response)
                .unwrap();
            assert_eq!(app.profile, tiny_crypto_rust::piv::CardProfile::TwicLegacy);
        }
        #[cfg(not(tc_capability = "twic-select"))]
        link.prepare_twic(TwicCompatibility::Strict, &mut response)
            .unwrap();
        let mut twic_signed_chuid = [0; 2048];
        let mut twic_unsigned_chuid = [0; 128];
        let mut twic_fingerprint = [0; 2048];
        let mut twic_security = [0; 1024];
        let mut piv_signed_chuid = [0; 2048];
        let mut piv_certificate = [0; 2048];
        let reads = LiveReads {
            twic_signed_chuid: &mut twic_signed_chuid,
            twic_unsigned_chuid: &mut twic_unsigned_chuid,
            twic_fingerprint: &mut twic_fingerprint,
            twic_security: &mut twic_security,
            piv_signed_chuid: &mut piv_signed_chuid,
            piv_certificate: &mut piv_certificate,
            joined_lds: &mut [],
        };
        let policy = Policy {
            card: &card,
            content: &content,
            cms: CmsOptions {
                verification: Default::default(),
                max_candidate_bytes: LIMITS.max_input,
            },
        };
        let scratch = Scratch::new(
            &mut parser,
            CmsScratch {
                trust: tiny_crypto_rust::x509::trust::Scratch {
                    validation: &mut validation,
                    search: &mut search,
                    held_path: &mut held_path,
                    revocation: &mut revocation,
                },
                signer: &mut signer,
                signature: &mut [],
            },
            &mut proof,
        );
        let execution = Execution {
            signature_work: &mut SignatureBudget::new(WORK),
            proof_work: &mut key_proof::WorkBudget::new(1_000_000),
            entropy: &mut FixtureEntropy,
            now: || {
                clock_calls += 1;
                if clock_calls == 2 && matches!(fault, Fault::ExpiredAtCompletion) {
                    Ok(UtcTime::new(2026, 9, 9, 0, 2, 0).unwrap())
                } else {
                    Ok(at)
                }
            },
        };
        let verify = |input: SignatureInput<'_>,
                      key: &PublicKey<'_>,
                      work: &mut SignatureBudget| match input {
            SignatureInput::Message(message) => verifier.verify_message(message, key, work),
            SignatureInput::Digest(digest) => verifier.verify_digest(digest, key, work),
        };
        #[cfg(tc_legacy_live_biometric)]
        let mut plaintext = [0xa5; 2048];
        #[cfg(tc_legacy_live_biometric)]
        let requested = matches!(
            fault,
            Fault::SignedFingerprint
                | Fault::ShortFingerprint
                | Fault::WrongPrivacyKey
                | Fault::AlteredFingerprint
                | Fault::FingerprintInvalidProof
        );
        #[cfg(tc_legacy_live_biometric)]
        let result = if requested {
            let key = if matches!(fault, Fault::WrongPrivacyKey) {
                PrivacyKey::new(&[0; 16])
            } else {
                let tpk = read("tpk.bin");
                assert_eq!(&tpk[2..4], &[0xc0, 0x10]);
                PrivacyKey::new(tpk[4..20].try_into().unwrap())
            };
            let capacity = if matches!(fault, Fault::ShortFingerprint) {
                1
            } else {
                plaintext.len()
            };
            link.authenticate_twic_legacy_with_fingerprint(
                (reads, Fingerprint::new(&key, &mut plaintext[..capacity])),
                policy,
                cancellation,
                scratch,
                execution,
                verify,
            )
        } else {
            link.authenticate_twic_legacy(reads, policy, cancellation, scratch, execution, verify)
        };
        #[cfg(not(tc_legacy_live_biometric))]
        let result =
            link.authenticate_twic_legacy(reads, policy, cancellation, scratch, execution, verify);
        let result = result.map(|live| {
            let credential = live.credential();
            assert_eq!(credential.card().certificate().der(), read("card.der"));
            assert_eq!(
                credential.card().certificate().evidence(),
                Evidence::Covered
            );
            assert_eq!(
                credential.chuid().chuid().fascn,
                live.piv_chuid().chuid().fascn
            );
            assert_eq!(credential.publication(), publication);
            #[cfg(tc_legacy_live_biometric)]
            if requested {
                let fingerprint = live.fingerprint().expect("verified signed fingerprint");
                assert_eq!(fingerprint.format(), RecordFormat::FingerprintTemplate);
                assert_eq!(
                    fingerprint.signer().der(),
                    credential.chuid().signer().der()
                );
                assert!(fingerprint.record().starts_with(b"FMR\0"));
            } else {
                assert!(live.fingerprint().is_none());
            }
        });
        #[cfg(tc_legacy_live_biometric)]
        if matches!(fault, Fault::ShortFingerprint | Fault::AlteredFingerprint) {
            assert!(plaintext.iter().all(|&byte| byte == 0xa5));
        }
        // A failure after decryption leaves no record behind.
        #[cfg(tc_legacy_live_biometric)]
        if matches!(fault, Fault::FingerprintInvalidProof) {
            assert!(!plaintext.windows(4).any(|window| window == b"FMR\0"));
        }
        result
    };
    assert!(
        !transcript.mismatch,
        "unexpected APDU at {}",
        transcript.position
    );
    if result.is_ok() || fault.invalidates_proof() || matches!(fault, Fault::ExpiredAtCompletion) {
        assert_eq!(transcript.position, transcript.exchanges.len());
    }
    #[cfg(tc_legacy_live_biometric)]
    if matches!(
        fault,
        Fault::ShortFingerprint | Fault::WrongPrivacyKey | Fault::AlteredFingerprint
    ) {
        assert_eq!(transcript.exchanges[transcript.position].0[1], 0x87);
    }
    assert_eq!(
        clock_calls,
        if result.is_ok() || matches!(fault, Fault::ExpiredAtCompletion) {
            2
        } else {
            1
        }
    );
    result
}

#[test]
#[ignore = "requires the checked-out Legacy TWIC transcripts"]
fn verifies_the_legacy_card_on_both_interfaces() {
    assert_eq!(
        replay(Interface::Contact, "apdu-contact.txt", Fault::None),
        Ok(())
    );
    assert_eq!(
        replay(Interface::Contactless, "apdu-contactless.txt", Fault::None),
        Ok(())
    );
}

#[cfg(tc_legacy_live_biometric)]
#[test]
#[ignore = "requires the synthetic Legacy TWIC fingerprint replay"]
fn verifies_the_signed_stored_fingerprint_without_an_extra_apdu() {
    assert_eq!(
        replay(
            Interface::Contactless,
            "apdu-contactless.txt",
            Fault::FingerprintInvalidProof
        ),
        Err(AuthenticationError::Proof(CardError::Library(
            Error::Invalid
        )))
    );
    for (interface, transcript) in [
        (Interface::Contact, "apdu-contact.txt"),
        (Interface::Contactless, "apdu-contactless.txt"),
    ] {
        assert_eq!(
            replay(interface, transcript, Fault::SignedFingerprint),
            Ok(())
        );
    }
    for (fault, error) in [
        (Fault::ShortFingerprint, Error::Limit),
        (Fault::WrongPrivacyKey, Error::Invalid),
    ] {
        assert_eq!(
            replay(Interface::Contact, "apdu-contact.txt", fault),
            Err(AuthenticationError::Biometric {
                container: 0x2003,
                error
            })
        );
    }
    assert_eq!(
        replay(
            Interface::Contact,
            "apdu-contact.txt",
            Fault::AlteredFingerprint
        ),
        Err(AuthenticationError::Digest {
            container: 0x2003,
            error: Error::Invalid
        })
    );
}

#[test]
#[ignore = "requires the checked-out Legacy TWIC transcript"]
fn rejects_missing_or_malformed_required_security_object() {
    assert_eq!(
        replay(
            Interface::Contact,
            "apdu-contact.txt",
            Fault::MissingSecurity
        ),
        Err(AuthenticationError::Read {
            container: SECURITY,
            error: CardError::Status(0x6a82)
        })
    );
    assert_eq!(
        replay(
            Interface::Contact,
            "apdu-contact.txt",
            Fault::MalformedSecurity
        ),
        Err(AuthenticationError::Security(Error::Invalid))
    );
}

#[test]
#[ignore = "requires the checked-out Legacy TWIC proof fixture"]
fn rejects_a_cancelled_card_and_an_invalid_proof() {
    assert_eq!(
        replay(
            Interface::Contactless,
            "apdu-contactless.txt",
            Fault::Listed
        ),
        Err(AuthenticationError::Cancelled)
    );
    assert_eq!(
        replay(
            Interface::Contactless,
            "apdu-contactless.txt",
            Fault::InvalidProof
        ),
        Err(AuthenticationError::Proof(CardError::Library(
            Error::Invalid
        )))
    );
}

#[test]
#[ignore = "requires the checked-out Legacy TWIC proof fixture"]
fn rechecks_ccl_freshness_after_the_proof() {
    assert_eq!(
        replay(
            Interface::Contactless,
            "apdu-contactless.txt",
            Fault::ExpiredAtCompletion
        ),
        Err(AuthenticationError::Cancellation(
            tiny_crypto_rust::twic_ccl::CclError::Stale
        ))
    );
}
