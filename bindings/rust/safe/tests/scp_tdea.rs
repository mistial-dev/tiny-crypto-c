// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_scp01, tc_scp02))]

#[cfg(any(
    all(tc_capability = "scp01-host", tc_capability = "scp01-card"),
    all(tc_capability = "scp02-host", tc_capability = "scp02-card")
))]
use core::num::NonZeroUsize;

#[cfg(tc_scp_tdea_card)]
use tiny_crypto_rust::apdu::Command;
#[cfg(any(
    all(tc_capability = "scp01-host", tc_capability = "scp01-card"),
    all(tc_capability = "scp02-host", tc_capability = "scp02-card")
))]
use tiny_crypto_rust::apdu::{
    Channel, ChannelOptions, LengthFormat, SecureExchangeScratch, Transport, TransportError,
};
use tiny_crypto_rust::apdu::{Response, StatusWord};
#[cfg(tc_scp01)]
use tiny_crypto_rust::scp_tdea::scp01;
#[cfg(tc_scp02)]
use tiny_crypto_rust::scp_tdea::scp02;
#[cfg(tc_scp_tdea_card)]
use tiny_crypto_rust::scp_tdea::CardAuthentication;
#[cfg(tc_scp_tdea_host)]
use tiny_crypto_rust::scp_tdea::HostAuthentication;
use tiny_crypto_rust::scp_tdea::SecurityLevel;
#[cfg(all(tc_capability = "scp02-host", tc_capability = "scp02-card"))]
use tiny_crypto_rust::scp_tdea::{Card, Host, Implicit};
use tiny_crypto_rust::scp_tdea::{Explicit, Keys, SessionStorage, Workspace};
use tiny_crypto_rust::Error;

const KEY: [u8; 16] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
];
const HOST: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
#[cfg(tc_scp01)]
const CARD01: [u8; 8] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33];
#[cfg(tc_scp02)]
const CARD02: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11];
#[cfg(tc_scp02)]
const COUNTER: [u8; 2] = [0, 1];

fn keys(implementation: u8) -> Keys<'static> {
    Keys {
        implementation,
        encryption: &KEY,
        mac: &KEY,
    }
}

// Both protocols run the same role-specific assertions, including in
// profiles that omit the other half of the exchange.
macro_rules! check_proofs {
    ($host:literal, $card:literal, $inputs:expr, $key:expr, $proof:expr, $auth:expr, $fixture:expr) => {{
        let challenges = $inputs;
        let enc = $key;
        let mut scratch = Workspace::new();
        let host_proof: &[u8; 8] = $auth[..8].try_into().unwrap();
        #[cfg(tc_capability = $host)]
        {
            challenges
                .verify_card_cryptogram(&mut scratch, enc, &$proof)
                .unwrap();
            assert_eq!(
                challenges.verify_card_cryptogram(&mut scratch, enc, host_proof),
                Err(Error::Invalid)
            );
            assert_eq!(
                challenges.host_cryptogram(&mut scratch, enc).unwrap(),
                *host_proof
            );
            check_host_abort($fixture, &$proof);
            check_activation_refusals($fixture, &$proof);
        }
        #[cfg(tc_capability = $card)]
        {
            assert_eq!(
                challenges.card_cryptogram(&mut scratch, enc).unwrap(),
                $proof
            );
            challenges
                .verify_host_cryptogram(&mut scratch, enc, host_proof)
                .unwrap();
            assert_eq!(
                challenges.verify_host_cryptogram(&mut scratch, enc, &$proof),
                Err(Error::Invalid)
            );
            check_card_abort($fixture, &$auth);
        }
        #[cfg(all(tc_capability = $host, tc_capability = $card))]
        check_exchange($fixture, $proof, $auth);
    }};
}

#[cfg(tc_scp01)]
#[test]
fn scp01_proofs_and_session_keys() {
    let proof = [0xd9, 0x06, 0x0a, 0x3c, 0x0d, 0x22, 0x9b, 0x55];
    let auth = [
        0x05, 0x96, 0x49, 0xb4, 0x9d, 0xdc, 0xea, 0x97, 0x28, 0xa6, 0x82, 0x0f, 0xf9, 0xc4, 0x47,
        0xe4,
    ];
    let fixture = || Explicit::Scp01 {
        keys: keys(0x15),
        host: &HOST,
        card: &CARD01,
    };
    assert_eq!(scp01::check_implementation(0x15), Ok(()));
    assert_eq!(scp01::check_implementation(0xff), Err(Error::Unsupported));
    let mut scratch = Workspace::new();
    let mut storage = scp01::KeyStorage::new();
    let challenges = scp01::Challenges {
        host: &HOST,
        card: &CARD01,
    };
    let derived = storage
        .derive(&mut scratch, &KEY, &KEY, challenges)
        .unwrap();
    assert_eq!(
        derived.encryption,
        &[
            0x26, 0x0c, 0x30, 0x98, 0xa9, 0xde, 0xce, 0x2a, 0xab, 0x17, 0x6c, 0xf0, 0xa4, 0xd1,
            0xaf, 0xe0
        ]
    );
    assert_eq!(derived.command_mac, derived.encryption);
    check_proofs!(
        "scp01-host",
        "scp01-card",
        challenges,
        derived.encryption,
        proof,
        auth,
        fixture
    );
    storage.clear();
}

#[cfg(tc_scp02)]
#[test]
fn scp02_proofs_and_session_keys() {
    let proof = [0x9f, 0xb4, 0xa9, 0x22, 0x70, 0x81, 0xe1, 0xd0];
    let auth = [
        0x77, 0x40, 0x51, 0xb3, 0x2e, 0x61, 0xe0, 0x46, 0x22, 0xbf, 0x4e, 0x93, 0xd8, 0xc1, 0x83,
        0x34,
    ];
    let fixture = || Explicit::Scp02 {
        keys: keys(0x35),
        data_encryption: &KEY,
        host: &HOST,
        card: &CARD02,
        sequence_counter: &COUNTER,
    };
    assert_eq!(scp02::check_implementation(0x35), Ok(()));
    assert_eq!(scp02::check_implementation(0xff), Err(Error::Unsupported));
    let mut scratch = Workspace::new();
    let mut storage = scp02::KeyStorage::new();
    let challenges = scp02::Challenges {
        host: &HOST,
        sequence_counter: &COUNTER,
        card: &CARD02,
    };
    let derived = storage
        .derive(&mut scratch, &KEY, &KEY, &KEY, &COUNTER)
        .unwrap();
    assert_eq!(
        derived.encryption,
        &[
            0x25, 0xc9, 0x79, 0x4a, 0x12, 0x05, 0xff, 0x24, 0x4f, 0x5f, 0xa0, 0x37, 0x8d, 0x2f,
            0x8d, 0x59
        ]
    );
    assert_eq!(
        derived.command_mac,
        &[
            0x9b, 0xed, 0x98, 0x89, 0x15, 0x80, 0xc3, 0xb2, 0x45, 0xfe, 0x9e, 0xc5, 0x8b, 0xfa,
            0x8d, 0x2a
        ]
    );
    // Independent OpenSSL DES-EDE-CBC result for 0102 || counter || 12 zero bytes.
    assert_eq!(
        derived.response_mac,
        &[
            0x8e, 0xb6, 0xcf, 0x25, 0xba, 0x4d, 0xec, 0xd8, 0x20, 0xbf, 0x4e, 0x9f, 0xa6, 0x16,
            0xc5, 0x0a
        ]
    );
    assert_eq!(
        derived.data_encryption,
        &[
            0x0e, 0x51, 0xfd, 0xf1, 0x96, 0x14, 0x1f, 0x22, 0x7a, 0x57, 0xbd, 0x15, 0x40, 0x12,
            0xfd, 0x39
        ]
    );
    check_proofs!(
        "scp02-host",
        "scp02-card",
        challenges,
        derived.encryption,
        proof,
        auth,
        fixture
    );
    storage.clear();
}

fn accepted() -> Response<'static> {
    Response::from_parts(&[], StatusWord::from_bytes([0x90, 0]))
}

#[cfg(tc_scp_tdea_host)]
fn check_host_abort(fixture: fn() -> Explicit<'static>, proof: &[u8; 8]) {
    let mut storage = SessionStorage::new();
    let host = HostAuthentication::begin(&mut storage, fixture(), proof).unwrap();
    let (pending, _) = host
        .external_authenticate(0x84, SecurityLevel::CommandEncryption)
        .unwrap();
    pending.finish(accepted()).unwrap().abort();
    let host = HostAuthentication::begin(&mut storage, fixture(), proof).unwrap();
    core::mem::forget(host);
    let mut relocated = Box::new(storage);
    relocated.clear();
    HostAuthentication::begin(&mut relocated, fixture(), proof).unwrap();
}

/// Activation refused before anything is sent hands the handshake back, and
/// the same handshake then authenticates on a channel that can send.
#[cfg(tc_scp_tdea_host)]
fn check_activation_refusals(fixture: fn() -> Explicit<'static>, proof: &[u8; 8]) {
    use core::num::NonZeroUsize;
    use tiny_crypto_rust::{
        apdu::{Channel, ChannelOptions, LengthFormat, Transport, TransportError},
        TransitionError,
    };

    struct Accept(usize);
    impl Transport for Accept {
        fn exchange(
            &mut self,
            _command: &[u8],
            response: &mut [u8],
        ) -> Result<usize, TransportError> {
            self.0 += 1;
            response[..2].copy_from_slice(&[0x90, 0]);
            Ok(2)
        }
    }
    fn refused<T>(
        result: Result<T, TransitionError<HostAuthentication<'_>>>,
        expected: Error,
    ) -> HostAuthentication<'_> {
        match result {
            Err(TransitionError::Rejected { state, error }) => {
                assert_eq!(error, expected);
                state
            }
            _ => panic!("expected a refusal that keeps the handshake"),
        }
    }

    let mut storage = SessionStorage::new();
    let mut transport = Accept(0);
    let mut channel_scratch = [0; 261];
    let mut options = ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(1).unwrap());
    // EXTERNAL AUTHENTICATE is a header, Lc and 16 bytes.
    options.limits.command_bytes = NonZeroUsize::new(20);
    let mut narrow = Channel::new(&mut transport, &mut channel_scratch, options).unwrap();
    let host = HostAuthentication::begin(&mut storage, fixture(), proof).unwrap();
    let level = SecurityLevel::CommandMac;
    let host = refused(host.activate_over(&mut narrow, 0x84, level), Error::Limit);
    assert_eq!(narrow.exchanges_left(), 1);
    drop(narrow);

    options.limits.command_bytes = None;
    let mut channel = Channel::new(&mut transport, &mut channel_scratch, options).unwrap();
    // A class byte without secure messaging is refused before the handshake advances.
    let host = refused(
        host.activate_over(&mut channel, 0x00, level),
        Error::Argument,
    );
    let host = match host.external_authenticate(0x00, level) {
        Err(TransitionError::Rejected { state, .. }) => state,
        _ => panic!("expected a refusal that keeps the handshake"),
    };
    assert_eq!(channel.exchanges_left(), 1);
    host.activate_over(&mut channel, 0x84, level)
        .unwrap()
        .abort();
    drop(channel);
    assert_eq!(transport.0, 1);
}

#[cfg(tc_scp_tdea_card)]
fn check_card_abort(fixture: fn() -> Explicit<'static>, auth: &[u8; 16]) {
    let mut storage = SessionStorage::new();
    let (card, _) = CardAuthentication::begin(&mut storage, fixture()).unwrap();
    card.accept(Command::new(0x84, 0x82, [3, 0]).with_data(auth))
        .unwrap()
        .abort();
    CardAuthentication::begin(&mut storage, fixture()).unwrap();
}

#[cfg(any(
    all(tc_capability = "scp01-host", tc_capability = "scp01-card"),
    all(tc_capability = "scp02-host", tc_capability = "scp02-card")
))]
fn check_exchange(fixture: fn() -> Explicit<'static>, proof: [u8; 8], auth: [u8; 16]) {
    let mut a = SessionStorage::new();
    let mut b = SessionStorage::new();
    let (card, card_proof) = CardAuthentication::begin(&mut b, fixture()).unwrap();
    assert_eq!(card_proof, proof);
    let host = HostAuthentication::begin(&mut a, fixture(), &card_proof).unwrap();
    let (host, external) = host
        .external_authenticate(0x84, SecurityLevel::CommandEncryption)
        .unwrap();
    assert_eq!(external.command().data(), auth);
    let mut card = card.accept(external.command()).unwrap();
    let mut host = host.finish(accepted()).unwrap();
    #[cfg(all(tc_capability = "scp02-host", tc_capability = "scp02-card"))]
    assert_eq!(host.data_encryption_key(), card.data_encryption_key());

    let command = Command::new(0x80, 0xca, [0, 0]).with_data(b"card data");
    let mut wire = [0; 64];
    let mut encoded = [0; 64];
    let mut plaintext = [0xa5; 32];
    assert_eq!(host.protect(&command, &mut wire[..5]), Err(Error::Limit));
    let length = encode(&host.protect(&command, &mut wire).unwrap(), &mut encoded);
    let decoded = card.unprotect(&encoded[..length], &mut plaintext).unwrap();
    assert_eq!(decoded, command);
    let length = encode(&host.protect(&command, &mut wire).unwrap(), &mut encoded);
    encoded[length - 1] ^= 1;
    plaintext.fill(0xa5);
    assert_eq!(
        card.unprotect(&encoded[..length], &mut plaintext),
        Err(Error::Invalid)
    );
    assert_eq!(plaintext, [0xa5; 32]);
    drop((host, card));
    check_channel_refusals(fixture);
}

/// A channel that cannot send the protected command refuses it before the
/// MAC chain advances, so the card still accepts the command sent afterwards.
#[cfg(any(
    all(tc_capability = "scp01-host", tc_capability = "scp01-card"),
    all(tc_capability = "scp02-host", tc_capability = "scp02-card")
))]
fn check_channel_refusals(fixture: fn() -> Explicit<'static>) {
    // Header, Lc, the data with its padding and the MAC.
    for (security, wire_bytes) in [
        (SecurityLevel::CommandMac, 4 + 1 + 9 + 8),
        (SecurityLevel::CommandEncryption, 4 + 1 + 16 + 8),
    ] {
        let mut a = SessionStorage::new();
        let mut b = SessionStorage::new();
        let (card, card_proof) = CardAuthentication::begin(&mut b, fixture()).unwrap();
        let host = HostAuthentication::begin(&mut a, fixture(), &card_proof).unwrap();
        let (host, external) = host.external_authenticate(0x84, security).unwrap();
        let mut card = card.accept(external.command()).unwrap();
        let mut host = host.finish(accepted()).unwrap();
        let command = Command::new(0x80, 0xca, [0, 0]).with_data(b"card data");
        let mut scratch = SecureExchangeScratch {
            command: &mut [0; 64],
            response: &mut [0; 32],
        };
        let mut output = [0; 32];
        let mut transport = Recorder::default();
        let mut channel_scratch = [0; 261];
        let options = |exchanges, command_bytes| {
            let mut options =
                ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(exchanges).unwrap());
            options.limits.command_bytes = NonZeroUsize::new(command_bytes);
            options
        };

        let mut channel =
            Channel::new(&mut transport, &mut channel_scratch, options(1, 261)).unwrap();
        channel
            .exchange_proprietary(&Command::new(0x80, 0xca, [0, 0]), &mut output)
            .unwrap();
        assert_eq!(
            host.exchange(&mut channel, &command, &mut scratch, &mut output),
            Err(Error::Limit)
        );
        drop(channel);

        let mut channel = Channel::new(
            &mut transport,
            &mut channel_scratch,
            options(1, wire_bytes - 1),
        )
        .unwrap();
        assert_eq!(
            host.exchange(&mut channel, &command, &mut scratch, &mut output),
            Err(Error::Limit)
        );
        assert_eq!(channel.exchanges_left(), 1);
        drop(channel);

        let mut channel =
            Channel::new(&mut transport, &mut channel_scratch, options(1, wire_bytes)).unwrap();
        let mut short = SecureExchangeScratch {
            command: &mut [0; 64],
            response: &mut [0; 1],
        };
        assert_eq!(
            host.exchange(&mut channel, &command, &mut short, &mut output),
            Err(Error::Limit)
        );
        host.exchange(&mut channel, &command, &mut scratch, &mut output)
            .unwrap();
        drop(channel);

        // The first transmission only exhausted the first channel.
        assert_eq!(transport.0.len(), 2);
        assert_eq!(transport.0[1].len(), wire_bytes);
        let mut plaintext = [0; 32];
        assert_eq!(card.unprotect(&transport.0[1], &mut plaintext), Ok(command));
    }
}

/// Keeps every transmitted command and answers each with 9000.
#[cfg(any(
    all(tc_capability = "scp01-host", tc_capability = "scp01-card"),
    all(tc_capability = "scp02-host", tc_capability = "scp02-card")
))]
#[derive(Default)]
struct Recorder(Vec<Vec<u8>>);

#[cfg(any(
    all(tc_capability = "scp01-host", tc_capability = "scp01-card"),
    all(tc_capability = "scp02-host", tc_capability = "scp02-card")
))]
impl Transport for Recorder {
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.0.push(command.to_vec());
        response[..2].copy_from_slice(&[0x90, 0]);
        Ok(2)
    }
}

/// The bytes a transport sends for a protected command, including any Le.
#[cfg(any(
    all(tc_capability = "scp01-host", tc_capability = "scp01-card"),
    all(tc_capability = "scp02-host", tc_capability = "scp02-card")
))]
fn encode(command: &Command<'_>, output: &mut [u8]) -> usize {
    command
        .encode_proprietary(LengthFormat::Short, output)
        .unwrap()
        .len()
}

#[cfg(all(tc_capability = "scp02-host", tc_capability = "scp02-card"))]
#[test]
fn scp02_implicit_and_response_mac() {
    fn implicit() -> Implicit<'static> {
        Implicit {
            keys: keys(0x3a),
            data_encryption: &KEY,
            sequence_counter: &[0, 1],
            application_aid: &[0xa0, 0, 0, 0, 3],
        }
    }
    for (status_word, corrupt) in [(0x9000, false), (0x9000, true), (0x6985, false)] {
        let mut a = SessionStorage::new();
        let mut b = SessionStorage::new();
        let mut host = Host::implicit(&mut a, implicit()).unwrap();
        let mut card = Card::implicit(&mut b, implicit()).unwrap();
        let mut wire = [0; 64];
        let mut plaintext = [0; 32];
        let mut encoded = [0; 64];
        let begin = Command::new(0x80, 0x7a, [0x10, 1]).with_data(&[0]);
        let length = encode(&host.protect(&begin, &mut wire).unwrap(), &mut encoded);
        let decoded = card.unprotect(&encoded[..length], &mut plaintext).unwrap();
        host.begin_response_mac(begin).unwrap();
        card.begin_response_mac(decoded).unwrap();
        let query = Command::new(0x80, 0xca, [0, 0x42]);
        let mut reply = [0; 32];
        let protected = card
            .protect_response(
                &query,
                Response::from_parts(b"reply", StatusWord::from_bytes([0x90, 0])),
                &mut reply,
            )
            .unwrap();
        let mut clear = [0; 32];
        let reply = host
            .unprotect_response(&query, protected, &mut clear)
            .unwrap();
        assert_eq!(reply.status().to_bytes(), [0x90, 0]);
        assert_eq!(reply.data(), b"reply");

        let end = Command::new(0x80, 0x78, [0, 3]);
        let length = encode(&host.protect(&end, &mut wire).unwrap(), &mut encoded);
        let decoded = card.unprotect(&encoded[..length], &mut plaintext).unwrap();
        let mut mac = card.end_response_mac(decoded).unwrap();
        if corrupt {
            mac[0] ^= 1;
        }
        let received = if status_word == 0x9000 { &mac[..] } else { &[] };
        let response = Response::from_parts(
            received,
            StatusWord::from_bytes(u16::to_be_bytes(status_word)),
        );
        let ended = host.finish_response_mac(&end, response);
        if status_word == 0x9000 && !corrupt {
            ended.unwrap();
        } else {
            assert_eq!(ended, Err(Error::Invalid));
            assert_eq!(host.protect(&end, &mut wire), Err(Error::Invalid));
        }
    }
}

#[cfg(tc_capability = "scp02-card")]
#[test]
fn scp02_card_challenge_matches_independent_retail_mac() {
    let mut storage = SessionStorage::new();
    let aid = [0xa0, 0, 0, 0, 3, 0, 0, 0];
    assert_eq!(
        storage.derive_scp02_card_challenge(&KEY, &aid),
        Ok([0xb6, 0xad, 0x9a, 0x63, 0x97, 0x2f])
    );
    assert_eq!(
        storage.derive_scp02_card_challenge(&KEY, &aid[..4]),
        Err(Error::Argument)
    );
}
