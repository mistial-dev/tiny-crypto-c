// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(feature = "scp01", feature = "scp02"))]

use tiny_crypto_rust::scp_tdea::{
    Card, CardAuthentication, Command, Explicit, Host, HostAuthentication, Implicit, Keys,
    SessionStorage,
};
use tiny_crypto_rust::Error;

const KEY: [u8; 16] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
];
const HOST: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
const CARD01: [u8; 8] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33];
const CARD02: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11];

fn keys(implementation: u8) -> Keys<'static> {
    Keys {
        implementation,
        encryption: &KEY,
        mac: &KEY,
    }
}

fn fixture(scp02: bool) -> Explicit<'static> {
    if scp02 {
        Explicit::Scp02 {
            keys: keys(0x35),
            data_encryption: &KEY,
            host: &HOST,
            card: &CARD02,
            sequence_counter: &[0, 1],
        }
    } else {
        Explicit::Scp01 {
            keys: keys(0x15),
            host: &HOST,
            card: &CARD01,
        }
    }
}

#[test]
fn explicit_sessions_match_known_handshakes_and_reject_changed_commands() {
    for (scp02, proof, auth) in [
        (
            false,
            [0xd9, 0x06, 0x0a, 0x3c, 0x0d, 0x22, 0x9b, 0x55],
            [
                0x05, 0x96, 0x49, 0xb4, 0x9d, 0xdc, 0xea, 0x97, 0x28, 0xa6, 0x82, 0x0f, 0xf9, 0xc4,
                0x47, 0xe4,
            ],
        ),
        (
            true,
            [0x9f, 0xb4, 0xa9, 0x22, 0x70, 0x81, 0xe1, 0xd0],
            [
                0x77, 0x40, 0x51, 0xb3, 0x2e, 0x61, 0xe0, 0x46, 0x22, 0xbf, 0x4e, 0x93, 0xd8, 0xc1,
                0x83, 0x34,
            ],
        ),
    ] {
        let mut a = SessionStorage::new();
        let mut b = SessionStorage::new();
        let (card, card_proof) = CardAuthentication::begin(&mut b, fixture(scp02)).unwrap();
        assert_eq!(card_proof, proof);
        let host = HostAuthentication::begin(&mut a, fixture(scp02), &card_proof).unwrap();
        let (host, external) = host.external_authenticate(0x84, 3).unwrap();
        assert_eq!(external.command().data, auth);
        let mut card = card.accept(external.command()).unwrap();
        let mut host = host.finish(0x9000).unwrap();

        let command = Command {
            header: [0x80, 0xca, 0, 0],
            data: b"card data",
        };
        let mut wire = [0; 64];
        let mut plaintext = [0xa5; 32];
        assert_eq!(host.protect(command, &mut wire[..5]), Err(Error::Limit));
        let secured = host.protect(command, &mut wire).unwrap();
        assert_eq!(card.unprotect(secured, &mut plaintext).unwrap(), command);
        let length = host.protect(command, &mut wire).unwrap().len();
        wire[length - 1] ^= 1;
        plaintext.fill(0xa5);
        assert_eq!(
            card.unprotect(&wire[..length], &mut plaintext),
            Err(Error::Invalid)
        );
        assert_eq!(plaintext, [0xa5; 32]);
    }
}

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
        let begin = Command {
            header: [0x80, 0x7a, 0x10, 1],
            data: &[0],
        };
        let protected = host.protect(begin, &mut wire).unwrap();
        let decoded = card.unprotect(protected, &mut plaintext).unwrap();
        host.begin_response_mac(begin).unwrap();
        card.begin_response_mac(decoded).unwrap();
        let mut reply = [0; 32];
        let protected = card
            .protect_response(decoded, 0x9000, b"reply", &mut reply)
            .unwrap();
        let reply = host
            .unprotect_response(begin, protected, &mut plaintext)
            .unwrap();
        assert_eq!(reply.status_word, 0x9000);
        assert_eq!(reply.data, b"reply");

        let end = Command {
            header: [0x80, 0x78, 0, 3],
            data: &[],
        };
        let protected = host.protect(end, &mut wire).unwrap();
        let decoded = card.unprotect(protected, &mut plaintext).unwrap();
        let mut mac = card.end_response_mac(decoded).unwrap();
        if corrupt {
            mac[0] ^= 1;
        }
        let received = if status_word == 0x9000 { &mac[..] } else { &[] };
        let ended = host.finish_response_mac(end, status_word, received);
        if status_word == 0x9000 && !corrupt {
            ended.unwrap();
        } else {
            assert_eq!(ended, Err(Error::Invalid));
            assert_eq!(host.protect(end, &mut wire), Err(Error::Argument));
        }
    }
}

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
