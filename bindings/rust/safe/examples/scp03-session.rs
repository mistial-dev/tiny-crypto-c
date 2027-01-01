// SPDX-License-Identifier: GPL-2.0-or-later
//! An SCP03 secure channel with both ends in one process: mutual
//! authentication, then one protected command and response.
//!
//! The keys and challenges are the published Gp4Net transcript. A deployment
//! uses provisioned keys and fresh random challenges. Dropping a session, on
//! success or on an error return, wipes its borrowed storage.

use std::error::Error;
use tiny_crypto_rust::{
    apdu::{Command, Response, StatusWord},
    scp03::{Card, Challenges, Configuration, Host, SecurityLevel},
};

fn main() -> Result<(), Box<dyn Error>> {
    let encryption = *b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
    let mac = *b"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";
    let configuration = Configuration {
        implementation: 0x60,
        encryption_key: &encryption,
        mac_key: &mac,
    };
    let host_challenge = *b"\x00\x01\x02\x03\x04\x05\x06\x07";
    let card_challenge = *b"\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
    let challenges = Challenges::s8(&host_challenge, &card_challenge);

    // The card answers INITIALIZE UPDATE with its cryptogram, which the host checks.
    let mut card_storage = [0u64; 32];
    let mut card_cryptogram = [0; 16];
    let (card, card_cryptogram) = Card::start(
        &mut card_storage,
        &configuration,
        challenges,
        &mut card_cryptogram,
    )?;
    let mut host_storage = [0u64; 32];
    let host = Host::start(
        &mut host_storage,
        &configuration,
        challenges,
        card_cryptogram,
    )?;

    let level = SecurityLevel::CommandAndResponseEncryption;
    let mut authentication = [0; 32];
    // A failed step hands back the session it was given. The error outlives the
    // session here, so the example keeps only a message.
    let (pending, external_authenticate) = host
        .external_authenticate(0x84, level, &mut authentication)
        .map_err(|_| "the host could not authenticate")?;
    let card = card
        .accept_external_authentication(&external_authenticate)
        .map_err(|_| "the card refused authentication")?;
    let host = pending
        .finish(Response::parse(&[0x90, 0x00])?)
        .map_err(|_| "the host could not finish authentication")?;

    // Each step takes the session and returns the next state.
    let clear = Command::new(0xc7, 0xca, [0x9f, 0x7f])
        .with_data(b"query")
        .expecting(core::num::NonZeroU32::new(8).ok_or("zero length")?);
    let mut protected = [0; 32];
    let (host, command) = host
        .protect_command(&clear, &mut protected)
        .map_err(|_| "the command could not be protected")?;
    let mut received_data = [0; 32];
    let (card, received) = card
        .unprotect_command(&command, &mut received_data)
        .map_err(|_| "the card refused the command")?;
    if received.data() != clear.data() {
        return Err("the card recovered different command data".into());
    }

    let answer = Response::from_parts(b"response", StatusWord::from_bytes([0x90, 0x00]));
    let mut wire = [0; 34];
    let (_card, response) = card
        .protect_response(answer, &mut wire)
        .map_err(|_| "the response could not be protected")?;
    let length = response.data().len();
    let status = response.status().to_bytes();
    wire[length..length + 2].copy_from_slice(&status);
    let mut plaintext = [0; 32];
    let (_host, response) = host
        .unprotect_response(Response::parse(&wire[..length + 2])?, &mut plaintext)
        .map_err(|_| "the host refused the response")?;
    if response.data() != answer.data() {
        return Err("the host recovered different response data".into());
    }
    println!("exchanged one protected command and response");
    Ok(())
}
