// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Hash a message, then seal and open it with AES-GCM on the installed library.

use std::error::Error;
use tiny_crypto_host::{
    aead::{Aead, Mode},
    ffi,
    hashing::Algorithm,
};

fn run(key: &[u8; 16]) -> Result<(), Box<dyn Error>> {
    let mut digest = [0; 32];
    let digest = Algorithm::Sha256.digest(b"hello", &mut digest)?;

    // Use a fresh nonce for every message sealed under one key.
    let nonce = [0; 12];
    let cipher = Aead::new(Mode::Gcm, key);
    let mut packet = *b"hello";
    let mut tag = [0; 16];
    cipher.seal_in_place(&nonce, digest, &mut packet, &mut tag)?;
    cipher.open_in_place(&nonce, digest, &mut packet, &tag)?;
    if &packet != b"hello" {
        return Err("the opened message differs".into());
    }
    println!("sealed and opened {} bytes", packet.len());
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    if !ffi::layouts_match() {
        return Err("the installed library differs from these declarations".into());
    }
    // A public test key. Load a real key from your key store.
    let mut key = [0; 16];
    let result = run(&key);
    // Clear the key on success and failure alike.
    key.fill(0);
    std::hint::black_box(&key);
    result
}
