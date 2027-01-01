// SPDX-License-Identifier: GPL-2.0-or-later
//! Hash a message through the raw bindings.
//!
//! `cargo run -p tiny-crypto-c-sys --features sha256 --example sha256`

use std::process::ExitCode;
use tiny_crypto_c_sys as tc;

/// Pass the C status through as the error.
fn sha256(message: &[u8]) -> Result<[u8; tc::TC_SHA256_DIGESTLEN as usize], tc::TC_status> {
    let mut digest = [0; tc::TC_SHA256_DIGESTLEN as usize];
    let data = tc::TC_bytes {
        data: message.as_ptr(),
        length: message.len(),
    };
    // SAFETY: `data` borrows `message` for the call and `digest` has the length
    // the function writes.
    let status = unsafe { tc::TC_SHA256_digest(data, digest.as_mut_ptr()) };
    if status == tc::TC_result_TC_RESULT_OK {
        Ok(digest)
    } else {
        Err(status)
    }
}

fn main() -> ExitCode {
    match sha256(b"abc") {
        Ok(digest) => {
            // A digest of public data needs no wipe. Clear secret buffers
            // with TC_secure_zero after their last use.
            for byte in digest {
                print!("{byte:02x}");
            }
            println!();
            ExitCode::SUCCESS
        }
        Err(status) => {
            eprintln!("SHA-256 failed with status {status}");
            ExitCode::FAILURE
        }
    }
}
