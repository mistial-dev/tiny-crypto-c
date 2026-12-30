// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Unauthenticated stream ciphers on the installed host ABI.
//! Use a unique nonce for each message under a key. Authenticate data separately.
//!
//! Host modules: `ffi`, `parse`.

use super::parse::abi;
pub use super::parse::Error;
use super::{
    ffi,
    parse::{buffer, check, span, workspace},
};

/// Select the nonce and counter layout used by the protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Algorithm {
    /// RFC 8439 with a 12-byte nonce and a 32-bit block counter.
    ChaCha20 = ffi::TC_FFI_CHACHA20,
    /// Salsa20/20 with an 8-byte nonce and a 64-bit block counter.
    Salsa20 = ffi::TC_FFI_SALSA20,
}

/// An ordered stream. Dropping it clears its private key and cached keystream.
pub struct StreamCipher {
    storage: Vec<u8>,
}

impl StreamCipher {
    /// Check whether this cipher is available in the installed library.
    pub fn is_available(algorithm: Algorithm) -> bool {
        if abi().is_err() {
            return false;
        }
        // SAFETY: Scalar size query.
        unsafe { ffi::TC_FFI_stream_cipher_workspace_size(algorithm as u32) != 0 }
    }

    /// Borrow the key and nonce for initialization at the specified block counter.
    pub fn new(
        algorithm: Algorithm,
        key: &[u8; 32],
        nonce: &[u8],
        counter: u64,
    ) -> Result<Self, Error> {
        abi()?;
        let id = algorithm as u32;
        // SAFETY: Scalar size query.
        let size = unsafe { ffi::TC_FFI_stream_cipher_workspace_size(id) };
        if size == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        let mut stream = Self {
            storage: vec![0; size],
        };
        // SAFETY: Both inputs remain borrowed and disjoint from the private storage.
        check(unsafe {
            ffi::TC_FFI_stream_cipher_init(
                id,
                span(key),
                span(nonce),
                counter,
                &workspace(&mut stream.storage),
            )
        })?;
        Ok(stream)
    }

    /// XOR in place. Counter exhaustion returns LIMIT before processing any bytes.
    pub fn apply_keystream(&mut self, data: &mut [u8]) -> Result<(), Error> {
        abi()?;
        // SAFETY: The private workspace and input are exclusively borrowed for this call.
        check(unsafe { ffi::TC_FFI_cipher_update(&workspace(&mut self.storage), buffer(data)) })
    }
}

impl Drop for StreamCipher {
    fn drop(&mut self) {
        // SAFETY: The allocation remains live and exclusive until this call returns.
        unsafe { ffi::TC_FFI_cipher_clear(&workspace(&mut self.storage)) };
    }
}
