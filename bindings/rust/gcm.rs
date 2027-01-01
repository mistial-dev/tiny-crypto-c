// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-GCM streaming encryption on the installed host ABI.
//! Use a fresh nonce under the key for every message (SP 800-38D section 8).
//!
//! Host modules: `ffi`, `parse`.

use super::parse::abi;
pub use super::parse::Error;
use super::{
    ffi,
    parse::{buffer, check, span, workspace},
};

/// A single message. Finishing or abandoning the stream wipes its workspace.
pub struct GcmSealer {
    storage: Vec<u8>,
    tag_length: usize,
}

impl GcmSealer {
    /// Check streaming encryption support for a key width in bytes.
    pub fn is_available(key_length: usize) -> bool {
        if abi().is_err() {
            return false;
        }
        // SAFETY: Scalar size query.
        unsafe { ffi::TC_FFI_gcm_workspace_size(key_length) != 0 }
    }

    /// Start a message with an 8 or 12–16 byte tag.
    pub fn new(key: &[u8], nonce: &[u8], tag_length: usize) -> Result<Self, Error> {
        Self::start(ffi::TC_FFI_AEAD_DEFAULT, key, nonce, tag_length)
    }

    /// Footgun (TC_FOOTGUN_SHORT_TAGS): a tag below 8 bytes can be forged by guessing.
    ///
    /// Start with a 4 byte tag under the packet and key-use limits of
    /// SP 800-38D Appendix C.
    /// See docs/footguns-rust-host.md.
    #[cfg(feature = "footgun-short-tags")]
    pub fn with_short_tag(key: &[u8], nonce: &[u8], tag_length: usize) -> Result<Self, Error> {
        Self::start(ffi::TC_FFI_AEAD_SHORT, key, nonce, tag_length)
    }

    fn start(policy: u32, key: &[u8], nonce: &[u8], tag_length: usize) -> Result<Self, Error> {
        abi()?;
        // SAFETY: Scalar size query.
        let size = unsafe { ffi::TC_FFI_gcm_workspace_size(key.len()) };
        if size == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        let mut stream = Self {
            storage: vec![0; size],
            tag_length,
        };
        // SAFETY: The key and nonce remain borrowed only during initialization.
        check(unsafe {
            ffi::TC_FFI_gcm_init(
                policy,
                span(key),
                span(nonce),
                tag_length,
                &workspace(&mut stream.storage),
            )
        })?;
        Ok(stream)
    }

    /// Supply associated data before the first plaintext update.
    pub fn update_aad(&mut self, aad: &[u8]) -> Result<(), Error> {
        abi()?;
        // SAFETY: The stream is exclusively borrowed and the input stays live for the call.
        check(unsafe { ffi::TC_FFI_gcm_aad_update(&workspace(&mut self.storage), span(aad)) })
    }

    /// Encrypt in place. Even an empty update ends the associated data phase.
    pub fn update(&mut self, data: &mut [u8]) -> Result<(), Error> {
        abi()?;
        // SAFETY: The stream and the text are exclusively borrowed for the call.
        check(unsafe { ffi::TC_FFI_gcm_update(&workspace(&mut self.storage), buffer(data)) })
    }

    /// Consume the stream and return its authentication tag.
    pub fn finish(mut self) -> Result<Vec<u8>, Error> {
        abi()?;
        // Initialization checked the tag length against the selected policy.
        let mut tag = vec![0; self.tag_length];
        // SAFETY: The tag buffer has the checked length and is separate from the stream.
        check(unsafe { ffi::TC_FFI_gcm_finish(&workspace(&mut self.storage), buffer(&mut tag)) })?;
        Ok(tag)
    }
}

impl Drop for GcmSealer {
    fn drop(&mut self) {
        // SAFETY: The allocation stays live and exclusively borrowed for this call.
        unsafe { ffi::TC_FFI_gcm_clear(&workspace(&mut self.storage)) };
    }
}
