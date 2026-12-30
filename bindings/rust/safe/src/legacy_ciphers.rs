// SPDX-License-Identifier: GPL-2.0-or-later
//! Optional Blowfish and NXP LRP operations for existing protocols.

use crate::{buffer, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// A prepared Blowfish key. Dropping it clears the native schedule.
#[cfg(tc_capability = "blowfish")]
pub struct Blowfish(sys::TC_Blowfish_ctx);

#[cfg(tc_capability = "blowfish")]
impl Blowfish {
    /// Prepare a key from 1 to 56 bytes.
    ///
    /// # Errors
    /// [Error::Argument] for an empty key or one above 56 bytes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        let mut ctx = MaybeUninit::zeroed();
        // SAFETY: the writable context and borrowed key are disjoint.
        status(unsafe { sys::TC_Blowfish_init(ctx.as_mut_ptr(), span(key)) })?;
        // SAFETY: successful initialization writes the context.
        Ok(Self(unsafe { crate::take_keyed(&mut ctx) }))
    }

    /// Encrypt one block in place.
    ///
    /// # Errors
    /// The native call rejects only invalid contexts and spans, which this type rules out.
    /// [Error::NativeFailure] reports an unexpected status.
    pub fn encrypt(&self, block: &mut [u8; 8]) -> Result<(), Error> {
        // SAFETY: the block is exclusive and the context is initialized.
        status(unsafe { sys::TC_Blowfish_encrypt(&self.0, buffer(block)) })
    }

    /// Decrypt one block in place.
    ///
    /// # Errors
    /// The native call rejects only invalid contexts and spans, which this type rules out.
    /// [Error::NativeFailure] reports an unexpected status.
    pub fn decrypt(&self, block: &mut [u8; 8]) -> Result<(), Error> {
        // SAFETY: the block is exclusive and the context is initialized.
        status(unsafe { sys::TC_Blowfish_decrypt(&self.0, buffer(block)) })
    }

    /// Decrypt complete blocks and update the IV to the last ciphertext block.
    ///
    /// # Errors
    /// [Error::Argument] when the length of `data` is no multiple of 8. `iv` and `data` stay
    /// unchanged.
    pub fn cbc_decrypt(&self, iv: &mut [u8; 8], data: &mut [u8]) -> Result<(), Error> {
        // SAFETY: the writable slices are disjoint and the context is initialized.
        status(unsafe { sys::TC_Blowfish_CBC_decrypt(&self.0, buffer(iv), buffer(data)) })
    }
}

#[cfg(tc_capability = "blowfish")]
impl Drop for Blowfish {
    fn drop(&mut self) {
        // SAFETY: this object owns the context.
        unsafe { sys::TC_Blowfish_clear(&mut self.0) }
    }
}

/// A prepared AES-128 LRP key. Dropping it clears the native state.
#[cfg(tc_capability = "lrp")]
pub struct Lrp(sys::TC_LRP_ctx);

#[cfg(tc_capability = "lrp")]
impl Lrp {
    /// Prepare updated key index 0 through 3.
    ///
    /// # Errors
    /// [Error::Argument] for another index, or [Error::NativeFailure] if AES fails.
    pub fn new(key: &[u8; 16], index: u32) -> Result<Self, Error> {
        let mut ctx = MaybeUninit::zeroed();
        // SAFETY: the writable context and borrowed key are disjoint.
        status(unsafe { sys::TC_LRP_init(ctx.as_mut_ptr(), span(key), index) })?;
        // SAFETY: successful initialization writes the context.
        Ok(Self(unsafe { crate::take_keyed(&mut ctx) }))
    }

    /// Evaluate packed nibbles in high-first order.
    ///
    /// # Errors
    /// [Error::Argument] for more than 32 nibbles or an `input` length other than
    /// `(nibbles + 1) / 2`. [Error::NativeFailure] if AES fails.
    pub fn eval(&self, input: &[u8], nibbles: usize, finalize: bool) -> Result<[u8; 16], Error> {
        let mut output = [0; 16];
        // SAFETY: the local output, context and input are disjoint.
        status(unsafe {
            sys::TC_LRP_eval(
                &self.0,
                span(input),
                nibbles,
                finalize.into(),
                buffer(&mut output),
            )
        })?;
        Ok(output)
    }

    /// Transform complete blocks using successive counters starting at `counter`.
    ///
    /// # Errors
    /// [Error::Argument] when the length of `data` is no multiple of 16, or [Error::Limit] when a
    /// block would need a counter above `u32::MAX`. Both leave `data` unchanged.
    /// [Error::NativeFailure] if AES fails, with `data` wiped.
    pub fn crypt(&self, counter: u32, decrypt: bool, data: &mut [u8]) -> Result<(), Error> {
        // SAFETY: the mutable payload is disjoint from the prepared context.
        status(unsafe { sys::TC_LRP_LRICB_crypt(&self.0, counter, decrypt.into(), buffer(data)) })
    }

    /// Compute the full 16-byte LRP-CMAC.
    ///
    /// # Errors
    /// [Error::NativeFailure] if AES fails.
    pub fn cmac(&self, input: &[u8]) -> Result<[u8; 16], Error> {
        let mut output = [0; 16];
        // SAFETY: the local output, context and input are disjoint.
        status(unsafe { sys::TC_LRP_CMAC(&self.0, span(input), buffer(&mut output)) })?;
        Ok(output)
    }
}

#[cfg(tc_capability = "lrp")]
impl Drop for Lrp {
    fn drop(&mut self) {
        // SAFETY: this object owns the context.
        unsafe { sys::TC_LRP_clear(&mut self.0) }
    }
}
