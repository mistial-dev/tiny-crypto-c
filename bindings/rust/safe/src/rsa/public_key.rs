// SPDX-License-Identifier: GPL-2.0-or-later
use super::{workspace, WorkBudget, WorkspaceWord};
use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// Validated, borrowed RSA modulus and public exponent.
pub struct PublicKey<'key, const N: usize> {
    modulus: &'key [u8; N],
    exponent: &'key [u8],
}

impl<'key, const N: usize> PublicKey<'key, N> {
    /// Borrow a big-endian modulus and minimally encoded public exponent.
    pub fn from_components(modulus: &'key [u8; N], exponent: &'key [u8]) -> Result<Self, Error> {
        let key = Self { modulus, exponent };
        if key.raw_work() == 0 {
            return Err(Error::Invalid);
        }
        Ok(key)
    }

    fn native(&self) -> sys::TC_RSA_public_key {
        sys::TC_RSA_public_key {
            modulus: span(self.modulus),
            exponent: span(self.exponent),
        }
    }

    /// Scratch limbs needed for [Self::apply_raw].
    pub const fn raw_workspace_words() -> usize {
        match N {
            128 => sys::tc_rust_rsa_raw_public_words_TC_RSA_RAW_PUBLIC_1024_WORDS as usize,
            256 => sys::tc_rust_rsa_raw_public_words_TC_RSA_RAW_PUBLIC_2048_WORDS as usize,
            384 => sys::tc_rust_rsa_raw_public_words_TC_RSA_RAW_PUBLIC_3072_WORDS as usize,
            512 => sys::tc_rust_rsa_raw_public_words_TC_RSA_RAW_PUBLIC_4096_WORDS as usize,
            _ => unreachable!(),
        }
    }

    /// Work units charged by one raw public operation.
    pub fn raw_work(&self) -> u32 {
        unsafe { sys::TC_RSA_public_work(&self.native()) }
    }

    /// Apply the RSA public exponent to one modulus-width big-endian integer.
    /// The integer must be less than the modulus. The caller is responsible
    /// for encoding or checking the result according to the protocol.
    pub fn apply_raw(
        &self,
        representative: &[u8; N],
        output: &mut [u8; N],
        scratch: &mut [WorkspaceWord],
        work: &mut WorkBudget,
    ) -> Result<(), Error> {
        status(unsafe {
            sys::TC_RSA_raw_public(
                &self.native(),
                span(representative),
                buffer(output),
                &workspace(scratch),
                &mut work.0,
            )
        })
    }
}
