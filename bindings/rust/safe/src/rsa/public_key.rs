// SPDX-License-Identifier: GPL-2.0-or-later
use crate::{span, Error};
use tiny_crypto_c_sys as sys;

/// Validated, borrowed RSA modulus and public exponent.
pub struct PublicKey<'key, const N: usize> {
    modulus: &'key [u8; N],
    exponent: &'key [u8],
}

crate::opaque_debug!(['key, const N: usize] PublicKey<'key, N>, PublicKey);

impl<'key, const N: usize> PublicKey<'key, N> {
    /// Borrow a big-endian modulus and minimally encoded public exponent.
    ///
    /// # Errors
    ///
    /// [Error::Unsupported] for a well-formed key whose modulus leaves the top
    /// bit of its first byte clear, such as RSA-2047 (RFC 8017 section 3.1
    /// allows the length). [Error::Invalid] for a malformed modulus or exponent.
    pub fn from_components(modulus: &'key [u8; N], exponent: &'key [u8]) -> Result<Self, Error> {
        let key = Self { modulus, exponent };
        if key.public_work() == 0 {
            return Err(Self::rejection(modulus, exponent));
        }
        Ok(key)
    }

    /// Why the native key check refused a key. With the top bit set, a
    /// well-formed partial-byte modulus passes the same check.
    fn rejection(modulus: &[u8; N], exponent: &[u8]) -> Error {
        let mut filled = *modulus;
        filled[0] |= 0x80;
        let whole = PublicKey {
            modulus: &filled,
            exponent,
        };
        if modulus[0] != 0 && modulus[0] < 0x80 && whole.public_work() != 0 {
            Error::Unsupported
        } else {
            Error::Invalid
        }
    }

    pub(super) fn native(&self) -> sys::TC_RSA_public_key {
        sys::TC_RSA_public_key {
            modulus: span(self.modulus),
            exponent: span(self.exponent),
        }
    }

    pub(super) fn public_work(&self) -> usize {
        // SAFETY: The public components remain borrowed while the query reads their descriptor.
        unsafe { sys::TC_RSA_public_work(&self.native()) as usize }
    }
}
