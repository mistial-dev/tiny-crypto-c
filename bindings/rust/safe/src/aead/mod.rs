// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticated encryption with detached authentication tags.

#[cfg(any(
    tc_aes_ccm_seal,
    tc_aes_ccm_open,
    tc_aes_eax_seal,
    tc_aes_eax_open,
    tc_aes_gcm_seal_oneshot,
    tc_aes_gcm_seal_stream,
    tc_aes_gcm_open
))]
macro_rules! define_tag_length {
    ($(#[$doc:meta])* $classify:ident, $mode:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct TagLength {
            bytes: u8,
            short: bool,
        }

        impl TagLength {
            /// Use all 16 authentication tag bytes.
            pub const FULL: Self = Self { bytes: 16, short: false };

            /// The encoded length in bytes.
            pub fn bytes(self) -> usize {
                usize::from(self.bytes)
            }

            /// Whether opening a tag of this length needs the `open_short_tag`
            /// methods. Short tags need the usage limits of the protocol.
            pub fn is_short(self) -> bool {
                self.short
            }

            /// Check the verifier's expected length before authentication. `short`
            /// names the method family. A received tag of another length clears
            /// the payload range of `output`, as an authentication failure does.
            #[allow(dead_code)]
            fn admit(
                self,
                short: bool,
                received: Self,
                output: *mut u8,
                payload_bytes: usize,
            ) -> Result<(), crate::Error> {
                if self.short != short {
                    return Err(crate::Error::Argument);
                }
                if self != received {
                    // SAFETY: The caller checked that the output holds the payload.
                    unsafe { tiny_crypto_c_sys::TC_secure_zero(output.cast(), payload_bytes) };
                    return Err(crate::Error::Invalid);
                }
                Ok(())
            }
        }

        impl TryFrom<usize> for TagLength {
            type Error = crate::Error;

            fn try_from(length: usize) -> Result<Self, Self::Error> {
                // SAFETY: The classifier takes a byte count by value, including invalid lengths.
                let class = unsafe { tiny_crypto_c_sys::$classify(length) };
                if class < 0 {
                    return Err(crate::Error::Argument);
                }
                let bytes = u8::try_from(length).map_err(|_| crate::Error::Argument)?;
                Ok(Self { bytes, short: class == 1 })
            }
        }

        #[doc = concat!("A detached ", $mode, " authentication tag.")]
        ///
        /// Equality compares the tag contents in constant time for public lengths.
        #[derive(Clone, Debug, Eq)]
        pub struct Tag {
            bytes: [u8; 16],
            length: TagLength,
        }

        impl PartialEq for Tag {
            fn eq(&self, other: &Self) -> bool {
                crate::constant_time_eq(self.as_bytes(), other.as_bytes()).passed()
            }
        }

        impl Tag {
            /// Copy a tag received with ciphertext. [TagLength] accepts the
            /// lengths this mode allows.
            pub fn from_bytes(input: &[u8]) -> Result<Self, crate::Error> {
                let length = TagLength::try_from(input.len())?;
                let mut tag = Self { bytes: [0; 16], length };
                // TagLength bounds the input at 16 bytes. Pairing the bytes keeps
                // the copy free of a panic path.
                for (stored, byte) in tag.bytes.iter_mut().zip(input) {
                    *stored = *byte;
                }
                Ok(tag)
            }

            /// Borrow the encoded tag bytes.
            pub fn as_bytes(&self) -> &[u8] {
                // TagLength holds 16 at most. The clamp lets the compiler drop the
                // bounds check, whose panic links integer formatting into small targets.
                &self.bytes[..self.length.bytes().min(self.bytes.len())]
            }

            /// The storage a seal writes the tag into, with the clamp of `as_bytes`.
            #[allow(dead_code)]
            fn storage(&mut self) -> &mut [u8] {
                let length = self.length.bytes().min(self.bytes.len());
                &mut self.bytes[..length]
            }
        }
    };
}

use crate::key_material::KeyMaterial;

#[cfg(any(tc_aes_ccm_seal, tc_aes_ccm_open))]
pub mod ccm;
#[cfg(any(tc_aes_eax_seal, tc_aes_eax_open))]
pub mod eax;
#[cfg(any(tc_aes_eax_prime_seal, tc_aes_eax_prime_open))]
pub mod eax_prime;
#[cfg(any(tc_aes_gcm_seal_oneshot, tc_aes_gcm_seal_stream, tc_aes_gcm_open,))]
pub mod gcm;
#[cfg(any(tc_aes_siv_seal, tc_aes_siv_open))]
pub mod siv;
