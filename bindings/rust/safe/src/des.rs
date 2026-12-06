// SPDX-License-Identifier: GPL-2.0-or-later
//! DES and TDEA ciphers for protocols that require them.
//!
//! Select the key width, mode, and direction used by the protocol. These
//! primitives operate in place. Handle padding and authentication separately.

#![cfg_attr(
    all(
        tc_capability = "des-block-encrypt",
        tc_capability = "tdea3-block-decrypt",
        not(tc_capability = "des-block-decrypt")
    ),
    doc = r#"
DES encryption and three-key TDEA decryption can coexist in one build.

```compile_fail,E0599
use tiny_crypto_rust::des::Des;

let key = Des::new(&[0; 8]).unwrap();
key.decrypt_block(&mut [0; 8]).unwrap();
```
"#
)]
#![cfg_attr(
    tc_capability = "tdea3-cbc-decrypt",
    doc = r#"
Decrypt a legacy CBC message in chunks with `tdea3-cbc-decrypt`. Pass the
same IV that was used for encryption and process only complete blocks.

```
use tiny_crypto_rust::{des::Tdea3Key, Error};

fn decrypt(
    key: &[u8; 24],
    iv: [u8; 8],
    header: &mut [u8; 8],
    body: &mut [u8],
) -> Result<(), Error> {
    let key = Tdea3Key::new(key)?;
    let mut message = key.cbc_decryptor(iv);
    message.process_in_place(header)?;
    message.process_in_place(body)
}
```
"#
)]

use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// An expanded DES or TDEA key. Select one of the named key types.
#[repr(C)]
pub struct DesKey<const KEY_BYTES: usize, const ROUND_KEYS: usize> {
    schedule: [sys::TC_DES_round_key; ROUND_KEYS],
    key_bytes: u8,
}

impl<const KEY_BYTES: usize, const ROUND_KEYS: usize> DesKey<KEY_BYTES, ROUND_KEYS> {
    const NATIVE_BYTES: usize = core::mem::size_of::<[sys::TC_DES_round_key; ROUND_KEYS]>() + 1;

    /// Storage occupied by the expanded key, including alignment.
    pub const SCHEDULE_BYTES: usize = core::mem::size_of::<Self>();

    fn prepare(key: &[u8; KEY_BYTES]) -> Result<Self, Error> {
        // Every field is an integer or an array of integers.
        let mut prepared: Self = unsafe { core::mem::zeroed() };
        // The C layout puts the tag directly after the aligned schedule. Tail
        // padding is outside the span.
        let storage = unsafe {
            core::slice::from_raw_parts_mut((&mut prepared as *mut Self).cast(), Self::NATIVE_BYTES)
        };
        // The schedule storage is writable and disjoint from the input key.
        status(unsafe { sys::tc_des_binding_key_init(buffer(storage), span(key)) })?;
        Ok(prepared)
    }

    fn prepared(&self) -> &[u8] {
        // The initialized bytes end with the width tag, before any padding.
        unsafe { core::slice::from_raw_parts((self as *const Self).cast(), Self::NATIVE_BYTES) }
    }
}

impl<const KEY_BYTES: usize, const ROUND_KEYS: usize> Drop for DesKey<KEY_BYTES, ROUND_KEYS> {
    fn drop(&mut self) {
        // The key owns the writable schedule and its width tag.
        unsafe { sys::TC_secure_zero((self as *mut Self).cast(), core::mem::size_of::<Self>()) };
    }
}

#[cfg(tc_des_cbc)]
type CbcOperation = unsafe extern "C" fn(
    sys::TC_bytes,
    *mut sys::tc_des_cbc_stream,
    sys::TC_buffer,
) -> sys::TC_status;

/// A CBC message that borrows a prepared key and owns its chaining state.
#[cfg(tc_des_cbc)]
pub struct CbcSession<'a, const ENCRYPTING: bool> {
    schedule: &'a [u8],
    state: sys::tc_des_cbc_stream,
    process: CbcOperation,
}

/// A CBC encryption session, with a fixed block primitive for the message.
#[cfg(tc_des_cbc_encrypt)]
pub type CbcEncryptor<'a> = CbcSession<'a, true>;

/// A CBC decryption session, with a fixed block primitive for the message.
#[cfg(tc_des_cbc_decrypt)]
pub type CbcDecryptor<'a> = CbcSession<'a, false>;

#[cfg(tc_des_cbc)]
impl<'a, const ENCRYPTING: bool> CbcSession<'a, ENCRYPTING> {
    fn new(schedule: &'a [u8], iv: [u8; 8], process: CbcOperation) -> Self {
        Self {
            schedule,
            state: sys::tc_des_cbc_stream { iv, active: 1 },
            process,
        }
    }

    /// Process complete eight-byte blocks in place and advance the chaining value.
    ///
    /// A partial block returns `Error::Argument` with the input and session
    /// unchanged. Call this method repeatedly to process one message in chunks.
    pub fn process_in_place(&mut self, blocks: &mut [u8]) -> Result<(), Error> {
        // Rust keeps the schedule, chaining state and mutable blocks disjoint.
        status(unsafe { (self.process)(span(self.schedule), &mut self.state, buffer(blocks)) })
    }
}

#[cfg(tc_des_cbc)]
impl<const ENCRYPTING: bool> Drop for CbcSession<'_, ENCRYPTING> {
    fn drop(&mut self) {
        // The session owns the writable native state.
        unsafe {
            sys::TC_secure_zero(
                (&mut self.state as *mut sys::tc_des_cbc_stream).cast(),
                core::mem::size_of_val(&self.state),
            )
        };
    }
}

macro_rules! des_key {
    (
        $name:ident, $label:literal, $key_bytes:literal, $rows:literal,
        $encrypt:literal, $decrypt:literal, $cbc_encrypt:literal, $cbc_decrypt:literal,
        $cbc_encrypt_inverse:literal, $cbc_decrypt_inverse:literal
    ) => {
        #[cfg(any(
                    tc_capability = $encrypt, tc_capability = $decrypt,
                    tc_capability = $cbc_encrypt, tc_capability = $cbc_decrypt,
                    tc_capability = $cbc_encrypt_inverse, tc_capability = $cbc_decrypt_inverse
                ))]
        #[doc = $label]
        pub type $name = DesKey<$key_bytes, $rows>;

        #[cfg(any(
                    tc_capability = $encrypt, tc_capability = $decrypt,
                    tc_capability = $cbc_encrypt, tc_capability = $cbc_decrypt,
                    tc_capability = $cbc_encrypt_inverse, tc_capability = $cbc_decrypt_inverse
                ))]
        impl DesKey<$key_bytes, $rows> {
            /// Expand a key for the operations enabled by the build.
            pub fn new(key: &[u8; $key_bytes]) -> Result<Self, Error> {
                Self::prepare(key)
            }

            #[cfg(tc_capability = $encrypt)]
            /// Encrypt one complete block in place.
            pub fn encrypt_block(&self, block: &mut [u8; 8]) -> Result<(), Error> {
                // The initialized schedule and the mutable block are disjoint.
                status(unsafe {
                    sys::tc_des_binding_encrypt_block(span(self.prepared()), buffer(block))
                })
            }

            #[cfg(tc_capability = $decrypt)]
            /// Decrypt one complete block in place.
            pub fn decrypt_block(&self, block: &mut [u8; 8]) -> Result<(), Error> {
                // The initialized schedule and the mutable block are disjoint.
                status(unsafe {
                    sys::tc_des_binding_decrypt_block(span(self.prepared()), buffer(block))
                })
            }

            #[cfg(tc_capability = $cbc_encrypt)]
            /// Start a CBC message with an unpredictable IV.
            pub fn cbc_encryptor(&self, iv: [u8; 8]) -> CbcEncryptor<'_> {
                CbcSession::new(self.prepared(), iv, sys::tc_des_binding_cbc_encrypt)
            }

            #[cfg(tc_capability = $cbc_decrypt)]
            /// Start a CBC message with the IV used for encryption.
            pub fn cbc_decryptor(&self, iv: [u8; 8]) -> CbcDecryptor<'_> {
                CbcSession::new(self.prepared(), iv, sys::tc_des_binding_cbc_decrypt)
            }

            #[cfg(tc_capability = $cbc_encrypt_inverse)]
            /// Start CBC encryption with the inverse block cipher for legacy protocols.
            pub fn cbc_inverse_encryptor(&self, iv: [u8; 8]) -> CbcEncryptor<'_> {
                CbcSession::new(self.prepared(), iv, sys::tc_des_binding_cbc_encrypt_inverse)
            }

            #[cfg(tc_capability = $cbc_decrypt_inverse)]
            /// Start CBC decryption with the forward block cipher for legacy protocols.
            pub fn cbc_inverse_decryptor(&self, iv: [u8; 8]) -> CbcDecryptor<'_> {
                CbcSession::new(self.prepared(), iv, sys::tc_des_binding_cbc_decrypt_inverse)
            }
        }
    };
}

des_key!(
    Des,
    "Single DES with an eight-byte key.",
    8,
    16,
    "des-block-encrypt",
    "des-block-decrypt",
    "des-cbc-encrypt",
    "des-cbc-decrypt",
    "des-cbc-encrypt-inverse",
    "des-cbc-decrypt-inverse"
);

des_key!(
    Tdea2Key,
    "Two-key TDEA with a 16-byte K1 || K2 bundle.",
    16,
    48,
    "tdea2-block-encrypt",
    "tdea2-block-decrypt",
    "tdea2-cbc-encrypt",
    "tdea2-cbc-decrypt",
    "tdea2-cbc-encrypt-inverse",
    "tdea2-cbc-decrypt-inverse"
);

des_key!(
    Tdea3Key,
    "Three-key TDEA with a 24-byte K1 || K2 || K3 bundle.",
    24,
    48,
    "tdea3-block-encrypt",
    "tdea3-block-decrypt",
    "tdea3-cbc-encrypt",
    "tdea3-cbc-decrypt",
    "tdea3-cbc-encrypt-inverse",
    "tdea3-cbc-decrypt-inverse"
);
