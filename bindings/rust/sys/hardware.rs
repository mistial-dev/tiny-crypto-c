// SPDX-License-Identifier: GPL-2.0-or-later
//! Provider macros for the platform hooks selected by `[hardware]` in the
//! manifest. The contracts follow `tiny_crypto/crypto_hal.h` and
//! `docs/hardware-acceleration.md`.
//!
//! Invoke each selected macro once, in the final application or its platform
//! crate, with a safe function. The function must serialize access to a shared
//! peripheral, release it on every exit, keep no borrowed pointer or secret
//! copy after it returns and complete without panicking.

/// Why a platform hook produced no result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Declined {
    /// The peripheral cannot do this request. The library uses software, so
    /// every borrowed buffer must be unchanged.
    Unsupported,
    /// An authentication tag or signature does not match.
    Invalid,
    /// A peripheral failure. The library reports it without a software retry.
    Failed,
}

/// Where AES-CCM text is read and written.
pub enum CcmText<'a> {
    /// The input is the output buffer.
    InPlace(&'a mut [u8]),
    /// Two buffers that do not overlap.
    Separate(&'a [u8], &'a mut [u8]),
}

#[doc(hidden)]
pub mod raw {
    //! Support code for the macros.
    use super::{CcmText, Declined};
    use crate::{TC_buffer, TC_bytes, TC_status};

    pub fn status(result: Result<(), Declined>) -> TC_status {
        match result {
            Ok(()) => crate::TC_result_TC_RESULT_OK,
            Err(Declined::Unsupported) => crate::TC_result_TC_RESULT_UNSUPPORTED,
            Err(Declined::Invalid) => crate::TC_result_TC_RESULT_INVALID,
            Err(Declined::Failed) => crate::TC_result_TC_RESULT_ERROR,
        }
    }

    /// # Safety
    /// `data` must be readable for `length` bytes, or `length` must be zero.
    pub unsafe fn slice<'a>(data: *const u8, length: usize) -> &'a [u8] {
        if length == 0 {
            &[]
        } else {
            // SAFETY: Guaranteed by the caller.
            unsafe { core::slice::from_raw_parts(data, length) }
        }
    }

    /// # Safety
    /// `data` must be writable for `length` bytes with no other live
    /// reference, or `length` must be zero.
    pub unsafe fn slice_mut<'a>(data: *mut u8, length: usize) -> &'a mut [u8] {
        if length == 0 {
            &mut []
        } else {
            // SAFETY: Guaranteed by the caller.
            unsafe { core::slice::from_raw_parts_mut(data, length) }
        }
    }

    /// # Safety
    /// The C CCM contract must hold for both spans.
    pub unsafe fn ccm_text<'a>(input: TC_bytes, output: TC_buffer) -> Option<CcmText<'a>> {
        if input.length != output.capacity {
            // The library passes equal lengths. Anything else runs in software.
            return None;
        }
        if input.length == 0 {
            return Some(CcmText::InPlace(&mut []));
        }
        let start = input.data as usize;
        let target = output.data as usize;
        if start == target {
            // SAFETY: The single buffer is writable for this call.
            Some(CcmText::InPlace(unsafe {
                slice_mut(output.data, output.capacity)
            }))
        } else if start.abs_diff(target) >= input.length {
            // SAFETY: The two ranges are disjoint.
            Some(unsafe {
                CcmText::Separate(
                    slice(input.data, input.length),
                    slice_mut(output.data, output.capacity),
                )
            })
        } else {
            None
        }
    }
}

// Encrypt and decrypt share one shape. So do the two widths of SHA-2 and HMAC.
#[doc(hidden)]
#[macro_export]
macro_rules! __tc_block_hook {
    ($hook:path, $symbol:literal) => {
        const _: () = {
            const HOOK: fn(&[u8], &mut [u8; 16]) -> Result<(), $crate::hardware::Declined> = $hook;

            #[unsafe(export_name = $symbol)]
            unsafe extern "C" fn hook(
                key: *const u8,
                key_bytes: usize,
                block: *mut u8,
            ) -> $crate::TC_status {
                // SAFETY: C passes the raw key and a distinct 16-byte block.
                let (key, block) = unsafe {
                    (
                        $crate::hardware::raw::slice(key, key_bytes),
                        &mut *block.cast::<[u8; 16]>(),
                    )
                };
                $crate::hardware::raw::status(HOOK(key, block))
            }
        };
    };
}

/// AES encryption of one block: `fn(&[u8], &mut [u8; 16]) -> Result<(), Declined>`
/// over the raw key and the block.
#[macro_export]
macro_rules! define_aes_block_provider {
    ($hook:path $(,)?) => {
        $crate::__tc_block_hook!($hook, "TC_crypto_hal_aes_encrypt_block");
    };
}

/// AES decryption of one block, with the signature of
/// `define_aes_block_provider!`.
#[macro_export]
macro_rules! define_aes_decrypt_block_provider {
    ($hook:path $(,)?) => {
        $crate::__tc_block_hook!($hook, "TC_crypto_hal_aes_decrypt_block");
    };
}

/// Whole-buffer AES-CBC encryption:
/// `fn(&[u8], &mut [u8; 16], &mut [u8]) -> Result<(), Declined>` over the key,
/// IV and complete blocks. Update the IV only on success.
#[macro_export]
macro_rules! define_aes_cbc_encrypt_provider {
    ($hook:path $(,)?) => {
        const _: () = {
            const HOOK: fn(
                &[u8],
                &mut [u8; 16],
                &mut [u8],
            ) -> Result<(), $crate::hardware::Declined> = $hook;

            #[unsafe(export_name = "TC_crypto_hal_aes_cbc_encrypt")]
            unsafe extern "C" fn hook(
                key: *const u8,
                key_bytes: usize,
                iv: *mut u8,
                blocks: *mut u8,
                length: usize,
            ) -> $crate::TC_status {
                // SAFETY: C passes distinct key, IV and data buffers.
                let (key, iv, blocks) = unsafe {
                    (
                        $crate::hardware::raw::slice(key, key_bytes),
                        &mut *iv.cast::<[u8; 16]>(),
                        $crate::hardware::raw::slice_mut(blocks, length),
                    )
                };
                $crate::hardware::raw::status(HOOK(key, iv, blocks))
            }
        };
    };
}

/// AES-CBC-MAC over complete blocks:
/// `fn(&[u8], &mut [u8; 16], &[u8]) -> Result<(), Declined>` over the key,
/// chaining value and blocks. Update the chaining value only on success.
#[macro_export]
macro_rules! define_aes_cbc_mac_provider {
    ($hook:path $(,)?) => {
        const _: () = {
            const HOOK: fn(&[u8], &mut [u8; 16], &[u8]) -> Result<(), $crate::hardware::Declined> =
                $hook;

            #[unsafe(export_name = "TC_crypto_hal_aes_cbc_mac_update")]
            unsafe extern "C" fn hook(
                key: *const u8,
                key_bytes: usize,
                mac: *mut u8,
                blocks: *const u8,
                length: usize,
            ) -> $crate::TC_status {
                // SAFETY: C passes distinct key, chaining value and data buffers.
                let (key, mac, blocks) = unsafe {
                    (
                        $crate::hardware::raw::slice(key, key_bytes),
                        &mut *mac.cast::<[u8; 16]>(),
                        $crate::hardware::raw::slice(blocks, length),
                    )
                };
                $crate::hardware::raw::status(HOOK(key, mac, blocks))
            }
        };
    };
}

/// AES-CCM. Pass the seal and open functions, both of the type
/// `fn(&[u8], &[u8], &[u8], CcmText, &mut [u8]) -> Result<(), Declined>` for
/// seal and `fn(&[u8], &[u8], &[u8], &[u8], CcmText) -> Result<(), Declined>`
/// for open. The arguments are key, nonce, associated data, then text and tag
/// for seal, or tag and text for open. Return `Unsupported` before writing and
/// `Invalid` for a tag that does not match.
#[macro_export]
macro_rules! define_aes_ccm_provider {
    ($seal:path, $open:path $(,)?) => {
        const _: () = {
            use $crate::hardware::{raw, CcmText, Declined};
            const SEAL: fn(&[u8], &[u8], &[u8], CcmText<'_>, &mut [u8]) -> Result<(), Declined> =
                $seal;
            const OPEN: fn(&[u8], &[u8], &[u8], &[u8], CcmText<'_>) -> Result<(), Declined> = $open;

            #[unsafe(export_name = "TC_crypto_hal_aes_ccm_seal")]
            unsafe extern "C" fn seal(
                key: $crate::TC_bytes,
                nonce: $crate::TC_bytes,
                aad: $crate::TC_bytes,
                plaintext: $crate::TC_bytes,
                ciphertext: $crate::TC_buffer,
                tag: $crate::TC_buffer,
            ) -> $crate::TC_status {
                // SAFETY: C passes readable spans and a separate writable tag.
                unsafe {
                    let Some(text) = raw::ccm_text(plaintext, ciphertext) else {
                        return raw::status(Err(Declined::Unsupported));
                    };
                    raw::status(SEAL(
                        raw::slice(key.data, key.length),
                        raw::slice(nonce.data, nonce.length),
                        raw::slice(aad.data, aad.length),
                        text,
                        raw::slice_mut(tag.data, tag.capacity),
                    ))
                }
            }

            #[unsafe(export_name = "TC_crypto_hal_aes_ccm_open")]
            unsafe extern "C" fn open(
                key: $crate::TC_bytes,
                nonce: $crate::TC_bytes,
                aad: $crate::TC_bytes,
                ciphertext: $crate::TC_bytes,
                tag: $crate::TC_bytes,
                plaintext: $crate::TC_buffer,
            ) -> $crate::TC_status {
                // SAFETY: C passes readable spans and a writable output.
                unsafe {
                    let Some(text) = raw::ccm_text(ciphertext, plaintext) else {
                        return raw::status(Err(Declined::Unsupported));
                    };
                    raw::status(OPEN(
                        raw::slice(key.data, key.length),
                        raw::slice(nonce.data, nonce.length),
                        raw::slice(aad.data, aad.length),
                        raw::slice(tag.data, tag.length),
                        text,
                    ))
                }
            }
        };
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __tc_digest_hook {
    ($hook:path, $symbol:literal, $length:literal) => {
        const _: () = {
            const HOOK: fn(&[u8], &mut [u8; $length]) -> Result<(), $crate::hardware::Declined> =
                $hook;

            #[unsafe(export_name = $symbol)]
            unsafe extern "C" fn hook(
                data: $crate::TC_bytes,
                digest: *mut u8,
            ) -> $crate::TC_status {
                let mut output = [0u8; $length];
                // SAFETY: C passes a readable span.
                let result = HOOK(
                    unsafe { $crate::hardware::raw::slice(data.data, data.length) },
                    &mut output,
                );
                if result.is_ok() {
                    // SAFETY: The digest holds the full length. It may overlap
                    // the input, whose borrow has ended.
                    unsafe { digest.cast::<[u8; $length]>().write(output) };
                }
                $crate::hardware::raw::status(result)
            }
        };
    };
}

/// One-shot SHA-256: `fn(&[u8], &mut [u8; 32]) -> Result<(), Declined>`.
#[macro_export]
macro_rules! define_sha256_provider {
    ($hook:path $(,)?) => {
        $crate::__tc_digest_hook!($hook, "TC_crypto_hal_sha256_digest", 32);
    };
}

/// One-shot SHA-512: `fn(&[u8], &mut [u8; 64]) -> Result<(), Declined>`.
#[macro_export]
macro_rules! define_sha512_provider {
    ($hook:path $(,)?) => {
        $crate::__tc_digest_hook!($hook, "TC_crypto_hal_sha512_digest", 64);
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __tc_hmac_hook {
    ($hook:path, $symbol:literal, $length:literal) => {
        const _: () = {
            const HOOK: fn(
                &[u8],
                &[u8],
                &mut [u8; $length],
            ) -> Result<(), $crate::hardware::Declined> = $hook;

            #[unsafe(export_name = $symbol)]
            unsafe extern "C" fn hook(
                key: $crate::TC_bytes,
                message: $crate::TC_bytes,
                tag: *mut u8,
            ) -> $crate::TC_status {
                let mut output = [0u8; $length];
                // SAFETY: C passes readable spans.
                let result = unsafe {
                    HOOK(
                        $crate::hardware::raw::slice(key.data, key.length),
                        $crate::hardware::raw::slice(message.data, message.length),
                        &mut output,
                    )
                };
                if result.is_ok() {
                    // SAFETY: The tag holds the full length and the inputs are
                    // no longer borrowed.
                    unsafe { tag.cast::<[u8; $length]>().write(output) };
                }
                $crate::hardware::raw::status(result)
            }
        };
    };
}

/// One-shot HMAC-SHA-256: `fn(&[u8], &[u8], &mut [u8; 32]) -> Result<(), Declined>`
/// over the key and message.
#[macro_export]
macro_rules! define_hmac_sha256_provider {
    ($hook:path $(,)?) => {
        $crate::__tc_hmac_hook!($hook, "TC_crypto_hal_hmac_sha256", 32);
    };
}

/// One-shot HMAC-SHA-512: `fn(&[u8], &[u8], &mut [u8; 64]) -> Result<(), Declined>`
/// over the key and message.
#[macro_export]
macro_rules! define_hmac_sha512_provider {
    ($hook:path $(,)?) => {
        $crate::__tc_hmac_hook!($hook, "TC_crypto_hal_hmac_sha512", 64);
    };
}

/// ECDH: `fn(u32, &[u8], &[u8], &mut [u8]) -> Result<(), Declined>` over the
/// curve (`TC_EC_curve`), private scalar, uncompressed peer point and the
/// shared X coordinate. Validate the peer point. Write only on success.
#[macro_export]
macro_rules! define_ecdh_provider {
    ($hook:path $(,)?) => {
        const _: () = {
            const HOOK: fn(u32, &[u8], &[u8], &mut [u8]) -> Result<(), $crate::hardware::Declined> =
                $hook;

            #[unsafe(export_name = "TC_crypto_hal_ecdh")]
            unsafe extern "C" fn hook(
                curve: $crate::TC_EC_curve,
                private_key: $crate::TC_bytes,
                peer_public_key: $crate::TC_bytes,
                secret: *mut u8,
            ) -> $crate::TC_status {
                // SAFETY: The library sizes the secret to one coordinate of the
                // curve, which the query reports.
                unsafe {
                    let width = $crate::TC_EC_coordinate_bytes(curve);
                    $crate::hardware::raw::status(HOOK(
                        curve as u32,
                        $crate::hardware::raw::slice(private_key.data, private_key.length),
                        $crate::hardware::raw::slice(peer_public_key.data, peer_public_key.length),
                        $crate::hardware::raw::slice_mut(secret, width),
                    ))
                }
            }
        };
    };
}

/// ECDSA verification: `fn(u32, &[u8], &[u8], &[u8]) -> Result<(), Declined>`
/// over the curve (`TC_EC_curve`), public point, digest and `r || s`
/// signature. Return `Invalid` for a signature that does not verify.
#[macro_export]
macro_rules! define_ecdsa_verify_provider {
    ($hook:path $(,)?) => {
        const _: () = {
            const HOOK: fn(u32, &[u8], &[u8], &[u8]) -> Result<(), $crate::hardware::Declined> =
                $hook;

            #[unsafe(export_name = "TC_crypto_hal_ecdsa_verify")]
            unsafe extern "C" fn hook(
                curve: $crate::TC_EC_curve,
                public_key: $crate::TC_bytes,
                digest: $crate::TC_bytes,
                signature: $crate::TC_bytes,
            ) -> $crate::TC_status {
                // SAFETY: C passes readable spans.
                unsafe {
                    $crate::hardware::raw::status(HOOK(
                        curve as u32,
                        $crate::hardware::raw::slice(public_key.data, public_key.length),
                        $crate::hardware::raw::slice(digest.data, digest.length),
                        $crate::hardware::raw::slice(signature.data, signature.length),
                    ))
                }
            }
        };
    };
}
