// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! RFC 5297 AES-SIV on the installed host ABI.
//! Pass the combined CMAC and CTR key and an ordered slice of associated-data
//! components. An empty component counts. A protocol nonce belongs last.
//!
//! Host modules: `ffi`, `parse`.

use super::parse::abi;
pub use super::parse::Error;
use super::{
    ffi,
    parse::{buffer, buffers, check, span, spans, BAD_LAYOUT},
};

/// The detached synthetic IV.
pub type Tag = [u8; ffi::TC_FFI_SIV_TAG_LENGTH as usize];

/// Check combined key length in bytes for encryption.
pub fn can_seal(key_length: usize) -> bool {
    if abi().is_err() {
        return false;
    }
    // SAFETY: Scalar size query.
    unsafe { ffi::TC_FFI_siv_can_seal(key_length) != 0 }
}

/// Check combined key length in bytes for decryption.
pub fn can_open(key_length: usize) -> bool {
    if abi().is_err() {
        return false;
    }
    // SAFETY: Scalar size query.
    unsafe { ffi::TC_FFI_siv_can_open(key_length) != 0 }
}

// Allocate only bounded descriptors. The caller keeps every component borrowed
// for the duration of the synchronous native call.
fn components(ad: &[&[u8]]) -> Result<Vec<ffi::TC_FFI_bytes>, Error> {
    if ad.len() > ffi::TC_FFI_SIV_MAX_AD as usize {
        return Err(Error(ffi::TC_FFI_LIMIT));
    }
    Ok(spans(ad))
}

fn seal_to(
    key: &[u8],
    ad: &[&[u8]],
    input: Option<&[u8]>,
    output: &mut [u8],
) -> Result<Tag, Error> {
    abi()?;
    let parts = components(ad)?;
    let mut tag = Tag::default();
    let (src, length, dest, capacity) = buffers(input, output);
    // SAFETY: Text is disjoint or exactly in place. The local tag and descriptors are separate.
    let status = unsafe {
        ffi::TC_FFI_siv_seal(
            span(key),
            parts.as_ptr(),
            parts.len(),
            ffi::TC_FFI_bytes { data: src, length },
            ffi::TC_FFI_buffer {
                data: dest,
                capacity,
            },
            buffer(&mut tag),
        )
    };
    check(status).map(|()| tag)
}

/// Write one byte per plaintext byte and return the separate tag.
pub fn seal(
    key: &[u8],
    ad: &[&[u8]],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> Result<Tag, Error> {
    seal_to(key, ad, Some(plaintext), ciphertext)
}

/// Replace plaintext with ciphertext and return the separate tag.
pub fn seal_in_place(key: &[u8], ad: &[&[u8]], text: &mut [u8]) -> Result<Tag, Error> {
    seal_to(key, ad, None, text)
}

fn open_to<'a>(
    key: &[u8],
    ad: &[&[u8]],
    input: Option<&[u8]>,
    tag: &Tag,
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    abi()?;
    let parts = components(ad)?;
    let (src, length, dest, capacity) = buffers(input, output);
    // SAFETY: Text is disjoint or exactly in place. Keep the tag and all inputs borrowed.
    let status = unsafe {
        ffi::TC_FFI_siv_open(
            span(key),
            parts.as_ptr(),
            parts.len(),
            ffi::TC_FFI_bytes { data: src, length },
            span(tag),
            ffi::TC_FFI_buffer {
                data: dest,
                capacity,
            },
        )
    };
    check(status)?;
    output.get(..length).ok_or(BAD_LAYOUT)
}

/// Return only authenticated plaintext. A mismatch clears the candidate bytes.
pub fn open<'a>(
    key: &[u8],
    ad: &[&[u8]],
    ciphertext: &[u8],
    tag: &Tag,
    plaintext: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    open_to(key, ad, Some(ciphertext), tag, plaintext)
}

/// Replace ciphertext with plaintext. A mismatch clears the entire slice.
pub fn open_in_place(key: &[u8], ad: &[&[u8]], text: &mut [u8], tag: &Tag) -> Result<(), Error> {
    open_to(key, ad, None, tag, text).map(|_| ())
}
