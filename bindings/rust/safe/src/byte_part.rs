// SPDX-License-Identifier: GPL-2.0-or-later
use core::marker::PhantomData;
use tiny_crypto_c_sys::TC_bytes;

/// One borrowed component of a multipart input.
#[repr(transparent)]
pub struct BytePart<'a>(TC_bytes, PhantomData<&'a [u8]>);

// The descriptor borrows immutable bytes for 'a and never writes them.
unsafe impl Send for BytePart<'_> {}
unsafe impl Sync for BytePart<'_> {}

impl<'a> BytePart<'a> {
    /// Borrow the component without copying its bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(crate::span(bytes), PhantomData)
    }

    pub(crate) fn native_parts(parts: &[Self]) -> *const TC_bytes {
        parts.as_ptr().cast()
    }
}

impl<'a> From<&'a [u8]> for BytePart<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self::new(bytes)
    }
}
