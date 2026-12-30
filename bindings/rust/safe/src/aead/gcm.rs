// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-GCM with detached tags. Use a unique nonce for each encryption under
//! the same key. Prefer 96-bit nonces and 128-bit tags for new protocols.

use super::KeyMaterial;
#[cfg(any(tc_aes_gcm_seal_oneshot, tc_aes_gcm_open))]
use crate::borrowed_in_place;
use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// The nonce for one message. Ninety-six-bit nonces are preferred.
#[derive(Clone, Copy)]
pub struct Nonce<'a>(&'a [u8]);

crate::opaque_debug!(['a] Nonce<'a>, Nonce);

impl<'a> Nonce<'a> {
    /// Borrow a nonempty GCM nonce.
    ///
    /// GCM accepts several nonce lengths; use a unique value for every
    /// encryption under a key. A 12-byte nonce is preferred.
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.is_empty() {
            Err(Error::Argument)
        } else {
            Ok(Self(bytes))
        }
    }
}

define_tag_length!(
    /// A tag size in bytes. Four- and eight-byte tags require the invocation and
    /// packet-size limits in NIST SP 800-38D Appendix C.
    tc_aes_gcm_tag_class
);

/// A detached GCM authentication tag.
///
/// Equality compares the tag contents in constant time for public lengths.
#[derive(Clone, Debug, Eq)]
pub struct Tag {
    bytes: [u8; 16],
    length: TagLength,
}

impl PartialEq for Tag {
    fn eq(&self, other: &Self) -> bool {
        crate::constant_time_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Tag {
    /// Copy a tag received with ciphertext.
    ///
    /// Accepted lengths are 4, 8, and 12 through 16 bytes.
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        let length = TagLength::try_from(input.len())?;
        let mut tag = Self {
            bytes: [0; 16],
            length,
        };
        tag.bytes[..input.len()].copy_from_slice(input);
        Ok(tag)
    }

    /// Borrow the encoded tag bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length.bytes()]
    }
}

/// Fixed-length AES key material. The backing bytes are wiped on drop.
pub struct Key<const N: usize>(KeyMaterial<N>);

crate::opaque_debug!([const N: usize] Key<N>, Key);

#[cfg(tc_aes_gcm_seal_oneshot)]
fn seal(
    key: &[u8],
    nonce: Nonce<'_>,
    aad: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    length: TagLength,
) -> Result<Tag, Error> {
    if output.capacity < input.length {
        return Err(Error::Limit);
    }
    let mut tag = Tag {
        bytes: [0; 16],
        length,
    };
    let tag_out = buffer(&mut tag.bytes[..length.bytes()]);
    let operation = if length.is_short() {
        sys::TC_AES_GCM_encrypt_short_tag
    } else {
        sys::TC_AES_GCM_encrypt
    };
    // SAFETY: Callers below supply disjoint slices or one exact in-place range. The
    // detached tag occupies its own storage in either case.
    // Rust slices satisfy the pointer checks, which leaves the SP 800-38D
    // length bounds as the cause of a generic error.
    crate::caused(
        status(unsafe { operation(span(key), span(nonce.0), span(aad), input, output, tag_out) }),
        Error::Limit,
    )?;
    Ok(tag)
}

#[cfg(tc_aes_gcm_open)]
#[allow(clippy::too_many_arguments)]
fn open(
    key: &[u8],
    nonce: Nonce<'_>,
    aad: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    tag: &Tag,
    expected: TagLength,
    short: bool,
) -> Result<(), Error> {
    if output.capacity < input.length {
        return Err(Error::Limit);
    }
    expected.admit(short, tag.length, output.data, input.length)?;
    let operation = if tag.length.is_short() {
        sys::TC_AES_GCM_decrypt_short_tag
    } else {
        sys::TC_AES_GCM_decrypt
    };
    // SAFETY: Native open authenticates first and wipes the output range on failure.
    // The Rust callers provide disjoint slices or one exact in-place range.
    let result = status(unsafe {
        operation(
            span(key),
            span(nonce.0),
            span(aad),
            input,
            span(tag.as_bytes()),
            output,
        )
    });
    crate::caused(result, Error::Limit)
}

/// In-place streaming encryption. Supply all associated data before the first
/// plaintext update, then consume the state to obtain the authentication tag.
#[cfg(tc_aes_gcm_seal_stream)]
pub struct Sealer {
    state: sys::TC_AES_GCM_ctx,
    length: TagLength,
}

#[cfg(tc_aes_gcm_seal_stream)]
crate::opaque_debug!([] Sealer, Sealer);

#[cfg(tc_aes_gcm_seal_stream)]
impl Sealer {
    /// Size of the streaming state in bytes.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    fn new(key: &[u8], nonce: Nonce<'_>, length: TagLength) -> Result<Self, Error> {
        let mut state = core::mem::MaybeUninit::zeroed();
        let init = if length.is_short() {
            sys::TC_AES_GCM_init_short_tag
        } else {
            sys::TC_AES_GCM_init
        };
        // SAFETY: The nonce and key stay readable and separate from the stream.
        crate::caused(
            status(unsafe { init(state.as_mut_ptr(), span(key), span(nonce.0), length.bytes()) }),
            Error::Limit,
        )?;
        Ok(Self {
            // SAFETY: Both initializer variants fill the keyed state on success.
            state: unsafe { crate::take_keyed(&mut state) },
            length,
        })
    }

    /// Add associated data before the first plaintext update. Data supplied
    /// after it returns [`Error::Argument`].
    pub fn update_aad(&mut self, aad: &[u8]) -> Result<(), Error> {
        // SAFETY: The borrowed bytes are disjoint from the exclusive state.
        crate::caused(
            status(unsafe { sys::TC_AES_GCM_aad_update(&mut self.state, span(aad)) }),
            Error::Argument,
        )
    }

    /// Encrypt the next plaintext bytes in place.
    pub fn update(&mut self, plaintext: &mut [u8]) -> Result<(), Error> {
        // SAFETY: Both mutable ranges are exclusive and separate.
        crate::caused(
            status(unsafe { sys::TC_AES_GCM_encrypt_update(&mut self.state, buffer(plaintext)) }),
            Error::Limit,
        )
    }

    /// Finish encryption and return the detached authentication tag.
    pub fn finalize(mut self) -> Result<Tag, Error> {
        let mut tag = Tag {
            bytes: [0; 16],
            length: self.length,
        };
        // SAFETY: The tag output has the size negotiated at initialization.
        status(unsafe {
            sys::TC_AES_GCM_encrypt_finish(
                &mut self.state,
                buffer(&mut tag.bytes[..self.length.bytes()]),
            )
        })?;
        Ok(tag)
    }
}

#[cfg(tc_aes_gcm_seal_stream)]
impl Drop for Sealer {
    fn drop(&mut self) {
        // SAFETY: This object owns the native state.
        unsafe { sys::TC_AES_GCM_ctx_clear(&mut self.state) }
    }
}

macro_rules! width {
    ($name:ident, $bytes:literal, $oneshot:meta, $stream:meta, $open:meta) => {
        #[cfg(any($oneshot, $stream, $open))]
        /// Key for GCM authenticated encryption.
        pub type $name = Key<$bytes>;

        #[cfg(any($oneshot, $stream, $open))]
        impl Key<$bytes> {
            /// Copy the key bytes. The caller owns and clears its own copy.
            pub fn new(key: &[u8; $bytes]) -> Self {
                Self(KeyMaterial(*key))
            }

            #[cfg($stream)]
            /// Start streaming encryption with this key, nonce, and tag length.
            pub fn sealer(&self, nonce: Nonce<'_>, tag_length: TagLength) -> Result<Sealer, Error> {
                Sealer::new(self.0.as_bytes(), nonce, tag_length)
            }

            #[cfg($oneshot)]
            /// Encrypt into a separate buffer and return the detached tag.
            ///
            /// The ciphertext buffer must hold at least the plaintext length.
            pub fn seal_into(
                &self,
                nonce: Nonce<'_>,
                aad: &[u8],
                plaintext: &[u8],
                ciphertext: &mut [u8],
                tag_length: TagLength,
            ) -> Result<Tag, Error> {
                seal(
                    self.0.as_bytes(),
                    nonce,
                    aad,
                    span(plaintext),
                    buffer(ciphertext),
                    tag_length,
                )
            }

            #[cfg($oneshot)]
            /// Encrypt the payload in place and return the detached tag.
            pub fn seal_in_place(
                &self,
                nonce: Nonce<'_>,
                aad: &[u8],
                payload: &mut [u8],
                tag_length: TagLength,
            ) -> Result<Tag, Error> {
                let (input, output) = borrowed_in_place(payload, payload.len());
                seal(self.0.as_bytes(), nonce, aad, input, output, tag_length)
            }

            #[cfg($open)]
            /// Authenticate ciphertext and write plaintext into a separate buffer.
            ///
            /// `tag_length` states the length the protocol requires. Short lengths need
            /// `open_short_tag_into`.
            /// A tag mismatch, including a tag of another length, returns `Error::Invalid`
            /// and clears the output range.
            pub fn open_into(
                &self,
                nonce: Nonce<'_>,
                aad: &[u8],
                ciphertext: &[u8],
                plaintext: &mut [u8],
                tag: &Tag,
                tag_length: TagLength,
            ) -> Result<(), Error> {
                open(
                    self.0.as_bytes(),
                    nonce,
                    aad,
                    span(ciphertext),
                    buffer(plaintext),
                    tag,
                    tag_length,
                    false,
                )
            }

            #[cfg($open)]
            /// Authenticate ciphertext and decrypt it in place.
            ///
            /// `tag_length` states the length the protocol requires. Short lengths need
            /// `open_short_tag_in_place`.
            /// A tag mismatch, including a tag of another length, returns `Error::Invalid`
            /// and clears the payload.
            pub fn open_in_place(
                &self,
                nonce: Nonce<'_>,
                aad: &[u8],
                payload: &mut [u8],
                tag: &Tag,
                tag_length: TagLength,
            ) -> Result<(), Error> {
                let (input, output) = borrowed_in_place(payload, payload.len());
                let key = self.0.as_bytes();
                open(key, nonce, aad, input, output, tag, tag_length, false)
            }

            #[cfg($open)]
            /// Authenticate a short tag and write plaintext into a separate buffer.
            ///
            /// `tag_length` states the length the protocol requires. It must be a short length.
            /// A tag mismatch, including a tag of another length, returns `Error::Invalid`
            /// and clears the output range.
            pub fn open_short_tag_into(
                &self,
                nonce: Nonce<'_>,
                aad: &[u8],
                ciphertext: &[u8],
                plaintext: &mut [u8],
                tag: &Tag,
                tag_length: TagLength,
            ) -> Result<(), Error> {
                open(
                    self.0.as_bytes(),
                    nonce,
                    aad,
                    span(ciphertext),
                    buffer(plaintext),
                    tag,
                    tag_length,
                    true,
                )
            }

            #[cfg($open)]
            /// Authenticate a short tag and decrypt in place.
            ///
            /// `tag_length` states the length the protocol requires. It must be a short length.
            /// A tag mismatch, including a tag of another length, returns `Error::Invalid`
            /// and clears the payload.
            pub fn open_short_tag_in_place(
                &self,
                nonce: Nonce<'_>,
                aad: &[u8],
                payload: &mut [u8],
                tag: &Tag,
                tag_length: TagLength,
            ) -> Result<(), Error> {
                let (input, output) = borrowed_in_place(payload, payload.len());
                let key = self.0.as_bytes();
                open(key, nonce, aad, input, output, tag, tag_length, true)
            }
        }
    };
}

width!(
    Aes128,
    16,
    tc_capability = "aes128-gcm-seal-oneshot",
    tc_capability = "aes128-gcm-seal-stream",
    tc_capability = "aes128-gcm-open"
);
width!(
    Aes192,
    24,
    tc_capability = "aes192-gcm-seal-oneshot",
    tc_capability = "aes192-gcm-seal-stream",
    tc_capability = "aes192-gcm-open"
);
width!(
    Aes256,
    32,
    tc_capability = "aes256-gcm-seal-oneshot",
    tc_capability = "aes256-gcm-seal-stream",
    tc_capability = "aes256-gcm-open"
);
