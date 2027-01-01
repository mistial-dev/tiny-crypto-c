// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-CCM for packets whose payload and associated data lengths are known.
//! Use a distinct nonce for each packet sealed under a key and follow the
//! protocol's tag length and usage limits.

#![cfg_attr(
    tc_capability = "aes128-ccm-seal",
    doc = r#"
Seal a packet when `aes128-ccm-seal` is enabled.

```
use tiny_crypto_rust::aead::ccm::{Aes128, Nonce, TagLength};

# fn seal_packet(key: [u8; 16], nonce: &[u8; 13]) -> Result<(), tiny_crypto_rust::Error> {
let key = Aes128::new(&key);
let nonce = Nonce::new(nonce)?;
let mut payload = *b"packet";
let tag = key.seal_in_place(nonce, b"packet header", &mut payload, TagLength::FULL)?;
assert_eq!(tag.as_bytes().len(), 16);
# Ok(())
# }
# seal_packet([0; 16], &[0; 13]).unwrap();
```
"#
)]

use crate::{borrowed_in_place, buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// A validated 7- to 13-byte CCM nonce.
#[derive(Clone, Copy)]
pub struct Nonce<'a>(&'a [u8]);

crate::opaque_debug!(['a] Nonce<'a>, Nonce);

impl<'a> Nonce<'a> {
    /// Borrow the nonce for a packet.
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if (7..=13).contains(&bytes.len()) {
            Ok(Self(bytes))
        } else {
            Err(Error::Argument)
        }
    }

    /// Largest payload that fits the length field for this nonce.
    pub fn maximum_payload_bytes(self) -> u64 {
        u64::MAX >> (8 * (self.0.len() - 7))
    }
}

define_tag_length!(
    /// The number of bytes in the detached tag.
    ///
    /// Short tags require limits on failed verification attempts and on the
    /// amount of data processed under each key. Prefer the longest tag the
    /// protocol supports.
    tc_aes_ccm_tag_class,
    "CCM"
);

crate::key_material::key_wrapper! {
    /// Fixed-length AES key material, cleared on drop.
}

fn validate_buffers(
    nonce: Nonce<'_>,
    payload_bytes: usize,
    output_capacity: usize,
) -> Result<(), Error> {
    if payload_bytes as u64 > nonce.maximum_payload_bytes() || payload_bytes > output_capacity {
        return Err(Error::Limit);
    }
    Ok(())
}

#[cfg(tc_aes_ccm_seal)]
fn seal(
    key: &[u8],
    nonce: Nonce<'_>,
    aad: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    length: TagLength,
) -> Result<Tag, Error> {
    validate_buffers(nonce, input.length, output.capacity)?;
    let mut tag = Tag {
        bytes: [0; 16],
        length,
    };
    let tag_out = buffer(tag.storage());
    let operation = crate::short_tag_operation!(
        length.is_short(),
        sys::TC_AES_CCM_encrypt_short_tag,
        sys::TC_AES_CCM_encrypt
    );
    // SAFETY: Each caller provides disjoint buffers or the exact in-place layout.
    // The tag lives in distinct storage.
    status(unsafe { operation(span(key), span(nonce.0), span(aad), input, output, tag_out) })?;
    Ok(tag)
}

#[cfg(tc_aes_ccm_open)]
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
    validate_buffers(nonce, input.length, output.capacity)?;
    expected.admit(short, tag.length, output.data, input.length)?;
    let operation = crate::short_tag_operation!(
        tag.length.is_short(),
        sys::TC_AES_CCM_decrypt_short_tag,
        sys::TC_AES_CCM_decrypt
    );
    // SAFETY: The output is disjoint from the read-only key, nonce, AAD and tag.
    // Its overlap with the payload, when in place, is exact.
    status(unsafe {
        operation(
            span(key),
            span(nonce.0),
            span(aad),
            input,
            span(tag.as_bytes()),
            output,
        )
    })
}

macro_rules! width {
    ($name:ident, $bytes:literal, $seal:literal, $open:literal) => {
        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        /// Key for CCM authenticated encryption.
        pub type $name = Key<$bytes>;

        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        impl Key<$bytes> {
            crate::key_material::key_constructor!($bytes);

            super::detached_methods!(Nonce<'_>, tc_capability = $seal, tc_capability = $open);
        }
    };
}

width!(Aes128, 16, "aes128-ccm-seal", "aes128-ccm-open");
width!(Aes192, 24, "aes192-ccm-seal", "aes192-ccm-open");
width!(Aes256, 32, "aes256-ccm-seal", "aes256-ccm-open");
