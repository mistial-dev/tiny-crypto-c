// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-EAX with detached tags. Use a distinct nonce for each message sealed
//! under a key. Follow the protocol's nonce and tag length requirements.

#![cfg_attr(
    tc_capability = "aes128-eax-seal",
    doc = r#"
Seal a message with a full-length tag when `aes128-eax-seal` is enabled.

```
use tiny_crypto_rust::aead::eax::{Aes128, TagLength};

# fn seal_message(key: [u8; 16], nonce: &[u8; 16]) -> Result<(), tiny_crypto_rust::Error> {
let key = Aes128::new(&key);
let mut message = *b"packet";
let tag = key.seal_in_place(nonce, b"header", &mut message, TagLength::FULL)?;
assert_eq!(tag.as_bytes().len(), 16);
# Ok(())
# }
# seal_message([0; 16], &[0; 16]).unwrap();
```
"#
)]

use crate::{borrowed_in_place, buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

define_tag_length!(
    /// The number of bytes in a detached EAX tag.
    ///
    /// Lengths from 4 to 16 bytes are accepted. Truncation requires limits on
    /// failed verification attempts and on data processed per key. Prefer the longest tag the protocol supports.
    tc_aes_eax_tag_class,
    "EAX"
);

crate::key_material::key_wrapper! {
    /// Fixed-length AES key material, cleared on drop.
}

#[cfg(tc_aes_eax_seal)]
fn seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    length: TagLength,
) -> Result<Tag, Error> {
    if input.length > output.capacity {
        return Err(Error::Limit);
    }
    let mut tag = Tag {
        bytes: [0; 16],
        length,
    };
    let tag_out = buffer(tag.storage());
    let operation = crate::short_tag_operation!(
        length.is_short(),
        sys::TC_AES_EAX_encrypt_short_tag,
        sys::TC_AES_EAX_encrypt
    );
    // SAFETY: Each caller provides disjoint buffers or the exact in-place layout.
    // The tag lives in distinct storage.
    status(unsafe { operation(span(key), span(nonce), span(aad), input, output, tag_out) })?;
    Ok(tag)
}

#[cfg(tc_aes_eax_open)]
#[allow(clippy::too_many_arguments)]
fn open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    tag: &Tag,
    expected: TagLength,
    short: bool,
) -> Result<(), Error> {
    if input.length > output.capacity {
        return Err(Error::Limit);
    }
    expected.admit(short, tag.length, output.data, input.length)?;
    let operation = crate::short_tag_operation!(
        tag.length.is_short(),
        sys::TC_AES_EAX_decrypt_short_tag,
        sys::TC_AES_EAX_decrypt
    );
    // SAFETY: The output is disjoint from the read-only key, nonce, AAD and tag.
    // Its overlap with the payload, when in place, is exact.
    status(unsafe {
        operation(
            span(key),
            span(nonce),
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
        /// Key for EAX authenticated encryption.
        pub type $name = Key<$bytes>;

        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        impl Key<$bytes> {
            crate::key_material::key_constructor!($bytes);

            super::detached_methods!(&[u8], tc_capability = $seal, tc_capability = $open);
        }
    };
}

width!(Aes128, 16, "aes128-eax-seal", "aes128-eax-open");
width!(Aes192, 24, "aes192-eax-seal", "aes192-eax-open");
width!(Aes256, 32, "aes256-eax-seal", "aes256-eax-open");
