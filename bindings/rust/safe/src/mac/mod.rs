// SPDX-License-Identifier: GPL-2.0-or-later
//! Message authentication codes.

#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_aes_cmac_verify
))]
pub mod cmac;
#[cfg(any(
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
pub mod des_cmac;

#[cfg(tc_hmac)]
pub mod hmac;

#[cfg(any(
    tc_iso9797_generate_oneshot,
    tc_iso9797_generate_stream,
    tc_iso9797_verify
))]
pub mod iso9797;

#[cfg(any(
    tc_capability = "kmac256-generate-oneshot",
    tc_capability = "kmac256-generate-stream",
    tc_capability = "kmac256-verify"
))]
pub mod kmac256;

/// Compare a received tag with the leading bytes of a computed tag in constant
/// time, then wipe the computed tag.
#[cfg(any(
    tc_aes_cmac_generate_stream,
    tc_des_cmac_generate_stream,
    tc_iso9797_generate_stream,
    tc_hmac_generate_stream,
    tc_capability = "kmac256-generate-stream",
    tc_aes_dynamic_cmac_generate
))]
pub(crate) fn finish_verify(
    computed: &mut [u8],
    tag: &[u8],
    lengths: core::ops::RangeInclusive<usize>,
) -> Result<(), crate::Error> {
    let result = match computed.get(..tag.len()) {
        Some(prefix) if lengths.contains(&tag.len()) => {
            if crate::constant_time_eq(prefix, tag).passed() {
                Ok(())
            } else {
                Err(crate::Error::Invalid)
            }
        }
        _ => Err(crate::Error::Argument),
    };
    // SAFETY: The computed tag is exclusively borrowed.
    unsafe {
        tiny_crypto_c_sys::TC_secure_zero(computed.as_mut_ptr().cast(), computed.len());
    }
    result
}

#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_verify,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_verify
))]
fn cmac_tag_length(length: usize, min: usize, max: usize, short: bool) -> Result<(), crate::Error> {
    let allowed = if short {
        (1..min).contains(&length)
    } else {
        (min..=max).contains(&length)
    };
    if allowed {
        Ok(())
    } else {
        Err(crate::Error::Argument)
    }
}

#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_aes_cmac_verify,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
macro_rules! cmac_width {
    ($name:ident, $bytes:literal, $tag_bytes:literal, $oneshot:literal, $stream:literal, $verify:literal) => {
        #[cfg(any(tc_capability = $oneshot, tc_capability = $stream, tc_capability = $verify))]
        /// Key for computing and verifying message authentication codes.
        pub type $name = Key<$bytes>;

        #[cfg(any(tc_capability = $oneshot, tc_capability = $stream, tc_capability = $verify))]
        impl Key<$bytes> {
            crate::key_material::key_constructor!($bytes);

            #[cfg(tc_capability = $oneshot)]
            /// Compute the full authentication tag for a message.
            pub fn authenticate(&self, message: &[u8]) -> Result<Tag, Error> {
                let mut tag = [0; $tag_bytes];
                self.authenticate_into(message, &mut tag)?;
                Ok(tag)
            }

            #[cfg(tc_capability = $oneshot)]
            /// Fill the output slice with a regular or truncated tag.
            pub fn authenticate_into(&self, message: &[u8], tag: &mut [u8]) -> Result<(), Error> {
                authenticate(self.0.as_bytes(), message, tag, false)
            }

            #[cfg(tc_footgun_short_tags)]
            #[cfg(tc_capability = $oneshot)]
            /// Write a legacy tag shorter than `MIN_TAG_BYTES`.
            ///
            /// Footgun (`footgun-short-tags`): MAC and AEAD tags below 8 bytes can be forged by online guessing.
            /// See docs/footguns-rust.md.
            pub fn authenticate_short_tag(
                &self,
                message: &[u8],
                tag: &mut [u8],
            ) -> Result<(), Error> {
                authenticate(self.0.as_bytes(), message, tag, true)
            }

            #[cfg(tc_capability = $stream)]
            /// Start a streaming authenticator under this key.
            pub fn authenticator(&self) -> Result<Authenticator, Error> {
                Authenticator::new(self.0.as_bytes())
            }

            #[cfg(tc_capability = $verify)]
            /// Compare a regular or truncated tag in constant time.
            ///
            /// Returns `Error::Invalid` for a mismatch.
            pub fn verify(&self, message: &[u8], tag: &[u8]) -> Result<(), Error> {
                verify(self.0.as_bytes(), message, tag, false)
            }

            #[cfg(tc_footgun_short_tags)]
            #[cfg(tc_capability = $verify)]
            /// Compare a legacy tag shorter than `MIN_TAG_BYTES` in constant time.
            ///
            /// Footgun (`footgun-short-tags`): MAC and AEAD tags below 8 bytes can be forged by online guessing.
            /// See docs/footguns-rust.md.
            pub fn verify_short_tag(&self, message: &[u8], tag: &[u8]) -> Result<(), Error> {
                verify(self.0.as_bytes(), message, tag, true)
            }
        }
    };
}

#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_aes_cmac_verify,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
use cmac_width;

#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_aes_cmac_verify,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
/// The CMAC operations of one block cipher.
macro_rules! cmac_engine {
    (
        cfg: ($oneshot:meta, $stream:meta, $verify:meta),
        tag_bytes: $tag_bytes:literal,
        context: $context:ty,
        functions: {
            generate: $generate:path,
            short_tag: $short_tag:path,
            verify_tag: $verify_tag:path,
            verify_short_tag: $verify_short_tag:path,
            init: $init:path,
            set_iv: $set_iv:path,
            update: $update:path,
            finish: $finish:path,
            clear: $clear:path,
        }
    ) => {
        #[cfg($oneshot)]
        fn authenticate(key: &[u8], message: &[u8], tag: &mut [u8], short: bool) -> Result<(), Error> {
            cmac_tag_length(tag.len(), MIN_TAG_BYTES, $tag_bytes, short)?;
            let operation = crate::short_tag_operation!(short, $short_tag, $generate);
            // SAFETY: Key and message are readable for this call and separate from the output.
            status(unsafe { operation(crate::span(key), crate::span(message), crate::buffer(tag)) })
        }

        #[cfg($verify)]
        fn verify(key: &[u8], message: &[u8], tag: &[u8], short: bool) -> Result<(), Error> {
            cmac_tag_length(tag.len(), MIN_TAG_BYTES, $tag_bytes, short)?;
            let operation = crate::short_tag_operation!(short, $verify_short_tag, $verify_tag);
            // SAFETY: The three input slices remain readable during the native comparison.
            status(unsafe { operation(crate::span(key), crate::span(message), crate::span(tag)) })
        }

        /// An incremental authenticator. Finishing consumes the stream and returns a
        /// full tag. Dropping the stream clears the expanded key and buffered state.
        #[cfg($stream)]
        pub struct Authenticator($context);

        #[cfg($stream)]
        crate::opaque_debug!([] Authenticator, Authenticator);

        #[cfg($stream)]
        impl Authenticator {
            /// Storage occupied by the Rust streaming state.
            pub const BYTES: usize = core::mem::size_of::<Self>();

            fn new(key: &[u8]) -> Result<Self, Error> {
                let mut state = core::mem::MaybeUninit::zeroed();
                // SAFETY: The key remains readable and disjoint from the fresh context.
                status(unsafe { $init(state.as_mut_ptr(), crate::span(key)) })?;
                // SAFETY: The keyed CMAC initializer returned success.
                Ok(Self(unsafe { crate::take_keyed(&mut state) }))
            }

            /// Replace the zero initial chaining block before the first nonempty update.
            ///
            /// Use this only for a protocol that specifies chained CMAC. Derive the
            /// chaining block from trusted session state, and keep CMAC and cipher keys
            /// separate.
            pub fn set_chaining_value(&mut self, value: &[u8; $tag_bytes]) -> Result<(), Error> {
                // SAFETY: The chaining block is readable and separate from the exclusive state.
                status(unsafe { $set_iv(&mut self.0, crate::span(value)) })
            }

            /// Absorb the next piece of the message.
            pub fn update(&mut self, message: &[u8]) -> Result<(), Error> {
                // SAFETY: The input slice cannot overlap the exclusive stream.
                status(unsafe { $update(&mut self.0, crate::span(message)) })
            }

            /// Return the full tag and clear the state.
            pub fn finalize(mut self) -> Result<Tag, Error> {
                let mut tag = [0; $tag_bytes];
                // SAFETY: The stack output has full tag capacity and is separate from the state.
                status(unsafe { $finish(&mut self.0, crate::buffer(&mut tag)) })?;
                Ok(tag)
            }

            /// Finish the stream and compare a full or truncated tag in constant time.
            ///
            /// Returns [Error::Invalid] for a mismatch and [Error::Argument] for a
            /// length outside `MIN_TAG_BYTES` to the full tag.
            pub fn finalize_verify(self, tag: &[u8]) -> Result<(), Error> {
                let mut computed = self.finalize()?;
                crate::mac::finish_verify(&mut computed, tag, MIN_TAG_BYTES..=$tag_bytes)
            }

            #[cfg(tc_footgun_short_tags)]
            /// Finish the stream and compare a legacy tag shorter than `MIN_TAG_BYTES`.
            ///
            /// Footgun (`footgun-short-tags`): MAC and AEAD tags below 8 bytes can be forged by online guessing.
            /// See docs/footguns-rust.md.
            pub fn finalize_verify_short_tag(self, tag: &[u8]) -> Result<(), Error> {
                let mut computed = self.finalize()?;
                crate::mac::finish_verify(&mut computed, tag, 1..=MIN_TAG_BYTES - 1)
            }
        }

        #[cfg($stream)]
        impl Drop for Authenticator {
            fn drop(&mut self) {
                // SAFETY: The stream owns the native state.
                unsafe { $clear(&mut self.0) }
            }
        }
    };
}
#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_aes_cmac_verify,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
use cmac_engine;
