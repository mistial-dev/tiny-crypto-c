// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-CMAC authentication as specified by SP 800-38B.
//!
//! Enable generation and verification separately for each AES key width.
//! Use a full tag unless the protocol specifies a truncated one.
//! Short tags require limits on failed verification attempts per key.

#![cfg_attr(
    tc_capability = "aes128-cmac-generate",
    doc = r#"
Generate a tag with the `aes128-cmac-generate` feature.

```
use tiny_crypto_rust::mac::cmac::Aes128;

# fn main() -> Result<(), tiny_crypto_rust::Error> {
let key = Aes128::new([0x2b; 16]); // Use an application-provisioned key.
let mut stream = key.authenticator()?;
stream.update(b"first chunk")?;
stream.update(b"second chunk")?;
let tag = stream.finalize()?;
assert_eq!(tag, key.authenticate(b"first chunksecond chunk")?);
# Ok(())
# }
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "aes128-cmac-generate",
        tc_capability = "aes256-cmac-verify",
        not(tc_capability = "aes128-cmac-verify")
    ),
    doc = r#"
An AES-128 generation-only key has no verification method.

```compile_fail,E0599
use tiny_crypto_rust::mac::cmac::Aes128;

let key = Aes128::new([0; 16]);
key.verify(b"message", &[0; 16]).unwrap();
```
"#
)]

#[cfg(tc_aes_cmac_generate)]
use crate::buffer;
use crate::{span, status, Error};
use tiny_crypto_c_sys as sys;

/// Full CMAC authentication tag.
pub type Tag = [u8; 16];

/// Smallest tag length accepted by the regular truncated-tag API.
pub const MIN_TAG_BYTES: usize = sys::TC_MIN_TAG_LEN as usize;

fn tag_length(length: usize, short: bool) -> Result<(), Error> {
    let allowed = if short {
        (1..MIN_TAG_BYTES).contains(&length)
    } else {
        (MIN_TAG_BYTES..=16).contains(&length)
    };
    if allowed {
        Ok(())
    } else {
        Err(Error::Argument)
    }
}

/// AES-CMAC key material. The owned bytes are wiped on drop.
pub struct Key<const N: usize>([u8; N]);

impl<const N: usize> Drop for Key<N> {
    fn drop(&mut self) {
        // The key owns the writable byte array.
        unsafe { sys::TC_secure_zero(self.0.as_mut_ptr().cast(), N) }
    }
}

#[cfg(tc_aes_cmac_generate)]
fn authenticate(key: &[u8], message: &[u8], tag: &mut [u8], short: bool) -> Result<(), Error> {
    tag_length(tag.len(), short)?;
    let operation = if short {
        sys::TC_AES_CMAC_short_tag
    } else {
        sys::TC_AES_CMAC
    };
    // Key and message are readable for this call and separate from the output.
    status(unsafe { operation(span(key), span(message), buffer(tag)) })
}

#[cfg(tc_aes_cmac_verify)]
fn verify(key: &[u8], message: &[u8], tag: &[u8], short: bool) -> Result<(), Error> {
    tag_length(tag.len(), short)?;
    let operation = if short {
        sys::TC_AES_CMAC_verify_short_tag
    } else {
        sys::TC_AES_CMAC_verify
    };
    // The three input slices remain readable during the native comparison.
    status(unsafe { operation(span(key), span(message), span(tag)) })
}

/// An incremental authenticator. Finishing consumes the stream and returns a
/// full tag. Dropping the stream clears the expanded key and buffered state.
#[cfg(tc_aes_cmac_generate)]
pub struct Authenticator(sys::TC_AES_CMAC_ctx);

#[cfg(tc_aes_cmac_generate)]
impl Authenticator {
    /// Storage occupied by the Rust streaming state.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    fn new(key: &[u8]) -> Result<Self, Error> {
        let mut state = core::mem::MaybeUninit::zeroed();
        // The native initializer fills the state before returning success.
        status(unsafe { sys::TC_AES_CMAC_init(state.as_mut_ptr(), span(key)) })?;
        Ok(Self(unsafe { state.assume_init() }))
    }

    /// Replace the zero initial chaining block before the first nonempty update.
    ///
    /// Use this only for a protocol that specifies chained CMAC. Derive the
    /// chaining block from trusted session state, and keep CMAC and cipher keys
    /// separate.
    pub fn set_chaining_value(&mut self, value: &[u8; 16]) -> Result<(), Error> {
        // The chaining block is readable and separate from the exclusive state.
        status(unsafe { sys::TC_AES_CMAC_set_iv(&mut self.0, span(value)) })
    }

    /// Absorb the next piece of the message.
    pub fn update(&mut self, message: &[u8]) -> Result<(), Error> {
        // The input slice cannot overlap the exclusive stream.
        status(unsafe { sys::TC_AES_CMAC_update(&mut self.0, span(message)) })
    }

    /// Return the full tag and clear the state.
    pub fn finalize(mut self) -> Result<Tag, Error> {
        let mut tag = [0; 16];
        // The stack output has full tag capacity and is separate from the state.
        status(unsafe { sys::TC_AES_CMAC_final(&mut self.0, buffer(&mut tag)) })?;
        Ok(tag)
    }
}

#[cfg(tc_aes_cmac_generate)]
impl Drop for Authenticator {
    fn drop(&mut self) {
        // The stream owns the native state.
        unsafe { sys::TC_AES_CMAC_ctx_clear(&mut self.0) }
    }
}

macro_rules! width {
    ($name:ident, $bytes:literal, $generate:literal, $verify:literal) => {
        #[cfg(any(tc_capability = $generate, tc_capability = $verify))]
        pub type $name = Key<$bytes>;

        #[cfg(any(tc_capability = $generate, tc_capability = $verify))]
        impl Key<$bytes> {
            /// Take ownership of the key bytes.
            pub fn new(bytes: [u8; $bytes]) -> Self {
                Self(bytes)
            }

            #[cfg(tc_capability = $generate)]
            /// Compute the full authentication tag for a message.
            pub fn authenticate(&self, message: &[u8]) -> Result<Tag, Error> {
                let mut tag = [0; 16];
                self.authenticate_into(message, &mut tag)?;
                Ok(tag)
            }

            #[cfg(tc_capability = $generate)]
            /// Write a tag of `MIN_TAG_BYTES` to 16 bytes into the entire output slice.
            pub fn authenticate_into(&self, message: &[u8], tag: &mut [u8]) -> Result<(), Error> {
                authenticate(&self.0, message, tag, false)
            }

            #[cfg(tc_capability = $generate)]
            /// Write a legacy tag shorter than `MIN_TAG_BYTES`.
            pub fn authenticate_short_into(
                &self,
                message: &[u8],
                tag: &mut [u8],
            ) -> Result<(), Error> {
                authenticate(&self.0, message, tag, true)
            }

            #[cfg(tc_capability = $generate)]
            /// Start a streaming authenticator under this key.
            pub fn authenticator(&self) -> Result<Authenticator, Error> {
                Authenticator::new(&self.0)
            }

            #[cfg(tc_capability = $verify)]
            /// Compare a regular or truncated tag in constant time.
            ///
            /// Returns `Error::Invalid` for a mismatch.
            pub fn verify(&self, message: &[u8], tag: &[u8]) -> Result<(), Error> {
                verify(&self.0, message, tag, false)
            }

            #[cfg(tc_capability = $verify)]
            /// Compare a legacy tag shorter than `MIN_TAG_BYTES` in constant time.
            pub fn verify_short(&self, message: &[u8], tag: &[u8]) -> Result<(), Error> {
                verify(&self.0, message, tag, true)
            }
        }
    };
}

width!(Aes128, 16, "aes128-cmac-generate", "aes128-cmac-verify");
width!(Aes192, 24, "aes192-cmac-generate", "aes192-cmac-verify");
width!(Aes256, 32, "aes256-cmac-generate", "aes256-cmac-verify");
