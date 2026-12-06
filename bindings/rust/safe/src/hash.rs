// SPDX-License-Identifier: GPL-2.0-or-later
//! One-shot digests and incremental hashers.

use crate::{span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

macro_rules! hasher {
    ($(#[$attribute:meta])* $feature:literal, $name:ident, $size:literal, $context:ident, $init:ident,
     $update:ident, $final:ident, $digest:ident) => {
        #[cfg(tc_capability = $feature)]
        $(#[$attribute])*
        pub struct $name(sys::$context);

        #[cfg(tc_capability = $feature)]
        impl $name {
            pub fn new() -> Result<Self, Error> {
                let mut context = MaybeUninit::<sys::$context>::zeroed();
                // The native initializer writes the context before returning success.
                status(unsafe { sys::$init(context.as_mut_ptr()) })?;
                Ok(Self(unsafe { context.assume_init() }))
            }

            pub fn update(&mut self, input: &[u8]) -> Result<(), Error> {
                // The byte slice cannot overlap the exclusively borrowed state.
                status(unsafe { sys::$update(&mut self.0, span(input)) })
            }

            pub fn finalize(mut self) -> Result<[u8; $size], Error> {
                let mut output = [0; $size];
                // The output has the full digest size and is disjoint from the state.
                status(unsafe { sys::$final(&mut self.0, output.as_mut_ptr()) })?;
                Ok(output)
            }

            pub fn digest(input: &[u8]) -> Result<[u8; $size], Error> {
                let mut output = [0; $size];
                // The output has the full digest size and is disjoint from input.
                status(unsafe { sys::$digest(span(input), output.as_mut_ptr()) })?;
                Ok(output)
            }
        }

        #[cfg(tc_capability = $feature)]
        impl Drop for $name {
            fn drop(&mut self) {
                // The hasher owns the writable native context.
                unsafe {
                    sys::TC_secure_zero(
                        (&mut self.0 as *mut sys::$context).cast(),
                        core::mem::size_of::<sys::$context>(),
                    )
                }
            }
        }
    };
}

hasher!(
    /// MD5 checksums for compatibility with existing formats.
    /// Use authenticated transport or an independent trust check for the input.
    "md5",
    Md5,
    16,
    TC_MD5_ctx,
    TC_MD5_init,
    TC_MD5_update,
    TC_MD5_final,
    TC_MD5_digest
);
hasher!(
    "sha1",
    Sha1,
    20,
    TC_SHA1_ctx,
    TC_SHA1_init,
    TC_SHA1_update,
    TC_SHA1_final,
    TC_SHA1_digest
);
hasher!(
    "sha224",
    Sha224,
    28,
    TC_SHA224_ctx,
    TC_SHA224_init,
    TC_SHA224_update,
    TC_SHA224_final,
    TC_SHA224_digest
);
hasher!(
    "sha256",
    Sha256,
    32,
    TC_SHA256_ctx,
    TC_SHA256_init,
    TC_SHA256_update,
    TC_SHA256_final,
    TC_SHA256_digest
);
hasher!(
    "sha384",
    Sha384,
    48,
    TC_SHA384_ctx,
    TC_SHA384_init,
    TC_SHA384_update,
    TC_SHA384_final,
    TC_SHA384_digest
);
hasher!(
    "sha512",
    Sha512,
    64,
    TC_SHA512_ctx,
    TC_SHA512_init,
    TC_SHA512_update,
    TC_SHA512_final,
    TC_SHA512_digest
);
