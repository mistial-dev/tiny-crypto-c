// SPDX-License-Identifier: GPL-2.0-or-later
//! PSS representatives for hardware and card signing.
//!
//! Choose the message hash, MGF1 hash, and RSA modulus size through your
//! Cargo features or application manifest. Each selected pair exposes its
//! own encoder. Obtain salt from a cryptographic entropy source.

#![cfg_attr(
    any(feature = "rsa2048-pss-encode-sha256-mgf1-sha256", feature = "full"),
    doc = r#"
```no_run
use tiny_crypto_rust::{rsa::{pss::{Pss, Sha256}, WorkBudget}, Error};

fn encode_for_card(digest: &[u8; 32], salt: &[u8; 32]) -> Result<[u8; 256], Error> {
    type Encoder = Pss<256, Sha256, Sha256>;
    let mut representative = [0; 256];
    let mut work = WorkBudget::new(Encoder::encode_work(salt.len())?);
    Encoder::encode(digest, salt, &mut representative, &mut work)?;
    Ok(representative)
}
```
"#
)]

use crate::{buffer, span, status, Error};
use core::marker::PhantomData;
use tiny_crypto_c_sys as sys;

use super::WorkBudget;

trait Hash {
    const ID: sys::TC_hash_algorithm;
}

macro_rules! hash {
    ($name:ident, $algorithm:ident, $doc:literal) => {
        #[doc = $doc]
        pub struct $name;

        impl Hash for $name {
            const ID: sys::TC_hash_algorithm = sys::$algorithm;
        }
    };
}

hash!(Sha1, TC_hash_algorithm_TC_HASH_SHA1, "SHA-1.");
hash!(Sha224, TC_hash_algorithm_TC_HASH_SHA224, "SHA-224.");
hash!(Sha256, TC_hash_algorithm_TC_HASH_SHA256, "SHA-256.");
hash!(Sha384, TC_hash_algorithm_TC_HASH_SHA384, "SHA-384.");
hash!(Sha512, TC_hash_algorithm_TC_HASH_SHA512, "SHA-512.");

/// An EMSA-PSS parameter set with a modulus size in bytes.
///
/// `H` identifies the message hash and `M` identifies the MGF1 hash.
pub struct Pss<const N: usize, H, M>(PhantomData<(H, M)>);

macro_rules! pss_encoders {
    ($(($test:ident, $bytes:literal, $hash:ident, $digest_bytes:literal, $mgf:ident)),+ $(,)?) => {$(
        impl Pss<$bytes, $hash, $mgf> {
            /// Largest salt that fits this modulus and message hash.
            pub const MAX_SALT_BYTES: usize = $bytes - $digest_bytes - 2;

            /// Work for encoding a digest with a salt of `salt_bytes` bytes.
            pub fn encode_work(salt_bytes: usize) -> Result<u32, Error> {
                if salt_bytes > Self::MAX_SALT_BYTES {
                    return Err(Error::Invalid);
                }
                let options = Self::encoding_options(salt_bytes);
                match unsafe { sys::TC_RSA_encode_pss_work(&options, $bytes) } {
                    0 => Err(Error::Limit),
                    work => Ok(work),
                }
            }

            /// Encode a precomputed digest using caller-supplied cryptographic salt.
            pub fn encode(
                digest: &[u8; $digest_bytes],
                salt: &[u8],
                output: &mut [u8; $bytes],
                work: &mut WorkBudget,
            ) -> Result<(), Error> {
                let options = Self::encoding_options(salt.len());
                status(unsafe {
                    sys::TC_RSA_encode_pss_digest(
                        &options,
                        span(digest),
                        span(salt),
                        buffer(output),
                        &mut work.0,
                    )
                })
            }

            fn encoding_options(salt_length: usize) -> sys::TC_RSA_pss_options {
                sys::TC_RSA_pss_options {
                    hash: <$hash as Hash>::ID,
                    mgf_hash: <$mgf as Hash>::ID,
                    salt_length,
                }
            }
        }
    )+};
}

include!(concat!(env!("OUT_DIR"), "/pss_encoders.rs"));
