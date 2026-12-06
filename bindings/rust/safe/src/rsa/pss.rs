// SPDX-License-Identifier: GPL-2.0-or-later
//! PSS encoding, signing and signature verification.
//!
//! Choose the message hash, MGF1 hash, and RSA modulus size through your
//! Cargo features or application manifest. The selected operations define
//! which methods are available for each parameter set.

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
#![cfg_attr(
    any(
        feature = "rsa2048-pss-verify-prepared-sha256-mgf1-sha256",
        feature = "full"
    ),
    doc = r#"
```no_run
use tiny_crypto_rust::{
    rsa::{
        pss::{Pss, Sha256},
        rsa2048::{PreparedPublicKey, PublicKey},
        WorkBudget,
    },
    Error,
};

fn verify(
    modulus: &[u8; 256],
    exponent: &[u8],
    digest: &[u8; 32],
    signature: &[u8; 256],
) -> Result<(), Error> {
    type Verifier = Pss<256, Sha256, Sha256>;
    let key = PublicKey::from_components(modulus, exponent)?;
    let mut cache = [0; PreparedPublicKey::cache_words()];
    let mut scratch = [0; Verifier::verify_prepared_workspace_words()];
    let mut work = WorkBudget::new(PreparedPublicKey::prepare_work());
    let prepared = PreparedPublicKey::prepare(&key, &mut cache, &mut scratch, &mut work)?;
    let salt_bytes = 32;
    let mut work = WorkBudget::new(Verifier::verify_prepared_work(&prepared, salt_bytes)?);
    Verifier::verify_prepared(&prepared, digest, signature, salt_bytes, &mut scratch, &mut work)
}
```
"#
)]
#![cfg_attr(
    any(feature = "rsa2048-pss-sign-sha256-mgf1-sha256", feature = "full"),
    doc = r#"
```no_run
use core::num::NonZeroUsize;
use tiny_crypto_rust::{
    rsa::{
        pss::{Pss, Sha256, SigningOptions},
        rsa2048::PrivateKeyComponents,
        Blinding, WorkBudget,
    },
    Entropy, Error,
};

fn sign(
    key: &PrivateKeyComponents<'_>,
    digest: &[u8; 32],
    entropy: &mut impl Entropy,
) -> Result<[u8; 256], Error> {
    type Signer = Pss<256, Sha256, Sha256>;
    let attempts = NonZeroUsize::new(4).unwrap();
    let salt_bytes = 32;
    let mut work = WorkBudget::new(Signer::signing_work(key, salt_bytes, attempts)?);
    let mut scratch = [0; Signer::signing_workspace_words()];
    let mut signature = [0; 256];
    let options = SigningOptions::new(salt_bytes, Blinding::new(entropy, attempts));
    Signer::sign(key, digest, &mut signature, &mut scratch, &mut work, options)?;
    Ok(signature)
}
```
"#
)]

#[cfg(any(tc_rsa_encode_pss, tc_rsa_verify_pss, tc_rsa_prepare_pss))]
use crate::status;
use crate::{span, Error};
use core::marker::PhantomData;
use tiny_crypto_c_sys as sys;

use super::WorkBudget;
#[cfg(any(tc_rsa_verify_pss, tc_rsa_prepare_pss, tc_rsa_sign_pss))]
use super::{workspace, WorkspaceWord};
#[cfg(tc_rsa_sign_pss)]
use {super::Blinding, crate::Entropy, core::num::NonZeroUsize};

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

/// Salt length and blinding parameters for one PSS signature.
#[cfg(tc_rsa_sign_pss)]
pub struct SigningOptions<'a, R> {
    salt_bytes: usize,
    blinding: Blinding<'a, R>,
}

#[cfg(tc_rsa_sign_pss)]
impl<'a, R: Entropy> SigningOptions<'a, R> {
    /// Set the salt length. A zero length skips the salt request.
    pub const fn new(salt_bytes: usize, blinding: Blinding<'a, R>) -> Self {
        Self {
            salt_bytes,
            blinding,
        }
    }
}

#[cfg(tc_rsa_sign_pss)]
fn sign_with_native_key(
    key: &sys::TC_RSA_private_key,
    options: &sys::TC_RSA_pss_options,
    digest: &[u8],
    signature: &mut [u8],
    scratch: &mut [WorkspaceWord],
    work: &mut WorkBudget,
    blinding: Blinding<'_, impl Entropy>,
) -> Result<(), Error> {
    blinding.execute(work, |execution| unsafe {
        sys::TC_RSA_sign_pss_digest(
            key,
            options,
            span(digest),
            crate::buffer(signature),
            &workspace(scratch),
            execution,
        )
    })
}

macro_rules! pss_operation {
    (encode, $width:literal, $module:ident, $bytes:literal, $words:ident) => {
        /// Work for encoding a digest with a salt of `salt_bytes` bytes.
        pub fn encode_work(salt_bytes: usize) -> Result<u32, Error> {
            Self::padding_work(salt_bytes)
        }

        /// Encode a precomputed digest using caller-supplied cryptographic salt.
        pub fn encode(
            digest: &[u8; $bytes],
            salt: &[u8],
            output: &mut [u8; $width],
            work: &mut WorkBudget,
        ) -> Result<(), Error> {
            status(unsafe {
                sys::TC_RSA_encode_pss_digest(
                    &Self::options(salt.len()),
                    span(digest),
                    span(salt),
                    crate::buffer(output),
                    &mut work.0,
                )
            })
        }
    };
    (verify, $width:literal, $module:ident, $bytes:literal, $words:ident) => {
        /// Temporary limbs needed for one-shot verification.
        pub const fn verify_workspace_words() -> usize {
            sys::$words as usize
        }

        /// Budget for verification with the expected salt length.
        pub fn verify_work(
            key: &super::$module::PublicKey<'_>,
            salt_bytes: usize,
        ) -> Result<u32, Error> {
            Self::padding_work(salt_bytes)?
                .checked_add(key.public_work())
                .ok_or(Error::Limit)
        }

        /// Verify a precomputed digest using the salt length required by the protocol.
        pub fn verify(
            key: &super::$module::PublicKey<'_>,
            digest: &[u8; $bytes],
            signature: &[u8; $width],
            salt_bytes: usize,
            scratch: &mut [WorkspaceWord],
            work: &mut WorkBudget,
        ) -> Result<(), Error> {
            status(unsafe {
                sys::TC_RSA_verify_pss_digest(
                    &key.native(),
                    &Self::options(salt_bytes),
                    span(digest),
                    span(signature),
                    &workspace(scratch),
                    &mut work.0,
                )
            })
        }
    };
    (verify_prepared, $width:literal, $module:ident, $bytes:literal, $words:ident) => {
        /// Temporary limbs needed for verification with a prepared key.
        pub const fn verify_prepared_workspace_words() -> usize {
            sys::$words as usize
        }

        /// Budget for verification with a prepared key and the expected salt length.
        pub fn verify_prepared_work(
            key: &super::$module::PreparedPublicKey<'_>,
            salt_bytes: usize,
        ) -> Result<u32, Error> {
            Self::padding_work(salt_bytes)?
                .checked_add(key.public_work())
                .ok_or(Error::Limit)
        }

        /// Verify a precomputed digest with a previously prepared public key.
        pub fn verify_prepared(
            key: &super::$module::PreparedPublicKey<'_>,
            digest: &[u8; $bytes],
            signature: &[u8; $width],
            salt_bytes: usize,
            scratch: &mut [WorkspaceWord],
            work: &mut WorkBudget,
        ) -> Result<(), Error> {
            status(unsafe {
                sys::TC_RSA_verify_pss_prepared(
                    key.native(),
                    &Self::options(salt_bytes),
                    span(digest),
                    span(signature),
                    &workspace(scratch),
                    &mut work.0,
                )
            })
        }
    };
    (sign, $width:literal, $module:ident, $bytes:literal, $words:ident) => {
        /// Budget for full-width signing, salt and all permitted blinding attempts.
        pub fn signing_work(
            key: &super::$module::PrivateKeyComponents<'_>,
            salt_bytes: usize,
            attempts: NonZeroUsize,
        ) -> Result<u32, Error> {
            Self::private_signing_work(&key.native(), salt_bytes, attempts)
        }

        /// Sign a precomputed digest with validated private components.
        pub fn sign(
            key: &super::$module::PrivateKeyComponents<'_>,
            digest: &[u8; $bytes],
            signature: &mut [u8; $width],
            scratch: &mut [WorkspaceWord],
            work: &mut WorkBudget,
            options: SigningOptions<'_, impl Entropy>,
        ) -> Result<(), Error> {
            sign_with_native_key(
                &key.native(),
                &Self::options(options.salt_bytes),
                digest,
                signature,
                scratch,
                work,
                options.blinding,
            )
        }
    };
    (sign_crt, $width:literal, $module:ident, $bytes:literal, $words:ident) => {
        /// Budget for CRT signing, salt and all permitted blinding attempts.
        pub fn signing_crt_work(
            key: &super::$module::PrivateKeyComponents<'_>,
            crt: super::CrtValues<'_>,
            salt_bytes: usize,
            attempts: NonZeroUsize,
        ) -> Result<u32, Error> {
            key.with_crt(crt, |key| {
                Self::private_signing_work(key, salt_bytes, attempts)
            })
        }

        /// Sign a precomputed digest with the key's validated CRT values.
        pub fn sign_with_crt(
            key: &super::$module::PrivateKeyComponents<'_>,
            crt: super::CrtValues<'_>,
            digest: &[u8; $bytes],
            signature: &mut [u8; $width],
            scratch: &mut [WorkspaceWord],
            work: &mut WorkBudget,
            options: SigningOptions<'_, impl Entropy>,
        ) -> Result<(), Error> {
            key.with_crt(crt, |key| {
                sign_with_native_key(
                    key,
                    &Self::options(options.salt_bytes),
                    digest,
                    signature,
                    scratch,
                    work,
                    options.blinding,
                )
            })
        }
    };
}

macro_rules! pss_profiles {
    ($(($test:ident, $module:ident, $width:literal, $hash:ident, $bytes:literal, $mgf:ident,
       $words:ident, [$($operation:ident),+], [$($sign_words:ident)?])),+ $(,)?) => {
        $(
            impl Pss<$width, $hash, $mgf> {
                /// Largest salt that fits this modulus and message hash.
                pub const MAX_SALT_BYTES: usize = $width - $bytes - 2;

                fn padding_work(salt_bytes: usize) -> Result<u32, Error> {
                    if salt_bytes > Self::MAX_SALT_BYTES {
                        return Err(Error::Invalid);
                    }
                    let options = Self::options(salt_bytes);
                    match unsafe { sys::TC_RSA_encode_pss_work(&options, $width) } {
                        0 => Err(Error::Limit),
                        work => Ok(work),
                    }
                }

                fn options(salt_length: usize) -> sys::TC_RSA_pss_options {
                    sys::TC_RSA_pss_options {
                        hash: <$hash as Hash>::ID,
                        mgf_hash: <$mgf as Hash>::ID,
                        salt_length,
                    }
                }

                $(
                    /// Temporary limbs needed for signing.
                    pub const fn signing_workspace_words() -> usize {
                        sys::$sign_words as usize
                    }

                    fn private_signing_work(
                        key: &sys::TC_RSA_private_key,
                        salt_bytes: usize,
                        attempts: NonZeroUsize,
                    ) -> Result<u32, Error> {
                        let padding = Self::padding_work(salt_bytes)?;
                        let private = super::signing::private_work(key, attempts)?;
                        padding
                            .checked_add(u32::from(salt_bytes != 0))
                            .and_then(|cost| cost.checked_add(private))
                            .ok_or(Error::Limit)
                    }
                )?

                $(pss_operation!($operation, $width, $module, $bytes, $words);)+
            }
        )+
    };
}

include!(concat!(env!("OUT_DIR"), "/pss_profiles.rs"));
