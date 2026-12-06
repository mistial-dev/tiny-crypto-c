// SPDX-License-Identifier: GPL-2.0-or-later
//! RSA operations with explicit work limits and caller-owned scratch.
//! Select operations and modulus widths independently.

#![cfg_attr(
    tc_capability = "rsa2048-raw-public",
    doc = r#"
```no_run
use tiny_crypto_rust::{
    rsa::{rsa2048::PublicKey, WorkBudget, WorkspaceWord},
    Error,
};

fn apply(
    modulus: &[u8; 256],
    exponent: &[u8],
    input: &[u8; 256],
    output: &mut [u8; 256],
    scratch: &mut [WorkspaceWord],
) -> Result<(), Error> {
    let key = PublicKey::from_components(modulus, exponent)?;
    let mut budget = WorkBudget::new(key.raw_work());
    key.apply_raw(input, output, scratch, &mut budget)
}
```
"#
)]
#![cfg_attr(
    tc_capability = "rsa2048-pkcs1v15-encode-sha256",
    doc = r#"
```
use tiny_crypto_rust::rsa::{rsa2048::pkcs1v15::Sha256, WorkBudget};

fn encode_digest(digest: &[u8; 32]) -> Result<[u8; 256], tiny_crypto_rust::Error> {
    let mut representative = [0; 256];
    let mut budget = WorkBudget::new(Sha256::encode_work());
    Sha256::encode(digest, &mut representative, &mut budget)?;
    Ok(representative)
}
```
"#
)]

use tiny_crypto_c_sys as sys;

#[cfg(tc_rsa_keygen)]
mod keygen;
#[cfg(tc_rsa_raw_public)]
mod public_key;

pub use crate::execution::WorkBudget;
#[cfg(tc_rsa_keygen)]
pub use crate::execution::{Entropy, EntropyError};
#[cfg(tc_rsa_keygen)]
pub use keygen::{GenerationLimits, Generator, KeyParts, Progress};

#[cfg(tc_rsa_keygen)]
use crate::Error;

/// Limb type for the selected native RSA arithmetic.
pub type WorkspaceWord = sys::TC_RSA_word;

#[cfg(any(tc_rsa_keygen, tc_rsa_raw_public))]
fn workspace(words: &mut [WorkspaceWord]) -> sys::TC_RSA_workspace {
    sys::TC_RSA_workspace {
        words: words.as_mut_ptr(),
        capacity: words.len(),
    }
}

#[cfg(tc_rsa_encode_v15)]
macro_rules! pkcs1v15_encoder {
    ($feature:literal, $name:ident, $hash:ident, $digest_bytes:literal, $modulus:literal) => {
        #[doc = concat!("PKCS #1 v1.5 encoding for ", stringify!($name), ".")]
        #[cfg(tc_capability = $feature)]
        pub struct $name;

        #[cfg(tc_capability = $feature)]
        impl $name {
            /// Work units for encoding one representative.
            pub fn encode_work() -> u32 {
                let options = sys::TC_RSA_v15_options { hash: sys::$hash };
                unsafe { sys::TC_RSA_encode_v15_work(&options, $modulus) }
            }

            /// Encode a precomputed digest into a modulus-width representative.
            pub fn encode(
                digest: &[u8; $digest_bytes],
                output: &mut [u8; $modulus],
                work: &mut WorkBudget,
            ) -> Result<(), Error> {
                let options = sys::TC_RSA_v15_options { hash: sys::$hash };
                crate::status(unsafe {
                    sys::TC_RSA_encode_v15_digest(
                        &options,
                        crate::span(digest),
                        crate::buffer(output),
                        &mut work.0,
                    )
                })
            }
        }
    };
}

macro_rules! modulus {
    ($keygen:literal, $raw_public:literal, $module:ident, $bits:literal, $modulus:literal, $prime:literal,
      $(($v15:literal, $digest:ident, $hash:ident, $size:literal)),+) => {
        #[cfg(any(tc_capability = $keygen, tc_capability = $raw_public, $(tc_capability = $v15),+))]
        pub mod $module {
            #[cfg(tc_capability = $keygen)]
            use super::*;

            /// Borrowed public key with a selected modulus width.
            #[cfg(tc_capability = $raw_public)]
            pub type PublicKey<'a> = super::public_key::PublicKey<'a, $modulus>;

            /// PKCS #1 v1.5 encoding for prehashed hardware-signing workflows.
            #[cfg(any($(tc_capability = $v15),+))]
            pub mod pkcs1v15 {
                use crate::{rsa::WorkBudget, Error};
                use tiny_crypto_c_sys as sys;

                $(pkcs1v15_encoder!($v15, $digest, $hash, $size, $modulus);)+
            }

            #[cfg(tc_capability = $keygen)]
            pub type KeyParts = super::KeyParts<$modulus, $prime>;
            #[cfg(tc_capability = $keygen)]
            pub type Generator<'a> = super::Generator<'a, $modulus, $prime>;

            #[cfg(tc_capability = $keygen)]
            pub fn workspace_words() -> usize {
                // The operation and width come from this configured capability.
                unsafe {
                    sys::TC_RSA_workspace_words(
                        sys::TC_RSA_operation_TC_RSA_OPERATION_KEYGEN,
                        $bits,
                    )
                }
            }

            #[cfg(tc_capability = $keygen)]
            pub fn minimum_step_work() -> u32 {
                // The width is the one selected by this module.
                unsafe { sys::TC_RSA_keygen_step_work($bits) }
            }

            #[cfg(tc_capability = $keygen)]
            pub fn generate<'a>(
                output: &'a mut KeyParts,
                scratch: &'a mut [WorkspaceWord],
                limits: GenerationLimits,
            ) -> Result<Generator<'a>, Error> {
                Generator::start($bits, output, scratch, limits)
            }
        }
    };
}

modulus!(
    "rsa1024-keygen",
    "rsa1024-raw-public",
    rsa1024,
    1024,
    128,
    64,
    (
        "rsa1024-pkcs1v15-encode-sha1",
        Sha1,
        TC_hash_algorithm_TC_HASH_SHA1,
        20
    ),
    (
        "rsa1024-pkcs1v15-encode-sha224",
        Sha224,
        TC_hash_algorithm_TC_HASH_SHA224,
        28
    ),
    (
        "rsa1024-pkcs1v15-encode-sha256",
        Sha256,
        TC_hash_algorithm_TC_HASH_SHA256,
        32
    ),
    (
        "rsa1024-pkcs1v15-encode-sha384",
        Sha384,
        TC_hash_algorithm_TC_HASH_SHA384,
        48
    ),
    (
        "rsa1024-pkcs1v15-encode-sha512",
        Sha512,
        TC_hash_algorithm_TC_HASH_SHA512,
        64
    )
);

modulus!(
    "rsa2048-keygen",
    "rsa2048-raw-public",
    rsa2048,
    2048,
    256,
    128,
    (
        "rsa2048-pkcs1v15-encode-sha1",
        Sha1,
        TC_hash_algorithm_TC_HASH_SHA1,
        20
    ),
    (
        "rsa2048-pkcs1v15-encode-sha224",
        Sha224,
        TC_hash_algorithm_TC_HASH_SHA224,
        28
    ),
    (
        "rsa2048-pkcs1v15-encode-sha256",
        Sha256,
        TC_hash_algorithm_TC_HASH_SHA256,
        32
    ),
    (
        "rsa2048-pkcs1v15-encode-sha384",
        Sha384,
        TC_hash_algorithm_TC_HASH_SHA384,
        48
    ),
    (
        "rsa2048-pkcs1v15-encode-sha512",
        Sha512,
        TC_hash_algorithm_TC_HASH_SHA512,
        64
    )
);

modulus!(
    "rsa3072-keygen",
    "rsa3072-raw-public",
    rsa3072,
    3072,
    384,
    192,
    (
        "rsa3072-pkcs1v15-encode-sha1",
        Sha1,
        TC_hash_algorithm_TC_HASH_SHA1,
        20
    ),
    (
        "rsa3072-pkcs1v15-encode-sha224",
        Sha224,
        TC_hash_algorithm_TC_HASH_SHA224,
        28
    ),
    (
        "rsa3072-pkcs1v15-encode-sha256",
        Sha256,
        TC_hash_algorithm_TC_HASH_SHA256,
        32
    ),
    (
        "rsa3072-pkcs1v15-encode-sha384",
        Sha384,
        TC_hash_algorithm_TC_HASH_SHA384,
        48
    ),
    (
        "rsa3072-pkcs1v15-encode-sha512",
        Sha512,
        TC_hash_algorithm_TC_HASH_SHA512,
        64
    )
);

modulus!(
    "rsa4096-keygen",
    "rsa4096-raw-public",
    rsa4096,
    4096,
    512,
    256,
    (
        "rsa4096-pkcs1v15-encode-sha1",
        Sha1,
        TC_hash_algorithm_TC_HASH_SHA1,
        20
    ),
    (
        "rsa4096-pkcs1v15-encode-sha224",
        Sha224,
        TC_hash_algorithm_TC_HASH_SHA224,
        28
    ),
    (
        "rsa4096-pkcs1v15-encode-sha256",
        Sha256,
        TC_hash_algorithm_TC_HASH_SHA256,
        32
    ),
    (
        "rsa4096-pkcs1v15-encode-sha384",
        Sha384,
        TC_hash_algorithm_TC_HASH_SHA384,
        48
    ),
    (
        "rsa4096-pkcs1v15-encode-sha512",
        Sha512,
        TC_hash_algorithm_TC_HASH_SHA512,
        64
    )
);
