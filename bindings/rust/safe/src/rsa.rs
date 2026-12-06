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

fn workspace(words: &mut [WorkspaceWord]) -> sys::TC_RSA_workspace {
    sys::TC_RSA_workspace {
        words: words.as_mut_ptr(),
        capacity: words.len(),
    }
}

macro_rules! modulus {
    ($keygen:literal, $raw_public:literal, $module:ident, $bits:literal, $modulus:literal, $prime:literal) => {
        #[cfg(any(tc_capability = $keygen, tc_capability = $raw_public))]
        pub mod $module {
            #[cfg(tc_capability = $keygen)]
            use super::*;

            /// Borrowed public key with a selected modulus width.
            #[cfg(tc_capability = $raw_public)]
            pub type PublicKey<'a> = super::public_key::PublicKey<'a, $modulus>;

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
    64
);
modulus!(
    "rsa2048-keygen",
    "rsa2048-raw-public",
    rsa2048,
    2048,
    256,
    128
);
modulus!(
    "rsa3072-keygen",
    "rsa3072-raw-public",
    rsa3072,
    3072,
    384,
    192
);
modulus!(
    "rsa4096-keygen",
    "rsa4096-raw-public",
    rsa4096,
    4096,
    512,
    256
);
