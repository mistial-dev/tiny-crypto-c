// SPDX-License-Identifier: GPL-2.0-or-later
//! Short Weierstrass keys, ECDH, and prehashed ECDSA.
//! Key bytes use big-endian scalars and SEC 1 uncompressed points.

use crate::Error;

#[cfg(any(tc_ec_generate, tc_ec_sign_random))]
use crate::execution::with_entropy;
#[cfg(tc_ec_enabled)]
pub use crate::execution::WorkBudget;
#[cfg(any(tc_ec_generate, tc_ec_sign_random))]
pub use crate::execution::{Entropy, EntropyError};
use core::mem::{size_of, MaybeUninit};
use tiny_crypto_c_sys as sys;

/// SEC 1 uncompressed elliptic-curve point bytes.
///
/// Construction checks the uncompressed-point prefix. Use a curve operation
/// such as `validate_public_key` to check that the point is valid for a curve.
pub struct PublicKey<const N: usize>([u8; N]);

impl<const N: usize> PublicKey<N> {
    /// Store a point encoded with the SEC 1 uncompressed-point prefix.
    pub fn from_sec1(bytes: [u8; N]) -> Result<Self, Error> {
        if bytes.first() == Some(&4) {
            Ok(Self(bytes))
        } else {
            Err(Error::Invalid)
        }
    }

    /// Borrow the encoded point bytes.
    pub fn as_sec1(&self) -> &[u8; N] {
        &self.0
    }
}

/// Big-endian elliptic-curve scalar bytes, cleared when dropped.
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// Store scalar bytes. Curve operations check whether the scalar is valid.
    pub fn from_bytes(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Borrow the scalar bytes for an operation that accepts this curve key.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        // The array lives in this exclusive borrow for its full length.
        unsafe { sys::TC_secure_zero(self.0.as_mut_ptr().cast(), N) }
    }
}

/// One native operation, or one randomized candidate attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    DerivePublicKey,
    ValidatePublicKey,
    Agree,
    VerifyPrehashed,
    SignWithEntropy,
    SignDeterministic,
    Generate,
}

#[cfg(any(
    tc_ec_public,
    tc_ec_validate,
    tc_ec_ecdh,
    tc_ec_generate,
    tc_piv_cvc_verify
))]
/// Caller-owned scratch for public-key, ECDH, validation, and key-generation operations.
pub struct KeyWorkspace(MaybeUninit<sys::TC_EC_workspace>);

#[cfg(any(
    tc_ec_public,
    tc_ec_validate,
    tc_ec_ecdh,
    tc_ec_generate,
    tc_piv_cvc_verify
))]
impl KeyWorkspace {
    /// Size of this workspace in bytes.
    pub const BYTES: usize = size_of::<sys::TC_EC_workspace>();

    #[cfg(any(
        tc_piv_cvc_verify,
        tc_capability = "scp11-host-core",
        tc_capability = "scp11-card-core"
    ))]
    pub(crate) fn native_ptr(&mut self) -> *mut sys::TC_EC_workspace {
        self.0.as_mut_ptr()
    }

    /// Create uninitialized scratch for one native operation at a time.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

#[cfg(any(
    tc_ec_public,
    tc_ec_validate,
    tc_ec_ecdh,
    tc_ec_generate,
    tc_piv_cvc_verify
))]
impl Default for KeyWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(tc_ec_verify)]
/// Caller-owned scratch for one ECDSA verification at a time.
pub struct VerificationWorkspace(MaybeUninit<sys::TC_ECDSA_workspace>);

#[cfg(tc_ec_verify)]
impl VerificationWorkspace {
    /// Size of this workspace in bytes.
    pub const BYTES: usize = size_of::<sys::TC_ECDSA_workspace>();

    #[cfg(any(
        tc_x509_native_provider,
        all(
            tc_capability = "scp11-gp-certificates-core",
            any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core")
        )
    ))]
    pub(crate) fn native_ptr(&mut self) -> *mut sys::TC_ECDSA_workspace {
        self.0.as_mut_ptr()
    }

    /// Create uninitialized scratch for verification.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

#[cfg(tc_ec_verify)]
impl Default for VerificationWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(
    tc_ec_public,
    tc_ec_ecdh,
    tc_ec_generate,
    tc_ec_sign_random,
    tc_ec_sign_rfc6979
))]
fn buffer(bytes: &mut [u8]) -> sys::TC_buffer {
    sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    }
}

#[cfg(any(tc_ec_sign_random, tc_ec_sign_rfc6979))]
/// Caller-owned scratch for one ECDSA signing operation at a time.
pub struct SigningWorkspace(MaybeUninit<sys::TC_ECDSA_workspace>);

#[cfg(any(tc_ec_sign_random, tc_ec_sign_rfc6979))]
impl SigningWorkspace {
    /// Size of this workspace in bytes.
    pub const BYTES: usize = size_of::<sys::TC_ECDSA_workspace>();

    /// Create uninitialized scratch for signing.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

#[cfg(any(tc_ec_sign_random, tc_ec_sign_rfc6979))]
impl Default for SigningWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(tc_ec_sign_rfc6979)]
macro_rules! deterministic_signing {
    ($capability:literal, $function:ident, $algorithm:ident, $digest:literal, $sig:literal) => {
        #[cfg(tc_capability = $capability)]
        /// Sign a precomputed digest deterministically as specified by RFC 6979.
        ///
        /// The signature uses fixed-width, big-endian `r || s` encoding.
        pub fn $function(
            key: &PrivateKey,
            public_key: &PublicKey,
            digest: &[u8; $digest],
            attempts: usize,
            workspace: &mut SigningWorkspace,
            budget: &mut WorkBudget,
        ) -> Result<[u8; $sig], Error> {
            let options = sys::TC_ECDSA_sign_options {
                hash: sys::$algorithm,
                candidate_attempts: attempts,
            };
            let mut signature = [0; $sig];
            // Native signing borrows the disjoint key, digest, and output storage.
            status(unsafe {
                sys::TC_ECDSA_sign_digest(
                    CURVE,
                    &options,
                    span(key.as_bytes()),
                    span(public_key.as_sec1()),
                    span(digest),
                    buffer(&mut signature),
                    workspace.0.as_mut_ptr(),
                    &mut budget.0,
                )
            })?;
            Ok(signature)
        }
    };
}

macro_rules! curve {
    ($module:ident, $curve:ident, $scalar:literal, $point:literal, $sig:literal,
     $public:literal, $validate:literal, $dh:literal, $verify:literal, $generate:literal,
     signing($sign:literal, $sha1:literal, $sha224:literal, $sha256:literal,
             $sha384:literal, $sha512:literal)) => {
        #[cfg(any(tc_capability = $public, tc_capability = $validate, tc_capability = $dh,
                  tc_capability = $verify, tc_capability = $generate,
                  tc_capability = $sign, tc_capability = $sha1, tc_capability = $sha224,
                  tc_capability = $sha256, tc_capability = $sha384, tc_capability = $sha512))]
        pub mod $module {
            use super::*;
            #[cfg(any(tc_capability = $public, tc_capability = $validate, tc_capability = $dh,
                      tc_capability = $verify,
                      tc_capability = $sign, tc_capability = $sha1, tc_capability = $sha224,
                      tc_capability = $sha256, tc_capability = $sha384, tc_capability = $sha512))]
            use crate::{span, status};
            const CURVE: sys::TC_EC_curve = sys::$curve;
            pub type PublicKey = super::PublicKey<$point>;
            /// Private scalar type for this curve.
            pub type PrivateKey = Secret<$scalar>;

            /// Return the work-budget cost for an operation on this curve.
            ///
            /// Returns `None` when the linked build does not support the operation.
            pub fn work_units(operation: Operation) -> Option<u32> {
                let operation = match operation {
                    Operation::DerivePublicKey => sys::TC_EC_operation_TC_EC_OPERATION_PUBLIC_KEY,
                    Operation::ValidatePublicKey => sys::TC_EC_operation_TC_EC_OPERATION_VALIDATE,
                    Operation::Agree => sys::TC_EC_operation_TC_EC_OPERATION_ECDH,
                    Operation::VerifyPrehashed => sys::TC_EC_operation_TC_EC_OPERATION_VERIFY,
                    Operation::SignWithEntropy => sys::TC_EC_operation_TC_EC_OPERATION_SIGN_RANDOM,
                    Operation::SignDeterministic => sys::TC_EC_operation_TC_EC_OPERATION_SIGN_RFC6979,
                    Operation::Generate => sys::TC_EC_operation_TC_EC_OPERATION_GENERATE,
                };
                // Both enumerators come from the linked native headers.
                let units = unsafe { sys::TC_EC_operation_work(CURVE, operation) };
                (units != 0).then_some(units)
            }

            #[cfg(tc_capability = $public)]
            /// Derive the SEC 1 uncompressed public point from a private scalar.
            ///
            /// The caller supplies reusable scratch and a mutable work budget.
            pub fn derive_public_key(
                key: &PrivateKey,
                workspace: &mut KeyWorkspace,
                budget: &mut WorkBudget,
            ) -> Result<PublicKey, Error> {
                let mut point = [0; $point];
                // Exclusive buffers, borrowed input, and target-sized scratch.
                status(unsafe {
                    sys::TC_EC_public_key(
                        CURVE,
                        span(key.as_bytes()),
                        buffer(&mut point),
                        workspace.0.as_mut_ptr(),
                        &mut budget.0,
                    )
                })?;
                PublicKey::from_sec1(point)
            }

            #[cfg(tc_capability = $validate)]
            /// Check that the encoded point is valid on this curve.
            pub fn validate_public_key(
                key: &PublicKey,
                workspace: &mut KeyWorkspace,
                budget: &mut WorkBudget,
            ) -> Result<(), Error> {
                // The key and both writable arguments are disjoint.
                status(unsafe {
                    sys::TC_EC_validate_public_key(
                        CURVE,
                        span(key.as_sec1()),
                        workspace.0.as_mut_ptr(),
                        &mut budget.0,
                    )
                })
            }

            #[cfg(tc_capability = $dh)]
            /// Derive an ECDH shared secret from a private scalar and peer point.
            ///
            /// The returned shared secret is cleared when its [`Secret`] is dropped.
            pub fn agree(
                key: &PrivateKey,
                peer: &PublicKey,
                workspace: &mut KeyWorkspace,
                budget: &mut WorkBudget,
            ) -> Result<Secret<$scalar>, Error> {
                let mut secret = Secret([0; $scalar]);
                // The native call writes only to disjoint, caller-owned outputs.
                status(unsafe {
                    sys::TC_ECDH(
                        CURVE,
                        span(key.as_bytes()),
                        span(peer.as_sec1()),
                        buffer(&mut secret.0),
                        workspace.0.as_mut_ptr(),
                        &mut budget.0,
                    )
                })?;
                Ok(secret)
            }

            #[cfg(tc_capability = $verify)]
            /// Verify an ECDSA signature over a precomputed digest.
            ///
            /// The signature uses fixed-width, big-endian `r || s` encoding.
            pub fn verify_prehashed(
                key: &PublicKey,
                digest: &[u8],
                signature: &[u8; $sig],
                workspace: &mut VerificationWorkspace,
                budget: &mut WorkBudget,
            ) -> Result<(), Error> {
                // Native verification checks point membership using disjoint scratch.
                status(unsafe {
                    sys::TC_ECDSA_verify_digest(
                        CURVE,
                        span(key.as_sec1()),
                        span(digest),
                        span(signature),
                        workspace.0.as_mut_ptr(),
                        &mut budget.0,
                    )
                })
            }

            #[cfg(tc_capability = $generate)]
            /// Generate a private scalar and its matching public point.
            ///
            /// Entropy comes from `entropy`; the caller supplies scratch and a
            /// work budget for the curve operation.
            pub fn generate<R: Entropy>(
                entropy: &mut R, attempts: usize, workspace: &mut KeyWorkspace,
                budget: &mut WorkBudget,
            ) -> Result<(PrivateKey, PublicKey), Error> {
                let mut secret = Secret([0; $scalar]);
                let mut point = [0; $point];
                // The callback and writable buffers are disjoint and live until return.
                with_entropy(entropy, attempts, budget, |execution| unsafe {
                    sys::TC_EC_generate_key_pair(CURVE, buffer(&mut secret.0), buffer(&mut point),
                        workspace.0.as_mut_ptr(), execution)
                })?;
                Ok((secret, PublicKey::from_sec1(point)?))
            }

            #[cfg(tc_ec_sign_rfc6979)]
            deterministic_signing!($sha1, sign_rfc6979_sha1, TC_hash_algorithm_TC_HASH_SHA1, 20, $sig);
            #[cfg(tc_ec_sign_rfc6979)]
            deterministic_signing!($sha224, sign_rfc6979_sha224, TC_hash_algorithm_TC_HASH_SHA224, 28, $sig);
            #[cfg(tc_ec_sign_rfc6979)]
            deterministic_signing!($sha256, sign_rfc6979_sha256, TC_hash_algorithm_TC_HASH_SHA256, 32, $sig);
            #[cfg(tc_ec_sign_rfc6979)]
            deterministic_signing!($sha384, sign_rfc6979_sha384, TC_hash_algorithm_TC_HASH_SHA384, 48, $sig);
            #[cfg(tc_ec_sign_rfc6979)]
            deterministic_signing!($sha512, sign_rfc6979_sha512, TC_hash_algorithm_TC_HASH_SHA512, 64, $sig);

            #[cfg(tc_capability = $sign)]
            /// Sign a precomputed digest using caller-provided entropy.
            ///
            /// The signature uses fixed-width, big-endian `r || s` encoding.
            pub fn sign_prehashed<R: Entropy>(
                key: &PrivateKey, public_key: &PublicKey, digest: &[u8], entropy: &mut R,
                attempts: usize, workspace: &mut SigningWorkspace, budget: &mut WorkBudget,
            ) -> Result<[u8; $sig], Error> {
                let mut signature = [0; $sig];
                // The callback and writable buffers are disjoint and live until return.
                with_entropy(entropy, attempts, budget, |execution| unsafe {
                    sys::TC_ECDSA_sign_digest_external_random(CURVE, span(key.as_bytes()),
                        span(public_key.as_sec1()), span(digest), buffer(&mut signature),
                        workspace.0.as_mut_ptr(), execution)
                })?;
                Ok(signature)
            }
        }
    };
}

curve!(
    p192,
    TC_EC_curve_TC_EC_P192,
    24,
    49,
    48,
    "p192-derive-public-key",
    "p192-validate-public-key",
    "p192-ecdh",
    "p192-ecdsa-verify-prehashed",
    "p192-keygen",
    signing(
        "p192-ecdsa-sign-random",
        "p192-ecdsa-rfc6979-sha1",
        "p192-ecdsa-rfc6979-sha224",
        "p192-ecdsa-rfc6979-sha256",
        "p192-ecdsa-rfc6979-sha384",
        "p192-ecdsa-rfc6979-sha512"
    )
);
curve!(
    p256,
    TC_EC_curve_TC_EC_P256,
    32,
    65,
    64,
    "p256-derive-public-key",
    "p256-validate-public-key",
    "p256-ecdh",
    "p256-ecdsa-verify-prehashed",
    "p256-keygen",
    signing(
        "p256-ecdsa-sign-random",
        "p256-ecdsa-rfc6979-sha1",
        "p256-ecdsa-rfc6979-sha224",
        "p256-ecdsa-rfc6979-sha256",
        "p256-ecdsa-rfc6979-sha384",
        "p256-ecdsa-rfc6979-sha512"
    )
);
curve!(
    p384,
    TC_EC_curve_TC_EC_P384,
    48,
    97,
    96,
    "p384-derive-public-key",
    "p384-validate-public-key",
    "p384-ecdh",
    "p384-ecdsa-verify-prehashed",
    "p384-keygen",
    signing(
        "p384-ecdsa-sign-random",
        "p384-ecdsa-rfc6979-sha1",
        "p384-ecdsa-rfc6979-sha224",
        "p384-ecdsa-rfc6979-sha256",
        "p384-ecdsa-rfc6979-sha384",
        "p384-ecdsa-rfc6979-sha512"
    )
);
curve!(
    p521,
    TC_EC_curve_TC_EC_P521,
    66,
    133,
    132,
    "p521-derive-public-key",
    "p521-validate-public-key",
    "p521-ecdh",
    "p521-ecdsa-verify-prehashed",
    "p521-keygen",
    signing(
        "p521-ecdsa-sign-random",
        "p521-ecdsa-rfc6979-sha1",
        "p521-ecdsa-rfc6979-sha224",
        "p521-ecdsa-rfc6979-sha256",
        "p521-ecdsa-rfc6979-sha384",
        "p521-ecdsa-rfc6979-sha512"
    )
);
curve!(
    brainpool_p256,
    TC_EC_curve_TC_EC_BRAINPOOL_P256,
    32,
    65,
    64,
    "brainpool-p256-derive-public-key",
    "brainpool-p256-validate-public-key",
    "brainpool-p256-ecdh",
    "brainpool-p256-ecdsa-verify-prehashed",
    "brainpool-p256-keygen",
    signing(
        "brainpool-p256-ecdsa-sign-random",
        "brainpool-p256-ecdsa-rfc6979-sha1",
        "brainpool-p256-ecdsa-rfc6979-sha224",
        "brainpool-p256-ecdsa-rfc6979-sha256",
        "brainpool-p256-ecdsa-rfc6979-sha384",
        "brainpool-p256-ecdsa-rfc6979-sha512"
    )
);
curve!(
    brainpool_p384,
    TC_EC_curve_TC_EC_BRAINPOOL_P384,
    48,
    97,
    96,
    "brainpool-p384-derive-public-key",
    "brainpool-p384-validate-public-key",
    "brainpool-p384-ecdh",
    "brainpool-p384-ecdsa-verify-prehashed",
    "brainpool-p384-keygen",
    signing(
        "brainpool-p384-ecdsa-sign-random",
        "brainpool-p384-ecdsa-rfc6979-sha1",
        "brainpool-p384-ecdsa-rfc6979-sha224",
        "brainpool-p384-ecdsa-rfc6979-sha256",
        "brainpool-p384-ecdsa-rfc6979-sha384",
        "brainpool-p384-ecdsa-rfc6979-sha512"
    )
);
curve!(
    brainpool_p512,
    TC_EC_curve_TC_EC_BRAINPOOL_P512,
    64,
    129,
    128,
    "brainpool-p512-derive-public-key",
    "brainpool-p512-validate-public-key",
    "brainpool-p512-ecdh",
    "brainpool-p512-ecdsa-verify-prehashed",
    "brainpool-p512-keygen",
    signing(
        "brainpool-p512-ecdsa-sign-random",
        "brainpool-p512-ecdsa-rfc6979-sha1",
        "brainpool-p512-ecdsa-rfc6979-sha224",
        "brainpool-p512-ecdsa-rfc6979-sha256",
        "brainpool-p512-ecdsa-rfc6979-sha384",
        "brainpool-p512-ecdsa-rfc6979-sha512"
    )
);
