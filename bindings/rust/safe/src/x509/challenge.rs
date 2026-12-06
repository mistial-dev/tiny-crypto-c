// SPDX-License-Identifier: GPL-2.0-or-later
//! One-use ECDSA proof-of-possession challenges.
//!
//! Supply a trusted public key, secure entropy, and a signature verifier.
//! Send the challenge digest through the protocol that binds the response
//! to the expected credential.

use super::signature::digest_provider;
use super::{DigestSignature, PublicKey, SignatureBudget, SignedDigest};
use crate::{execution::with_random, span, status, DigestAlgorithm, Entropy, Error};
use core::{mem::MaybeUninit, slice};
use tiny_crypto_c_sys as sys;

pub use crate::execution::WorkBudget;

/// Storage for one active challenge. It can be reused after verification or cancellation.
pub struct Workspace(MaybeUninit<sys::TC_key_challenge_workspace>);

impl Workspace {
    /// Number of bytes occupied by this workspace in the selected build.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }

    /// Draw a fresh digest of the selected hash length.
    pub fn prepare<'workspace, 'key>(
        &'workspace mut self,
        key: PublicKey<'key>,
        hash: DigestAlgorithm,
        entropy: &mut impl Entropy,
        work: &mut WorkBudget,
    ) -> Result<Pending<'workspace, 'key>, Error> {
        let algorithm = DigestSignature::Ecdsa { hash };
        let mut output = MaybeUninit::uninit();
        let result = with_random(entropy, |random| unsafe {
            sys::TC_key_challenge_prepare(
                &key.native(),
                &sys::TC_key_challenge_options {
                    signature: algorithm.native(),
                },
                random,
                self.0.as_mut_ptr(),
                &mut work.0,
                output.as_mut_ptr(),
            )
        })?;
        status(result)?;
        // Success initializes the complete workspace and returns a span of its digest.
        let digest = unsafe { &self.0.assume_init_ref().digest };
        let output = unsafe { output.assume_init() };
        if output.data != digest.as_ptr() || output.length > digest.len() {
            self.clear();
            return Err(Error::NativeFailure);
        }
        Ok(Pending {
            workspace: self,
            key,
            algorithm,
            length: output.length,
        })
    }

    fn clear(&mut self) {
        // This call writes the complete workspace without reading its old bytes.
        unsafe { sys::TC_key_challenge_clear(self.0.as_mut_ptr()) }
    }
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        self.clear();
    }
}

/// A prepared challenge. It holds one workspace until it is consumed or dropped.
pub struct Pending<'workspace, 'key> {
    workspace: &'workspace mut Workspace,
    key: PublicKey<'key>,
    algorithm: DigestSignature,
    length: usize,
}

impl Pending<'_, '_> {
    /// Digest to send to the signer. Its lifetime ends before verification clears it.
    pub fn digest(&self) -> &[u8] {
        // Pending exists only after preparation and exclusively owns the workspace.
        unsafe { &self.workspace.0.assume_init_ref().digest[..self.length] }
    }

    /// Verify the response once and consume the challenge, including on failure.
    ///
    /// The verifier checks the signature and key under the supplied digest algorithm.
    /// Keep the verifier panic-free while native code holds the callback.
    pub fn verify(
        self,
        signature: &[u8],
        work: &mut WorkBudget,
        mut verify: impl FnMut(
            &SignedDigest<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let key = self.key;
        let algorithm = self.algorithm;
        let expected = self.digest().as_ptr();
        let length = self.length;
        let mut verify = |digest: sys::TC_bytes, budget: &mut SignatureBudget| {
            if digest.data != expected || digest.length != length {
                return Err(Error::NativeFailure);
            }
            // Native verification lends this initialized digest only for the callback.
            let digest = unsafe { slice::from_raw_parts(digest.data, digest.length) };
            verify(
                &SignedDigest {
                    digest,
                    algorithm,
                    signature,
                },
                &key,
                budget,
            )
        };
        let provider = digest_provider(&mut verify);
        status(unsafe {
            sys::TC_key_challenge_verify(
                &key.native(),
                span(signature),
                &provider,
                self.workspace.0.as_mut_ptr(),
                &mut work.0,
            )
        })
    }
}

impl Drop for Pending<'_, '_> {
    fn drop(&mut self) {
        self.workspace.clear();
    }
}
