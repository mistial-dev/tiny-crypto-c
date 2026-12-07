// SPDX-License-Identifier: GPL-2.0-or-later
use super::{public_key::PublicKey, workspace, WorkBudget, WorkspaceWord};
use crate::{status, Error};
use core::{marker::PhantomData, mem::MaybeUninit};
use tiny_crypto_c_sys as sys;

/// A public key with a cached Montgomery value for repeated verification.
pub struct PreparedPublicKey<'a, const N: usize> {
    setup: sys::TC_RSA_prepared_public_key,
    borrowed: PhantomData<(&'a [u8], &'a mut [WorkspaceWord])>,
}

impl<'a, const N: usize> PreparedPublicKey<'a, N> {
    /// Words held in the cache until this key is dropped.
    pub const fn cache_words() -> usize {
        N / core::mem::size_of::<WorkspaceWord>()
    }

    /// Temporary scratch limbs needed to populate the cache.
    pub const fn prepare_workspace_words() -> usize {
        2 * Self::cache_words()
    }

    /// Work units charged to populate the cache.
    pub const fn prepare_work() -> u32 {
        16 * N as u32 + 1
    }

    /// Cache the key's public Montgomery value. The cache and key bytes remain
    /// borrowed for verification. Temporary scratch is reusable after this call.
    pub fn prepare(
        key: &PublicKey<'a, N>,
        cache: &'a mut [WorkspaceWord],
        scratch: &mut [WorkspaceWord],
        work: &mut WorkBudget,
    ) -> Result<Self, Error> {
        let mut setup = MaybeUninit::zeroed();
        status(unsafe {
            sys::TC_RSA_prepare_public_key(
                setup.as_mut_ptr(),
                &key.native(),
                &workspace(cache),
                &workspace(scratch),
                &mut work.0,
            )
        })?;
        // C copies the descriptors, which point to the borrowed buffers.
        Ok(Self {
            setup: unsafe { setup.assume_init() },
            borrowed: PhantomData,
        })
    }

    pub(super) fn native(&self) -> &sys::TC_RSA_prepared_public_key {
        &self.setup
    }

    pub(super) fn public_work(&self) -> u32 {
        unsafe { sys::TC_RSA_prepared_public_work(&self.setup) }
    }
}

impl<const N: usize> Drop for PreparedPublicKey<'_, N> {
    fn drop(&mut self) {
        unsafe { sys::TC_RSA_prepared_public_key_clear(&mut self.setup) };
    }
}
