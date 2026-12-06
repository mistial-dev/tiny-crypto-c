// SPDX-License-Identifier: GPL-2.0-or-later
use super::{workspace, WorkBudget, WorkspaceWord};
use crate::{buffer, execution::with_entropy, span, Entropy, Error};
use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;

/// Entropy source and attempt limit for one private operation.
pub struct Blinding<'a, R> {
    entropy: &'a mut R,
    attempts: NonZeroUsize,
}

impl<'a, R: Entropy> Blinding<'a, R> {
    /// Borrow cryptographic entropy and set the maximum number of blinding requests.
    pub const fn new(entropy: &'a mut R, attempts: NonZeroUsize) -> Self {
        Self { entropy, attempts }
    }
}

pub(super) fn v15_work(
    key: &sys::TC_RSA_private_key,
    options: &sys::TC_RSA_v15_options,
    modulus_bytes: usize,
    attempts: NonZeroUsize,
) -> Result<u32, Error> {
    let encode = unsafe { sys::TC_RSA_encode_v15_work(options, modulus_bytes) };
    let private = unsafe { sys::TC_RSA_private_work(key, attempts.get()) };
    if private == 0 {
        return Err(Error::Limit);
    }
    private.checked_add(encode).ok_or(Error::Limit)
}

pub(super) fn sign_v15(
    key: &sys::TC_RSA_private_key,
    options: &sys::TC_RSA_v15_options,
    digest: &[u8],
    signature: &mut [u8],
    scratch: &mut [WorkspaceWord],
    work: &mut WorkBudget,
    blinding: Blinding<'_, impl Entropy>,
) -> Result<(), Error> {
    with_entropy(
        blinding.entropy,
        blinding.attempts.get(),
        work,
        |execution| unsafe {
            sys::TC_RSA_sign_v15_digest(
                key,
                options,
                span(digest),
                buffer(signature),
                &workspace(scratch),
                execution,
            )
        },
    )
}
