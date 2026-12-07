// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate SignedData under an X.509 context's trust and CRL policy.

use super::{
    find_path_with_budget, SignedDataRequest, SignerPathOptions, SignerWorkspace, Workspace,
};
use crate::{
    cms::VerificationPolicy,
    x509::{
        revocation,
        trust::{Authenticated, Context, OutcomeFor},
        PublicKey, SignatureBudget, SignatureInput,
    },
    Error,
};

/// Limits and encoding policy specific to the CMS envelope.
pub struct Options {
    pub verification: VerificationPolicy,
    /// Total encoded bytes of the embedded collection and external candidates.
    pub max_candidate_bytes: usize,
}

/// Reusable X.509 and CMS scratch. Size the candidate index for the combined
/// embedded and external certificates.
pub struct Scratch<
    'work,
    'arena,
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
> {
    pub trust: crate::x509::trust::Scratch<'work, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES>,
    pub signer: &'work mut SignerWorkspace<CANDIDATES>,
    /// An empty buffer suffices for contiguous signatures.
    pub signature: &'work mut [u8],
}

/// A SignedData signer accepted for the exact envelope and content supplied.
pub struct AuthenticatedSignedData<'input, 'parts> {
    request: SignedDataRequest<'input, 'parts>,
    signer: Authenticated<'input>,
}

impl<'input, 'parts> AuthenticatedSignedData<'input, 'parts> {
    pub const fn request(&self) -> SignedDataRequest<'input, 'parts> {
        self.request
    }

    pub const fn signer(&self) -> &Authenticated<'input> {
        &self.signer
    }
}

/// A SignedData decision under the context's revocation policy.
pub type Outcome<'input, 'parts> = OutcomeFor<AuthenticatedSignedData<'input, 'parts>>;

/// Validate the selected signer's exact SignedData and its certificate path,
/// then apply the context's CRL policy to that path.
///
/// Put CRL signer certificates and their issuers in the context's source,
/// including records also carried in the CMS. Its certificate policy specifies
/// the signer's required key usage, purpose, time and trust anchors. Its
/// candidate count bounds embedded and external candidates together. The
/// callback verifies temporary certificate or CRL message views and CMS or
/// prepared CRL digests under the supplied key. All work uses the same budget.
///
/// The accepted value borrows the original message and source bytes. The
/// supplied workspaces are reusable on return.
pub fn authenticate_signed_data<
    'input,
    'parts,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    context: &Context<'input>,
    request: SignedDataRequest<'input, 'parts>,
    options: &Options,
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    budget: &mut SignatureBudget,
    mut verify: impl FnMut(
        SignatureInput<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) -> Result<Outcome<'input, 'parts>, Error> {
    request.check()?;
    if options.max_candidate_bytes == 0 {
        return Err(Error::Argument);
    }
    let (source, path, max_candidates) = context.cms_path_inputs();
    let options = SignerPathOptions {
        path,
        verification: options.verification,
        max_candidates,
        max_candidate_bytes: options.max_candidate_bytes,
    };
    let found = find_path_with_budget(
        request,
        source,
        &options,
        Workspace {
            validation: scratch.trust.validation,
            search: scratch.trust.search,
            signer: scratch.signer,
            signature: scratch.signature,
        },
        budget,
        &mut verify,
    )?;
    let key = found.validation.public_key;
    let path = context.retain_cms_path(found, scratch.trust.held_path)?;
    let outcome = context.check_path(
        path,
        key,
        revocation::Scratch {
            validation: scratch.trust.validation,
            search: scratch.trust.search,
            revocation: scratch.trust.revocation,
        },
        budget,
        verify,
    )?;
    Ok(outcome.map_accepted(|signer| AuthenticatedSignedData { request, signer }))
}
