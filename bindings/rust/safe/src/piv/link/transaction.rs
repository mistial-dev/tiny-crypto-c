// SPDX-License-Identifier: GPL-2.0-or-later
//! What the Federal PIV and TWIC authentication transactions share. Each flow
//! names its own policy, scratch and errors, built from one set of declarations.

#[cfg(any(
    tc_capability = "piv-federal-authenticate",
    tc_capability = "twic-nexgen-authenticate-live-gzip"
))]
use crate::{
    gzip,
    piv::objects::certificate::{decode, DecodeProfile, Der},
};
use crate::{
    x509::{
        trust::{Context, OutcomeFor, Rejection},
        UtcTime,
    },
    Error,
};
#[cfg(any(
    tc_capability = "piv-federal-authenticate",
    tc_capability = "twic-nexgen-authenticate-live-gzip"
))]
use core::num::NonZeroUsize;

/// One stage of a transaction, naming the errors it reports.
pub(super) trait TrustCheck: Copy {
    type Error;

    /// The certificate path was rejected under its evidence policy.
    fn rejected(self, rejection: Rejection) -> Self::Error;
    /// Validation could not complete.
    fn failed(self, error: Error) -> Self::Error;
}

/// Take the accepted value of one stage, reporting both kinds of refusal under it.
pub(super) fn accepted<T, Check: TrustCheck>(
    outcome: Result<OutcomeFor<T>, Error>,
    check: Check,
) -> Result<T, Check::Error> {
    outcome
        .map_err(|error| check.failed(error))?
        .into_result()
        .map_err(|rejection| check.rejected(rejection))
}

/// Whether both trust contexts were built for the transaction's evaluation time.
pub(super) fn evaluated_at(card: &Context<'_>, content: &Context<'_>, at: UtcTime) -> bool {
    card.cms_path_inputs().1.at == at && content.cms_path_inputs().1.at == at
}

/// Require the closing clock sample to lie between the start of the transaction
/// and `expires`.
pub(super) fn within_transaction(
    started: UtcTime,
    ended: UtcTime,
    expires: UtcTime,
) -> Result<(), Error> {
    let ended = ended.to_unix_seconds();
    if ended < started.to_unix_seconds() || ended > expires.to_unix_seconds() {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}

/// Decode a stored certificate object, writing at most `limit` bytes to `output`.
#[cfg(any(
    tc_capability = "piv-federal-authenticate",
    tc_capability = "twic-nexgen-authenticate-live-gzip"
))]
pub(super) fn decode_certificate<'input>(
    encoded: &'input [u8],
    profile: DecodeProfile,
    limit: NonZeroUsize,
    workspace: &mut gzip::Workspace,
    work: &mut gzip::WorkBudget,
    output: &'input mut [u8],
) -> Result<&'input [u8], Error> {
    let capacity = output.len().min(limit.get());
    let decoded = decode(
        encoded,
        profile,
        limit,
        workspace,
        work,
        &mut output[..capacity],
    )?;
    Ok(match decoded.certificate {
        Der::Borrowed(der) | Der::Decompressed(der) => der,
    })
}

/// A flow's trust policy: the two trust contexts and the CMS rules, followed by
/// the fields particular to the flow.
macro_rules! transaction_policy {
    (
        $(#[$attribute:meta])*
        pub struct Policy<'input> {
            $($extra:tt)*
        }
    ) => {
        $(#[$attribute])*
        pub struct Policy<'input> {
            /// Trust context for the card's authentication certificates.
            pub card: &'input crate::x509::trust::Context<'input>,
            /// Trust policy for signed card content.
            pub content: &'input crate::x509::trust::Context<'input>,
            /// Verification policy for CMS signatures.
            pub cms: crate::cms::path::trust::Options,
            $($extra)*
        }

        crate::opaque_debug!(['input] Policy<'input>, Policy);
    };
}
pub(super) use transaction_policy;

/// A flow's scratch: the certificate, CMS and proof workspaces, followed by the
/// fields particular to the flow.
macro_rules! transaction_scratch {
    (
        $(#[$attribute:meta])*
        pub struct Scratch {
            $($extra:tt)*
        }
    ) => {
        $(#[$attribute])*
        pub struct Scratch<
            'work,
            'arena,
            'input,
            const FRAMES: usize,
            const OIDS: usize,
            const CRLS: usize,
            const NODES: usize,
            const DEPTH: usize,
            const POLICIES: usize,
            const CANDIDATES: usize,
        > {
            /// Temporary storage for decoding and checking the certificate.
            pub certificate: &'work mut crate::x509::CertificateWorkspace<FRAMES, OIDS>,
            /// Scratch space for CMS verification.
            pub cms: crate::cms::path::trust::Scratch<
                'work,
                'arena,
                'input,
                CRLS,
                NODES,
                DEPTH,
                POLICIES,
                CANDIDATES,
            >,
            /// Temporary storage for the key challenge.
            pub proof: &'work mut crate::piv::link::key_proof::Workspace,
            $($extra)*
        }

        crate::opaque_debug!(['work, 'arena, 'input, const FRAMES: usize, const OIDS: usize, const CRLS: usize, const NODES: usize, const DEPTH: usize, const POLICIES: usize, const CANDIDATES: usize] Scratch<'work, 'arena, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>, Scratch);
    };
}
pub(super) use transaction_scratch;

/// A flow's execution inputs: the signature and proof budgets, entropy and
/// clock, followed by the fields particular to the flow.
macro_rules! transaction_execution {
    (
        pub struct Execution<'a, Random, Clock> {
            $($extra:tt)*
        }
    ) => {
        /// Caller-supplied entropy and work budgets for a credential authentication.
        pub struct Execution<'a, Random, Clock> {
            /// Work reserved for checking signatures.
            pub signature_work: &'a mut crate::x509::SignatureBudget,
            /// Work reserved for verifying possession of the card key.
            pub proof_work: &'a mut crate::piv::link::key_proof::WorkBudget,
            /// Source of fresh random bytes for the operation.
            pub entropy: &'a mut Random,
            /// Supply the contexts' evaluation time before the reads, then
            /// current trusted time after the proof.
            pub now: Clock,
            $($extra)*
        }

        crate::opaque_debug!(['a, Random, Clock] Execution<'a, Random, Clock>, Execution);
    };
}
pub(super) use transaction_execution;
