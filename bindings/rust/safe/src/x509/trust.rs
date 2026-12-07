// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate a certificate using a held trust source and indexed CRLs.

use super::{
    crl_index::Index,
    path::{CandidateSource, CertificateDer, PathOptions, PathWorkspace, SearchWorkspace},
    revocation::{self, CoverageDecision, Decision},
    PublicKey, SignatureBudget, SignatureInput, UtcTime,
};
use crate::Error;

/// Whether unavailable revocation evidence prevents acceptance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EvidencePolicy {
    #[default]
    Required,
    WhenAvailable,
}

/// Rules for the target path and the distinct paths of CRL signers.
pub struct Policy<'input> {
    pub certificate: PathOptions<'input>,
    pub revocation: revocation::Options<'input>,
    pub evidence: EvidencePolicy,
    pub max_candidates: usize,
}

/// Stable certificate and CRL sources for one policy and evaluation time.
pub struct Context<'input> {
    source: CandidateSource<'input>,
    crls: &'input Index<'input, 'input>,
    policy: Policy<'input>,
}

/// Scratch that can be reused as soon as authentication returns.
///
/// Reserve one held path slot per path member excluding the anchor. Size
/// the validation, search and revocation workspaces for the same operation.
pub struct Scratch<
    'work,
    'arena,
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
> {
    pub validation: &'work mut PathWorkspace<'arena>,
    pub search: &'work mut SearchWorkspace<DEPTH>,
    pub held_path: &'work mut [CertificateDer<'input>],
    pub revocation: &'work mut revocation::Workspace<CRLS, NODES, DEPTH, POLICIES>,
}

pub(crate) struct CoverageScratch<
    'work,
    'arena,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
> {
    pub(crate) validation: &'work mut PathWorkspace<'arena>,
    pub(crate) search: &'work mut SearchWorkspace<DEPTH>,
    pub(crate) revocation: &'work mut revocation::Workspace<CRLS, NODES, DEPTH, POLICIES>,
}

/// Revocation evidence at the accepted certificate's evaluation time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    Covered,
    Missing { certificate_index: usize },
}

/// A certificate accepted by the configured path and revocation policies.
#[derive(Debug)]
pub struct Authenticated<'der> {
    der: &'der [u8],
    key: PublicKey<'der>,
    at: UtcTime,
    anchor_index: usize,
    evidence: Evidence,
}

impl<'der> Authenticated<'der> {
    pub const fn der(&self) -> &'der [u8] {
        self.der
    }

    pub const fn public_key(&self) -> PublicKey<'der> {
        self.key
    }

    pub const fn evaluation_time(&self) -> UtcTime {
        self.at
    }

    /// Position of the selected anchor in the context's source.
    pub const fn anchor_index(&self) -> usize {
        self.anchor_index
    }

    pub const fn evidence(&self) -> Evidence {
        self.evidence
    }
}

/// A verified certificate decision under the configured revocation policy.
pub type Outcome<'der> = OutcomeFor<Authenticated<'der>>;

/// A revocation decision for an authenticated object.
#[derive(Debug)]
pub enum OutcomeFor<Accepted> {
    Accepted(Accepted),
    /// The path passed validation and lacked required evidence.
    MissingEvidence {
        certificate_index: usize,
    },
    Revoked {
        certificate_index: usize,
        revoked_at: UtcTime,
        invalidity_date: Option<UtcTime>,
        reason: u8,
    },
}

#[cfg(tc_cms_signed_data_path)]
impl<Accepted> OutcomeFor<Accepted> {
    pub(crate) fn map_accepted<T>(self, f: impl FnOnce(Accepted) -> T) -> OutcomeFor<T> {
        match self {
            Self::Accepted(value) => OutcomeFor::Accepted(f(value)),
            Self::MissingEvidence { certificate_index } => {
                OutcomeFor::MissingEvidence { certificate_index }
            }
            Self::Revoked {
                certificate_index,
                revoked_at,
                invalidity_date,
                reason,
            } => OutcomeFor::Revoked {
                certificate_index,
                revoked_at,
                invalidity_date,
                reason,
            },
        }
    }
}

impl<'input> Context<'input> {
    /// Both policies must use the same evaluation time and positive limits.
    pub fn new(
        source: CandidateSource<'input>,
        crls: &'input Index<'input, 'input>,
        policy: Policy<'input>,
    ) -> Result<Self, Error> {
        if policy.certificate.at != policy.revocation.signer_policy.at
            || policy.max_candidates == 0
            || policy.certificate.max_input == 0
            || policy.certificate.max_certificates == 0
            || policy.revocation.signer_policy.max_input == 0
            || policy.revocation.signer_policy.max_certificates == 0
            || policy.revocation.max_candidate_bytes == 0
        {
            return Err(Error::Argument);
        }
        Ok(Self {
            source,
            crls,
            policy,
        })
    }

    /// Validate the target path and check its CRL evidence under one budget.
    ///
    /// `WhenAvailable` accepts a missing current CRL and records the gap in
    /// the result. A revoked certificate, invalid evidence, unsupported
    /// evidence or exhausted limit prevents acceptance under either policy.
    /// A certificate index counts from the anchor-issued member.
    ///
    /// The callback verifies the original message or a prepared digest
    /// under the supplied key. Its views expire when it returns.
    pub fn authenticate<
        'der,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
    >(
        &self,
        der: &'der [u8],
        scratch: Scratch<'_, '_, 'der, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Outcome<'der>, Error>
    where
        'input: 'der,
    {
        if der.is_empty() {
            return Err(Error::Argument);
        }
        if self.source.candidates.len() > self.policy.max_candidates {
            return Err(Error::Limit);
        }
        let (path, key) = revocation::discover_with_budget(
            der,
            self.source,
            &self.policy.certificate,
            scratch.validation,
            scratch.search,
            scratch.held_path,
            budget,
            |message, key, work| verify(SignatureInput::Message(message), key, work),
        )?;
        self.check_path(
            path,
            key,
            CoverageScratch {
                validation: scratch.validation,
                search: scratch.search,
                revocation: scratch.revocation,
            },
            budget,
            verify,
        )
    }

    #[cfg(tc_cms_signed_data_path)]
    pub(crate) fn cms_path_inputs(&self) -> (CandidateSource<'input>, PathOptions<'input>, usize) {
        (
            self.source,
            self.policy.certificate,
            self.policy.max_candidates,
        )
    }

    #[cfg(tc_cms_signed_data_path)]
    pub(crate) fn retain_cms_path<'der, 'storage>(
        &self,
        path: crate::x509::path::DiscoveredPath<'der, '_>,
        storage: &'storage mut [CertificateDer<'der>],
    ) -> Result<revocation::HeldPath<'der, 'storage>, Error>
    where
        'input: 'der,
    {
        revocation::HeldPath::retain(path, self.source, self.policy.certificate.at, storage)
    }

    pub(crate) fn check_path<
        'der,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
    >(
        &self,
        path: revocation::HeldPath<'der, '_>,
        key: PublicKey<'der>,
        scratch: CoverageScratch<'_, '_, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Outcome<'der>, Error> {
        let der = path
            .certificates()
            .last()
            .ok_or(Error::NativeFailure)?
            .as_bytes();
        let at = path.evaluation_time();
        let evidence = match path.check_coverage(
            self.crls,
            &self.policy.revocation,
            scratch.validation,
            scratch.search,
            scratch.revocation,
            budget,
            verify,
        )? {
            CoverageDecision::Resolved(Decision::Good) => Evidence::Covered,
            CoverageDecision::Uncovered { certificate_index } => {
                if self.policy.evidence == EvidencePolicy::Required {
                    return Ok(Outcome::MissingEvidence { certificate_index });
                }
                Evidence::Missing { certificate_index }
            }
            CoverageDecision::Resolved(Decision::Revoked {
                certificate_index,
                revoked_at,
                invalidity_date,
                reason,
            }) => {
                return Ok(Outcome::Revoked {
                    certificate_index,
                    revoked_at,
                    invalidity_date,
                    reason,
                })
            }
        };
        Ok(Outcome::Accepted(Authenticated {
            der,
            key,
            at,
            anchor_index: path.anchor_index(),
            evidence,
        }))
    }
}
