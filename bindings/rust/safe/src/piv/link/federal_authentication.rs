// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate Federal PIV signed evidence and Card Authentication on one link.

#[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
use super::key_proof::RsaPadding;
use super::{
    credential_objects::{match_digest, DigestError, ReadError},
    key_proof::{
        Policy as ProofPolicy, Request as ProofRequest, Slot, WorkBudget,
        Workspace as ProofWorkspace,
    },
    CardError, DataObject, Link, ObjectForm, Transport, PIV_APPLICATION,
};
use crate::{
    cms::path::trust::{Options as CmsOptions, Scratch as CmsScratch},
    gzip,
    piv::{
        catalog::{Catalog, ObjectKind},
        certificate_profile::{read, Profile, Usage},
        chuid_authentication::{
            authenticate as authenticate_chuid, authenticate_card_certificate, check_binding,
            AuthenticatedChuid, CardCertificate, Request as ChuidRequest,
        },
        objects::{
            certificate::{decode, DecodeProfile, Der},
            ChuidProfile, ContainerEncoding,
        },
        security_authentication::{self as security, AuthenticatedSecurity},
        CardProfile,
    },
    x509::{
        read_certificate,
        trust::{Context, OutcomeFor, Scratch as TrustScratch},
        CertificateWorkspace, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Entropy, Error,
};
use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;

const CARD: u16 = 0x0500;
const CHUID: u16 = 0x3000;
const SECURITY: u16 = 0x9000;

/// Separate caller-owned buffers for card responses and larger decoded data.
pub struct Reads<'input, 'temporary> {
    pub certificate: &'input mut [u8],
    /// Space for the complete 9E certificate after GZIP decoding. The card
    /// certificate policy limits the writable prefix to its parsing limit.
    pub decoded_certificate: &'input mut [u8],
    pub chuid: &'input mut [u8],
    pub security: &'input mut [u8],
    /// Space for a constructed BER payload, when the CMS policy permits one.
    pub joined_lds: &'input mut [u8],
    /// Reused for each additional mapped object. Size for the largest requested
    /// response, including framing.
    pub mapped: &'temporary mut [u8],
}

/// Separate trust contexts for card certificates and content signers.
pub struct Policy<'input> {
    pub card: &'input Context<'input>,
    pub content: &'input Context<'input>,
    pub cms: CmsOptions,
    #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
    pub rsa_padding: RsaPadding,
}

/// Caller-owned workspaces shared by the checks.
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
    pub certificate: &'work mut CertificateWorkspace<FRAMES, OIDS>,
    pub gzip: &'work mut gzip::Workspace,
    pub cms: CmsScratch<'work, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    pub proof: &'work mut ProofWorkspace,
}

pub struct Execution<'a, Random, Clock> {
    pub signature_work: &'a mut SignatureBudget,
    pub proof_work: &'a mut WorkBudget,
    pub gzip_work: &'a mut gzip::WorkBudget,
    pub entropy: &'a mut Random,
    /// Supply the contexts' evaluation time before the reads, then current
    /// trusted time after the proof.
    pub now: Clock,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Check {
    Time,
    CardCertificate,
    Chuid,
    Security,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticationError {
    Link(CardError),
    Read {
        container: u16,
        error: CardError,
    },
    Digest {
        container: u16,
        error: Error,
    },
    Validation {
        check: Check,
        error: Error,
    },
    MissingEvidence {
        check: Check,
        certificate_index: usize,
    },
    Revoked {
        check: Check,
        certificate_index: usize,
        revoked_at: UtcTime,
        invalidity_date: Option<UtcTime>,
        reason: u8,
    },
    Proof(CardError),
}

impl From<ReadError> for AuthenticationError {
    fn from(value: ReadError) -> Self {
        Self::Read {
            container: value.container,
            error: value.error,
        }
    }
}

impl From<DigestError> for AuthenticationError {
    fn from(value: DigestError) -> Self {
        Self::Digest {
            container: value.container,
            error: value.error,
        }
    }
}

impl core::fmt::Display for AuthenticationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Link(error) => write!(f, "card link: {error}"),
            Self::Read { container, error } => write!(f, "read {container:04x}: {error}"),
            Self::Digest { container, error } => {
                write!(f, "signed digest for {container:04x}: {error}")
            }
            Self::Validation { check, error } => write!(f, "{check:?}: {error}"),
            Self::MissingEvidence {
                check,
                certificate_index,
            } => {
                write!(
                    f,
                    "{check:?} lacks revocation evidence for certificate {certificate_index}"
                )
            }
            Self::Revoked {
                check,
                certificate_index,
                ..
            } => {
                write!(f, "{check:?} certificate {certificate_index} is revoked")
            }
            Self::Proof(error) => write!(f, "card authentication proof: {error}"),
        }
    }
}

impl core::error::Error for AuthenticationError {}

/// A completed 9E proof with signed CHUID and all mapped LDS values checked
/// on the same PIV link. Read the accepted certificates' evidence reports
/// when the trust policy permits missing CRLs.
pub struct AuthenticatedCredential<'input> {
    card: CardCertificate<'input>,
    chuid: AuthenticatedChuid<'input>,
    security: AuthenticatedSecurity<'input, 'input>,
}

impl<'input> AuthenticatedCredential<'input> {
    pub const fn card(&self) -> &CardCertificate<'input> {
        &self.card
    }
    pub const fn chuid(&self) -> &AuthenticatedChuid<'input> {
        &self.chuid
    }
    pub const fn security(&self) -> &AuthenticatedSecurity<'input, 'input> {
        &self.security
    }
}

impl<T: Transport> Link<'_, T> {
    /// Acquire Federal PIV evidence on an already selected PIV application.
    ///
    /// Use the protected counterpart on contactless. Verify the PIN on this
    /// link before requesting PIN-gated containers. This transaction verifies
    /// 9E possession and the signed object values. 9A proof, biometric
    /// signatures and record semantics remain separate steps.
    pub fn authenticate_federal_piv<
        'input,
        const FRAMES: usize,
        const OIDS: usize,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
        const CANDIDATES: usize,
    >(
        &mut self,
        reads: Reads<'input, '_>,
        policy: Policy<'input>,
        mut scratch: Scratch<
            '_,
            '_,
            'input,
            FRAMES,
            OIDS,
            CRLS,
            NODES,
            DEPTH,
            POLICIES,
            CANDIDATES,
        >,
        mut execution: Execution<'_, impl Entropy, impl FnMut() -> Result<UtcTime, Error>>,
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<AuthenticatedCredential<'input>, AuthenticationError> {
        let state = self.state();
        if state.application != PIV_APPLICATION
            || state.profile != sys::TC_PIV_card_profile_TC_PIV_CARD
            || state.sm_lost != 0
            || (state.interface == sys::TC_PIV_interface_TC_PIV_CONTACTLESS
                && (state.secured == 0 || state.vci == 0))
        {
            return Err(AuthenticationError::Link(CardError::Refused));
        }
        let time = |error| AuthenticationError::Validation {
            check: Check::Time,
            error,
        };
        let certificate_error = |error| AuthenticationError::Validation {
            check: Check::CardCertificate,
            error,
        };
        let chuid_error = |error| AuthenticationError::Validation {
            check: Check::Chuid,
            error,
        };
        let security_error = |error| AuthenticationError::Validation {
            check: Check::Security,
            error,
        };
        let at = (execution.now)().map_err(time)?;
        let options = policy.card.cms_path_inputs().1;
        if options.at != at || policy.content.cms_path_inputs().1.at != at {
            return Err(time(Error::Argument));
        }

        let original_card =
            self.federal_object(CARD, reads.certificate, execution.signature_work)?;
        let encoded_limit = NonZeroUsize::new(options.parsing.max_input)
            .ok_or_else(|| certificate_error(Error::Argument))?;
        let decoded_capacity = reads.decoded_certificate.len().min(encoded_limit.get());
        let der = match decode(
            original_card.encoded,
            DecodeProfile::PivSlot,
            encoded_limit,
            scratch.gzip,
            execution.gzip_work,
            &mut reads.decoded_certificate[..decoded_capacity],
        )
        .map_err(certificate_error)?
        .certificate
        {
            Der::Borrowed(der) | Der::Decompressed(der) => der,
        };
        let identity = read(
            der,
            Profile::Piv,
            Usage::CardAuthentication,
            options.parsing,
            scratch.certificate,
            &mut execution.signature_work.remaining,
        )
        .map_err(certificate_error)?;
        let card = accepted(
            authenticate_card_certificate(
                identity,
                policy.card,
                scratch.cms().trust,
                execution.signature_work,
                &mut verify,
            )
            .map_err(certificate_error)?,
            Check::CardCertificate,
        )?;

        let original_chuid = self.federal_object(CHUID, reads.chuid, execution.signature_work)?;
        let chuid = accepted(
            authenticate_chuid(
                ChuidRequest {
                    encoded: original_chuid.encoded,
                    encoding: ContainerEncoding::Container,
                    profile: ChuidProfile::Piv,
                },
                &card,
                policy.content,
                &policy.cms,
                scratch.cms(),
                execution.signature_work,
                &mut verify,
            )
            .map_err(chuid_error)?,
            Check::Chuid,
        )?;
        let original_security =
            self.federal_object(SECURITY, reads.security, execution.signature_work)?;
        let security = accepted(
            security::authenticate(
                &chuid,
                security::Request {
                    encoded: original_security.encoded,
                    encoding: ContainerEncoding::Container,
                },
                &policy.cms,
                reads.joined_lds,
                scratch.cms(),
                execution.signature_work,
                &mut verify,
            )
            .map_err(security_error)?,
            Check::Security,
        )?;
        match_digest(
            &security,
            CHUID,
            original_chuid.value,
            execution.signature_work,
        )?;
        for entry in security
            .mapping()
            .entries()
            .filter(|entry| entry.container_id != CHUID)
        {
            let container = entry.container_id;
            if container == SECURITY {
                return Err(AuthenticationError::Digest {
                    container,
                    error: Error::Invalid,
                });
            }
            let value = if container == CARD {
                original_card.value
            } else {
                self.federal_object(container, reads.mapped, execution.signature_work)?
                    .value
            };
            match_digest(&security, container, value, execution.signature_work)?;
        }

        execution
            .signature_work
            .charge(der.len())
            .map_err(certificate_error)?;
        let certificate = read_certificate(
            card.certificate().der(),
            options.parsing,
            scratch.certificate,
        )
        .map_err(certificate_error)?;
        let proof_policy = ProofPolicy::new(CardProfile::Piv, at);
        #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
        let proof_policy = proof_policy.with_rsa_padding(policy.rsa_padding);
        self.prove_key(
            ProofRequest {
                certificate: &certificate,
                slot: Slot::CardAuthentication,
                policy: proof_policy,
            },
            execution.entropy,
            scratch.proof,
            execution.proof_work,
            |signature, key, budget| verify(SignatureInput::Digest(signature), key, budget),
        )
        .map_err(AuthenticationError::Proof)?;
        let end = (execution.now)().map_err(time)?;
        let ended = end.to_unix_seconds();
        if ended < at.to_unix_seconds() || ended > card.identity().not_after().to_unix_seconds() {
            return Err(time(Error::Invalid));
        }
        check_binding(
            card.identity(),
            chuid.chuid(),
            end,
            execution.signature_work,
        )
        .map_err(chuid_error)?;
        Ok(AuthenticatedCredential {
            card,
            chuid,
            security,
        })
    }

    fn federal_object<'input>(
        &mut self,
        container: u16,
        buffer: &'input mut [u8],
        budget: &mut SignatureBudget,
    ) -> Result<DataObject<'input>, AuthenticationError> {
        let read_error = |error| AuthenticationError::Read { container, error };
        budget
            .charge(Catalog::Piv.len())
            .map_err(|error| read_error(error.into()))?;
        let (entry, allowed) = Catalog::Piv
            .find_for_link(container, &self.state())
            .ok_or_else(|| read_error(Error::Unsupported.into()))?;
        if !allowed || entry.secret {
            return Err(read_error(CardError::Refused));
        }
        let expected = match entry.kind {
            ObjectKind::Discovery | ObjectKind::BitGroup => ObjectForm::Template,
            _ => ObjectForm::Container,
        };
        Ok(self.read_credential_object(PIV_APPLICATION, entry.tag, container, expected, buffer)?)
    }
}

impl<
        'arena,
        'input,
        const FRAMES: usize,
        const OIDS: usize,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
        const CANDIDATES: usize,
    > Scratch<'_, 'arena, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>
{
    fn cms(&mut self) -> CmsScratch<'_, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES> {
        CmsScratch {
            trust: TrustScratch {
                validation: self.cms.trust.validation,
                search: self.cms.trust.search,
                held_path: self.cms.trust.held_path,
                revocation: self.cms.trust.revocation,
            },
            signer: self.cms.signer,
            signature: self.cms.signature,
        }
    }
}

fn accepted<T>(outcome: OutcomeFor<T>, check: Check) -> Result<T, AuthenticationError> {
    match outcome {
        OutcomeFor::Accepted(result) => Ok(result),
        OutcomeFor::MissingEvidence { certificate_index } => {
            Err(AuthenticationError::MissingEvidence {
                check,
                certificate_index,
            })
        }
        OutcomeFor::Revoked {
            certificate_index,
            revoked_at,
            invalidity_date,
            reason,
        } => Err(AuthenticationError::Revoked {
            check,
            certificate_index,
            revoked_at,
            invalidity_date,
            reason,
        }),
    }
}
