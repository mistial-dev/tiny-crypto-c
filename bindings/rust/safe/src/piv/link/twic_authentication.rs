// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    key_proof::{WorkBudget, Workspace as ProofWorkspace},
    CardError,
};
use crate::{
    cms::path::trust::{Options as CmsOptions, Scratch as CmsScratch},
    piv::{
        certificate_profile::{read, Profile, Usage},
        chuid_authentication::{
            authenticate as authenticate_chuid, authenticate_card_certificate_with_evidence,
            check_binding, AuthenticatedChuid, CardCertificate, Request as ChuidRequest,
        },
        objects::{ChuidProfile, ContainerEncoding},
    },
    twic_ccl::{CclError, Fascn, Freshness, Publication, Snapshot},
    x509::{
        read_certificate,
        trust::{Context, OutcomeFor},
        Certificate, CertificateWorkspace, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};
/// Original 9E certificate and signed CHUID from the TWIC application.
pub struct Credential<'input> {
    pub certificate_der: &'input [u8],
    pub signed_chuid: &'input [u8],
    pub chuid_encoding: ContainerEncoding,
}

/// Held CCL publication and the caller's time and read limits.
///
/// Authenticate the list's source and bind its publication metadata to the
/// packed bytes before publishing the snapshot.
pub struct Cancellation<'held, 'store, 'slots, 'image> {
    pub snapshot: &'held Snapshot<'store, 'slots, 'image>,
    pub max_age: u64,
    pub minimum_publication: u64,
    /// Maximum index reads for each membership check.
    pub max_reads: usize,
}

impl Cancellation<'_, '_, '_, '_> {
    pub(super) fn check(&self, fascn: &Fascn, now: u64) -> Result<(), AuthenticationError> {
        let policy = Freshness {
            now,
            max_age: self.max_age,
            minimum_publication: self.minimum_publication,
        };
        policy
            .check(self.snapshot.publication())
            .map_err(AuthenticationError::Cancellation)?;
        match self.snapshot.contains(fascn, self.max_reads) {
            Ok(false) => Ok(()),
            Ok(true) => Err(AuthenticationError::Cancelled),
            Err(error) => Err(AuthenticationError::Cancellation(error)),
        }
    }
}

/// Caller-owned scratch reused by the evidence checks. The proof clears its
/// own scratch on return.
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
    pub cms: CmsScratch<'work, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    pub proof: &'work mut ProofWorkspace,
    /// Optional OCSP response and descriptor scratch for 9E. The CCL check
    /// still runs independently for the credential's FASC-N.
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    pub card_ocsp: Option<crate::x509::revocation::LeafOcspEvidence<'work, 'work>>,
}

pub struct Execution<'a, Random, Clock> {
    pub signature_work: &'a mut SignatureBudget,
    pub proof_work: &'a mut WorkBudget,
    pub entropy: &'a mut Random,
    /// Supply trusted UTC at the beginning and end of the exchange.
    pub now: Clock,
}

/// Step associated with a certificate trust or evidence failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Check {
    CardCertificate,
    SignedChuid,
    #[cfg(tc_capability = "twic-legacy-authenticate-live")]
    PivChuid,
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    SecurityObject,
    #[cfg(tc_twic_live_biometric)]
    Biometric(u16),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticationError {
    Time(Error),
    #[cfg(tc_capability = "twic-legacy-authenticate-live")]
    SelectPiv(CardError),
    Certificate(Error),
    Chuid(Error),
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    Read {
        container: u16,
        error: CardError,
    },
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    Security(Error),
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    Digest {
        container: u16,
        error: Error,
    },
    #[cfg(tc_twic_live_biometric)]
    Biometric {
        container: u16,
        error: Error,
    },
    Cancellation(CclError),
    Cancelled,
    Proof(CardError),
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
}

impl core::fmt::Display for AuthenticationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            #[cfg(tc_capability = "twic-legacy-authenticate-live")]
            Self::SelectPiv(error) => write!(f, "PIV application selection: {error}"),
            Self::Time(error) => write!(f, "credential time: {error}"),
            Self::Certificate(error) => write!(f, "card certificate: {error}"),
            Self::Chuid(error) => write!(f, "signed CHUID: {error}"),
            #[cfg(any(
                tc_capability = "twic-nexgen-authenticate-live",
                tc_capability = "twic-legacy-authenticate-live"
            ))]
            Self::Read { container, error } => write!(f, "read {container:04x}: {error}"),
            #[cfg(any(
                tc_capability = "twic-nexgen-authenticate-live",
                tc_capability = "twic-legacy-authenticate-live"
            ))]
            Self::Security(error) => write!(f, "Security Object: {error}"),
            #[cfg(any(
                tc_capability = "twic-nexgen-authenticate-live",
                tc_capability = "twic-legacy-authenticate-live"
            ))]
            Self::Digest { container, error } => {
                write!(f, "signed digest for {container:04x}: {error}")
            }
            #[cfg(tc_twic_live_biometric)]
            Self::Biometric { container, error } => write!(f, "biometric {container:04x}: {error}"),
            Self::Cancellation(error) => write!(f, "{error}"),
            Self::Cancelled => f.write_str("credential is on the canceled card list"),
            Self::Proof(error) => write!(f, "card authentication proof: {error}"),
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
        }
    }
}

impl core::error::Error for AuthenticationError {}

/// A completed TWIC proof with a trusted 9E certificate and signed CHUID,
/// checked against one current CCL publication before and after the proof.
pub struct AuthenticatedCredential<'input> {
    card: CardCertificate<'input>,
    chuid: AuthenticatedChuid<'input>,
    publication: Publication,
}

impl<'input> AuthenticatedCredential<'input> {
    pub const fn card(&self) -> &CardCertificate<'input> {
        &self.card
    }

    pub const fn chuid(&self) -> &AuthenticatedChuid<'input> {
        &self.chuid
    }

    pub const fn publication(&self) -> Publication {
        self.publication
    }
}

pub(super) fn finish<'input>(
    checked: CheckedCredential<'input>,
    cancellation: Cancellation<'_, '_, '_, '_>,
    ended_at: UtcTime,
    budget: &mut SignatureBudget,
) -> Result<AuthenticatedCredential<'input>, AuthenticationError> {
    let CheckedCredential { card, chuid, .. } = checked;
    let ended = unix(ended_at)?;
    if ended < unix(chuid.evaluation_time())? || ended > unix(card.identity().not_after())? {
        return Err(AuthenticationError::Time(Error::Invalid));
    }
    check_binding(card.identity(), chuid.chuid(), ended_at, budget)
        .map_err(AuthenticationError::Chuid)?;
    cancellation.check(chuid.chuid().fascn, ended)?;
    Ok(AuthenticatedCredential {
        card,
        chuid,
        publication: cancellation.snapshot.publication(),
    })
}

pub(super) struct Trust<'input, 'policy> {
    pub card: &'input Context<'input>,
    pub content: &'input Context<'input>,
    pub cms: &'policy CmsOptions,
    pub profile: Profile,
}

/// Decrypt the exact BC child of an already authenticated stored container value.
#[cfg(tc_twic_live_biometric)]
pub(super) fn decrypt_biometric<'output>(
    stored: &[u8],
    key: &crate::credentials::twic::PrivacyKey,
    plaintext: &'output mut [u8],
    limits: crate::tlv::Limits,
    budget: &mut SignatureBudget,
) -> Result<&'output [u8], Error> {
    let payload = crate::tlv::Iso7816::read(stored, limits)?;
    if payload.header().tag() != [0xbc] || payload.encoded().len() != stored.len() {
        return Err(Error::Invalid);
    }
    budget.charge(payload.value().len())?;
    let plaintext = plaintext
        .get_mut(..payload.value().len())
        .ok_or(Error::Limit)?;
    plaintext.copy_from_slice(payload.value());
    key.decrypt_in_place(plaintext)
}

pub(super) struct CheckedCredential<'input> {
    pub(super) card: CardCertificate<'input>,
    pub(super) chuid: AuthenticatedChuid<'input>,
    pub(super) certificate: Certificate<'input>,
}

pub(super) fn validate_retained<
    'input,
    const FRAMES: usize,
    const OIDS: usize,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    credential: Credential<'input>,
    policy: &Trust<'input, '_>,
    scratch: &mut Scratch<'_, '_, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    at: UtcTime,
    budget: &mut SignatureBudget,
    mut verify: impl FnMut(
        SignatureInput<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) -> Result<CheckedCredential<'input>, AuthenticationError> {
    let card_options = policy.card.cms_path_inputs().1;
    if card_options.at != at || policy.content.cms_path_inputs().1.at != at {
        return Err(AuthenticationError::Time(Error::Argument));
    }
    let identity = read(
        credential.certificate_der,
        policy.profile,
        Usage::CardAuthentication,
        card_options.parsing,
        scratch.certificate,
        &mut budget.remaining,
    )
    .map_err(AuthenticationError::Certificate)?;
    let card = accepted(
        authenticate_card_certificate_with_evidence(
            identity,
            policy.card,
            crate::x509::trust::Scratch {
                validation: &mut *scratch.cms.trust.validation,
                search: &mut *scratch.cms.trust.search,
                held_path: &mut *scratch.cms.trust.held_path,
                revocation: &mut *scratch.cms.trust.revocation,
            },
            budget,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            scratch.card_ocsp.take(),
            &mut verify,
        )
        .map_err(AuthenticationError::Certificate)?,
        Check::CardCertificate,
    )?;
    let chuid = accepted(
        authenticate_chuid(
            ChuidRequest {
                encoded: credential.signed_chuid,
                encoding: credential.chuid_encoding,
                profile: ChuidProfile::TwicSigned,
            },
            &card,
            policy.content,
            policy.cms,
            scratch.cms(),
            budget,
            &mut verify,
        )
        .map_err(AuthenticationError::Chuid)?,
        Check::SignedChuid,
    )?;
    let allowed_digest = match policy.profile {
        #[cfg(tc_capability = "twic-nexgen-authenticate")]
        Profile::TwicNexgen => chuid.uses_sha256(),
        #[cfg(tc_capability = "twic-legacy-authenticate-live")]
        Profile::TwicLegacy => chuid.uses_twic_legacy_digest(),
        _ => false,
    };
    if !allowed_digest {
        return Err(AuthenticationError::Chuid(Error::Invalid));
    }
    budget
        .charge(credential.certificate_der.len())
        .map_err(AuthenticationError::Certificate)?;
    let certificate = read_certificate(
        card.certificate().der(),
        card_options.parsing,
        scratch.certificate,
    )
    .map_err(AuthenticationError::Certificate)?;
    Ok(CheckedCredential {
        card,
        chuid,
        certificate,
    })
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
    pub(super) fn cms(
        &mut self,
    ) -> CmsScratch<'_, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES> {
        CmsScratch {
            trust: crate::x509::trust::Scratch {
                validation: &mut *self.cms.trust.validation,
                search: &mut *self.cms.trust.search,
                held_path: &mut *self.cms.trust.held_path,
                revocation: &mut *self.cms.trust.revocation,
            },
            signer: &mut *self.cms.signer,
            signature: &mut *self.cms.signature,
        }
    }
}

pub(super) fn unix(at: UtcTime) -> Result<u64, AuthenticationError> {
    u64::try_from(at.to_unix_seconds()).map_err(|_| AuthenticationError::Time(Error::Invalid))
}

pub(super) fn accepted<Report>(
    outcome: OutcomeFor<Report>,
    check: Check,
) -> Result<Report, AuthenticationError> {
    match outcome {
        OutcomeFor::Accepted(report) => Ok(report),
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
