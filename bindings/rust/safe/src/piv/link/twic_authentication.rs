// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(
    tc_capability = "twic-nexgen-authenticate-live",
    tc_capability = "twic-legacy-authenticate-live"
))]
use super::credential_objects::{DigestError, ReadError};
use super::{
    key_proof::Workspace as ProofWorkspace,
    transaction::{
        accepted, evaluated_at, transaction_execution, transaction_scratch, within_transaction,
        TrustCheck,
    },
    CardError,
};
#[cfg(tc_twic_live_biometric)]
use crate::piv::biometric_authentication::{self, AuthenticatedBiometric};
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
    twic_ccl::{CclError, Fascn, Freshness, Listing, Publication, Snapshot},
    x509::{
        read_certificate,
        trust::{Context, Rejection},
        Certificate, CertificateWorkspace, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};
/// Original 9E certificate and signed CHUID from the TWIC application.
#[derive(Clone)]
pub struct Credential<'input> {
    /// Original DER certificate bytes.
    pub certificate_der: &'input [u8],
    /// CHUID bytes to check against the signing certificate.
    pub signed_chuid: &'input [u8],
    /// Framing used by the supplied CHUID bytes.
    pub chuid_encoding: ContainerEncoding,
}

crate::opaque_debug!(['input] Credential<'input>, Credential);

/// Held CCL publication and the caller's time and read limits.
///
/// Authenticate the list's source and bind its publication metadata to the
/// packed bytes before publishing the snapshot.
#[derive(Clone)]
pub struct Cancellation<'held, 'store, 'slots, 'image> {
    /// Retained cancellation list used for this check.
    pub snapshot: &'held Snapshot<'store, 'slots, 'image>,
    /// Maximum permitted age of the cancellation list.
    pub max_age: u64,
    /// Earliest acceptable publication, to prevent rollback.
    pub minimum_publication: u64,
    /// Maximum index reads for each membership check.
    pub max_reads: usize,
}

crate::opaque_debug!(['held, 'store, 'slots, 'image] Cancellation<'held, 'store, 'slots, 'image>, Cancellation);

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
            Ok(Listing::Absent) => Ok(()),
            Ok(Listing::Listed) => Err(AuthenticationError::Cancelled),
            Err(error) => Err(AuthenticationError::Cancellation(error)),
        }
    }
}

transaction_scratch! {
    /// Caller-owned scratch reused by the evidence checks. The proof clears its
    /// own scratch on return.
    #[non_exhaustive]
    pub struct Scratch {
        /// Optional OCSP response and descriptor scratch for 9E. The CCL check
        /// still runs independently for the credential's FASC-N.
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        pub card_ocsp: Option<crate::x509::revocation::LeafOcspEvidence<'work, 'work>>,
    }
}

impl<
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
    > Scratch<'work, 'arena, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>
{
    /// Borrow the workspaces. Set `card_ocsp` to add OCSP evidence.
    pub fn new(
        certificate: &'work mut CertificateWorkspace<FRAMES, OIDS>,
        cms: CmsScratch<'work, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
        proof: &'work mut ProofWorkspace,
    ) -> Self {
        Self {
            certificate,
            cms,
            proof,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            card_ocsp: None,
        }
    }
}

transaction_execution! {
    pub struct Execution<'a, Random, Clock> {}
}

/// Step associated with a certificate trust or evidence failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Check {
    /// Authentication certificate and trust path check.
    CardCertificate,
    /// Verify the signed CHUID.
    SignedChuid,
    #[cfg(tc_capability = "twic-legacy-authenticate-live")]
    /// Verify the CHUID read from the PIV application.
    PivChuid,
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    /// Check the signature and data group evidence.
    SecurityObject,
    #[cfg(tc_twic_live_biometric)]
    /// Biometric data and its accompanying signature.
    Biometric(u16),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Stage and underlying reason for a failed credential authentication.
#[non_exhaustive]
pub enum AuthenticationError {
    /// Invalid or unavailable evaluation time.
    Time(Error),
    #[cfg(tc_capability = "twic-legacy-authenticate-live")]
    /// Selecting the PIV application failed.
    SelectPiv(CardError),
    /// The credential certificate could not be processed.
    Certificate(Error),
    /// CHUID authentication failed.
    Chuid(Error),
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    /// Reading a required object failed.
    Read {
        /// Identifier of the object being processed when the operation failed.
        container: u16,
        /// Underlying failure from this processing step.
        error: CardError,
    },
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    /// Security Object processing failed.
    Security(Error),
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    /// The object did not satisfy the authenticated digest check.
    Digest {
        /// Identifier of the object being processed when the operation failed.
        container: u16,
        /// Underlying failure from this processing step.
        error: Error,
    },
    #[cfg(tc_twic_live_biometric)]
    /// Biometric evidence could not be verified.
    Biometric {
        /// Identifier of the object being processed when the operation failed.
        container: u16,
        /// Underlying failure from this processing step.
        error: Error,
    },
    /// The cancellation check could not complete.
    Cancellation(CclError),
    /// The credential appears on the cancellation list.
    Cancelled,
    /// Verification of private key possession failed.
    Proof(CardError),
    /// The named check rejected the certificate path under its evidence policy.
    Trust {
        /// Stage that produced this result.
        check: Check,
        /// Policy reason for rejecting the evidence.
        rejection: Rejection,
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
            Self::Trust { check, rejection } => write!(f, "{check:?}: {rejection}"),
        }
    }
}

impl core::error::Error for AuthenticationError {}

/// A completed TWIC proof with a trusted 9E certificate and signed CHUID,
/// checked against one current CCL publication before and after the proof.
///
/// Certificate paths, CRL and OCSP freshness and signer validity are decided at
/// the evaluation time taken when the transaction started, which the trust
/// contexts share. The closing clock reading rechecks only card certificate
/// expiry, CHUID binding and expiry, clock order and
/// the cancellation list. Evidence that lapses
/// during the transaction is accepted. Start a new transaction with newly
/// prepared trust to apply later evidence.
pub struct AuthenticatedCredential<'input> {
    card: CardCertificate<'input>,
    chuid: AuthenticatedChuid<'input>,
    publication: Publication,
}

crate::opaque_debug!(['input] AuthenticatedCredential<'input>, AuthenticatedCredential);

impl<'input> AuthenticatedCredential<'input> {
    /// Return the verified card certificate and identity.
    pub const fn card(&self) -> &CardCertificate<'input> {
        &self.card
    }

    /// Return the authenticated CHUID bound to this credential.
    pub const fn chuid(&self) -> &AuthenticatedChuid<'input> {
        &self.chuid
    }

    /// Publication time attributed to the cancellation list.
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
    within_transaction(
        chuid.evaluation_time(),
        ended_at,
        card.identity().not_after(),
    )
    .map_err(AuthenticationError::Time)?;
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

/// A decrypted record in caller storage. It is cleared when dropped, so every
/// failure path of a transaction wipes it. Success keeps it with [Self::keep].
#[cfg(tc_twic_live_biometric)]
pub(super) struct Plaintext<'a> {
    data: *mut u8,
    length: usize,
    borrow: core::marker::PhantomData<&'a mut [u8]>,
}

#[cfg(tc_twic_live_biometric)]
impl Plaintext<'_> {
    /// Leave the record in the caller's buffer for the returned credential.
    pub(super) fn keep(self) {
        core::mem::forget(self);
    }
}

#[cfg(tc_twic_live_biometric)]
impl Drop for Plaintext<'_> {
    fn drop(&mut self) {
        // SAFETY: The guard holds the exclusive borrow of the buffer. Every
        // shared view of it is unused by the time the guard drops.
        unsafe { tiny_crypto_c_sys::TC_secure_zero(self.data.cast(), self.length) };
    }
}

/// An authenticated stored biometric object and what opens it.
#[cfg(tc_twic_live_biometric)]
pub(super) struct StoredBiometric<'a, 'input> {
    pub container: u16,
    pub value: &'a [u8],
    pub key: &'a crate::credentials::twic::PrivacyKey,
    /// Receives the decrypted record.
    pub plaintext: &'input mut [u8],
}

/// Decrypt the BC child of an already authenticated stored value and verify the
/// signed record. The guard clears the plaintext unless the
/// transaction keeps it.
#[cfg(tc_twic_live_biometric)]
pub(super) fn verify_biometric<
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    stored: StoredBiometric<'_, 'input>,
    request: impl FnOnce(&'input [u8]) -> biometric_authentication::Request<'input>,
    chuid: &AuthenticatedChuid<'input>,
    cms: &CmsOptions,
    scratch: biometric_authentication::Scratch<
        '_,
        '_,
        'input,
        CRLS,
        NODES,
        DEPTH,
        POLICIES,
        CANDIDATES,
    >,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<(Plaintext<'input>, AuthenticatedBiometric<'input>), AuthenticationError> {
    let check = Check::Biometric(stored.container);
    let limits = chuid.trust_context().cms_path_inputs().1.parsing;
    let (guard, record) =
        decrypt_biometric(stored, limits, budget).map_err(|error| check.failed(error))?;
    let outcome = biometric_authentication::authenticate(
        chuid,
        request(record),
        cms,
        scratch,
        budget,
        verify,
    );
    Ok((guard, accepted(outcome, check)?))
}

#[cfg(tc_twic_live_biometric)]
fn decrypt_biometric<'output>(
    stored: StoredBiometric<'_, 'output>,
    limits: crate::tlv::Limits,
    budget: &mut SignatureBudget,
) -> Result<(Plaintext<'output>, &'output [u8]), Error> {
    let payload = super::credential_objects::biometric_value(stored.value, limits, &[])?;
    budget.charge(payload.len())?;
    let length = payload.len();
    let data = stored
        .plaintext
        .get_mut(..length)
        .ok_or(Error::Limit)?
        .as_mut_ptr();
    let guard = Plaintext {
        data,
        length,
        borrow: core::marker::PhantomData,
    };
    // SAFETY: The buffer borrow covers these bytes for 'output. The guard only
    // touches them after this view is finished with.
    let plaintext = unsafe { core::slice::from_raw_parts_mut(data, length) };
    plaintext.copy_from_slice(payload);
    Ok((guard, stored.key.decrypt_in_place(plaintext)?))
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
    if !evaluated_at(policy.card, policy.content, at) {
        return Err(AuthenticationError::Time(Error::Argument));
    }
    let identity = read(
        credential.certificate_der,
        policy.profile,
        Usage::CardAuthentication,
        card_options.parsing,
        scratch.certificate,
        budget,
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
        ),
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
            scratch.cms.reborrow(),
            budget,
            &mut verify,
        ),
        Check::SignedChuid,
    )?;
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

pub(super) fn unix(at: UtcTime) -> Result<u64, AuthenticationError> {
    u64::try_from(at.to_unix_seconds()).map_err(|_| AuthenticationError::Time(Error::Invalid))
}

impl TrustCheck for Check {
    type Error = AuthenticationError;

    fn rejected(self, rejection: Rejection) -> Self::Error {
        AuthenticationError::Trust {
            check: self,
            rejection,
        }
    }

    fn failed(self, error: Error) -> Self::Error {
        match self {
            Self::CardCertificate => AuthenticationError::Certificate(error),
            Self::SignedChuid => AuthenticationError::Chuid(error),
            #[cfg(tc_capability = "twic-legacy-authenticate-live")]
            Self::PivChuid => AuthenticationError::Chuid(error),
            #[cfg(any(
                tc_capability = "twic-nexgen-authenticate-live",
                tc_capability = "twic-legacy-authenticate-live"
            ))]
            Self::SecurityObject => AuthenticationError::Security(error),
            #[cfg(tc_twic_live_biometric)]
            Self::Biometric(container) => AuthenticationError::Biometric { container, error },
        }
    }
}

#[cfg(any(
    tc_capability = "twic-nexgen-authenticate-live",
    tc_capability = "twic-legacy-authenticate-live"
))]
impl From<ReadError> for AuthenticationError {
    fn from(ReadError { container, error }: ReadError) -> Self {
        Self::Read { container, error }
    }
}

#[cfg(any(
    tc_capability = "twic-nexgen-authenticate-live",
    tc_capability = "twic-legacy-authenticate-live"
))]
impl From<DigestError> for AuthenticationError {
    fn from(DigestError { container, error }: DigestError) -> Self {
        Self::Digest { container, error }
    }
}
