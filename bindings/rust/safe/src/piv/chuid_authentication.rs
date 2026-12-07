// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate a signed CHUID and bind it to a validated 9E certificate.

use super::{
    certificate_profile::{Identity, Profile},
    objects::{Chuid, ChuidProfile, ContainerEncoding},
    signed_objects::ChuidEnvelope,
};
use crate::{
    cms::{
        path::{
            trust::{
                authenticate_signed_data_with_policy, Options as CmsOptions, Scratch as CmsScratch,
            },
            MessagePart, SignedDataRequest,
        },
        AttributeOids,
    },
    span, status,
    x509::{
        trust::{Authenticated, Context, OutcomeFor, Scratch},
        PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};
use core::ptr;
use tiny_crypto_c_sys as sys;

/// A 9E certificate accepted under its selected credential profile.
pub struct CardCertificate<'input> {
    identity: Identity<'input>,
    certificate: Authenticated<'input>,
}

impl<'input> CardCertificate<'input> {
    pub const fn identity(&self) -> &Identity<'input> {
        &self.identity
    }

    pub const fn certificate(&self) -> &Authenticated<'input> {
        &self.certificate
    }
}

/// Validate a profile-checked 9E certificate under card certificate trust.
///
/// Use the distinct content-signer trust context for the CHUID itself.
pub fn authenticate_card_certificate<
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
>(
    identity: Identity<'input>,
    trust: &Context<'input>,
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<OutcomeFor<CardCertificate<'input>>, Error> {
    authenticate_card_certificate_with_evidence(
        identity,
        trust,
        scratch,
        budget,
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        None,
        verify,
    )
}

/// Validate a profile-checked 9E certificate with optional leaf OCSP coverage.
///
/// The card trust context still checks its indexed CRLs and applies its
/// evidence policy. The response covers only the 9E certificate.
#[cfg(tc_capability = "x509-revocation-ocsp")]
pub fn authenticate_card_certificate_with_ocsp<
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
>(
    identity: Identity<'input>,
    trust: &Context<'input>,
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES>,
    budget: &mut SignatureBudget,
    evidence: crate::x509::revocation::LeafOcspEvidence<'_, '_>,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<OutcomeFor<CardCertificate<'input>>, Error> {
    authenticate_card_certificate_with_evidence(
        identity,
        trust,
        scratch,
        budget,
        Some(evidence),
        verify,
    )
}

pub(crate) fn authenticate_card_certificate_with_evidence<
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
>(
    identity: Identity<'input>,
    trust: &Context<'input>,
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES>,
    budget: &mut SignatureBudget,
    #[cfg(tc_capability = "x509-revocation-ocsp")] evidence: Option<
        crate::x509::revocation::LeafOcspEvidence<'_, '_>,
    >,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<OutcomeFor<CardCertificate<'input>>, Error> {
    let eku = identity.extended_key_usage().ok_or(Error::Argument)?;
    let trust = trust.for_key_purpose(eku, identity.required_key_usage())?;
    let der = identity.certificate_der();
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    let result = match evidence {
        Some(evidence) => trust.authenticate_with_leaf_ocsp(der, scratch, budget, evidence, verify),
        None => trust.authenticate(der, scratch, budget, verify),
    }?;
    #[cfg(not(tc_capability = "x509-revocation-ocsp"))]
    let result = trust.authenticate(der, scratch, budget, verify)?;
    Ok(result.map_accepted(|certificate| CardCertificate {
        identity,
        certificate,
    }))
}

/// The complete CHUID and its authenticated signer under the content trust context.
pub struct AuthenticatedChuid<'input> {
    envelope: ChuidEnvelope<'input>,
    signer: Authenticated<'input>,
    profile: Profile,
    trust: &'input Context<'input>,
    card_not_after: UtcTime,
}

impl<'input> AuthenticatedChuid<'input> {
    pub const fn chuid(&self) -> &Chuid<'input> {
        self.envelope.chuid()
    }

    pub const fn signer(&self) -> &Authenticated<'input> {
        &self.signer
    }

    pub const fn profile(&self) -> Profile {
        self.profile
    }

    #[cfg(tc_capability = "twic-nexgen-authenticate")]
    pub(super) fn uses_sha256(&self) -> bool {
        self.envelope.cms().digest_oid == super::signed_objects::SHA256_OID
    }

    #[cfg(tc_capability = "twic-legacy-authenticate-live")]
    pub(super) fn uses_twic_legacy_digest(&self) -> bool {
        super::signed_objects::accepts_twic_legacy_digest(self.envelope.cms().digest_oid)
    }

    pub fn evaluation_time(&self) -> UtcTime {
        self.trust.cms_path_inputs().1.at
    }

    #[cfg(any(
        tc_capability = "piv-security-authenticate",
        tc_piv_biometric_authentication
    ))]
    pub(crate) const fn trust_context(&self) -> &'input Context<'input> {
        self.trust
    }

    pub const fn card_not_after(&self) -> UtcTime {
        self.card_not_after
    }
}

pub(super) fn check_binding(
    identity: &Identity<'_>,
    chuid: &Chuid<'_>,
    at: UtcTime,
    budget: &mut SignatureBudget,
) -> Result<(), Error> {
    let profile = identity.profile();
    let identity = identity.identifiers();
    let native = sys::TC_PIV_card_identifiers {
        fascn: optional_span(identity.fascn),
        fascn_oid: optional_span(identity.fascn_oid),
        uuid_urn: optional_span(identity.card_uuid_urn),
        cardholder_uuid_urn: optional_span(identity.cardholder_uuid_urn),
    };
    status(unsafe {
        sys::tc_piv_chuid_binding(
            span(chuid.expiration.as_bytes()),
            span(chuid.fascn),
            span(chuid.card_uuid),
            &native,
            &at.native(),
            i32::from(profile.is_twic()),
            &mut budget.remaining,
        )
    })
}

/// The CHUID data and its application-specific container rules.
///
/// A TWIC card's PIV application uses `ChuidProfile::PivSp80073_4`.
/// Its TWIC application uses `ChuidProfile::TwicSigned`. Choose the profile
/// for the application that returned these bytes.
pub struct Request<'input> {
    pub encoded: &'input [u8],
    pub encoding: ContainerEncoding,
    pub profile: ChuidProfile,
}

fn profile_matches(chuid: ChuidProfile, twic: bool) -> bool {
    let _ = twic;
    match chuid {
        #[cfg(tc_capability = "piv-object-chuid")]
        ChuidProfile::Piv => !twic,
        #[cfg(tc_capability = "piv-object-chuid-legacy")]
        ChuidProfile::PivSp80073_4 => true,
        #[cfg(tc_capability = "twic-object-chuid-signed")]
        ChuidProfile::TwicSigned => twic,
        #[cfg(tc_capability = "twic-object-chuid-unsigned")]
        ChuidProfile::TwicUnsigned => false,
    }
}

fn optional_span(bytes: Option<&[u8]>) -> sys::TC_bytes {
    bytes.map_or(
        sys::TC_bytes {
            data: ptr::null(),
            length: 0,
        },
        span,
    )
}

/// Authenticate a signed CHUID and bind its identifiers to the card certificate.
///
/// The two trust contexts must use the same evaluation time. The credential
/// profile selects the CHUID and signer policy. Enable BER explicitly when
/// needed. This operation authenticates an object on a validated certificate.
/// Prove possession of the card key separately for a live-card decision.
pub fn authenticate<
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    request: Request<'input>,
    card: &CardCertificate<'_>,
    trust: &'input Context<'input>,
    options: &CmsOptions,
    scratch: CmsScratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<OutcomeFor<AuthenticatedChuid<'input>>, Error> {
    let policy = trust.cms_path_inputs().1;
    let profile = card.identity.profile();
    let twic = profile.is_twic();
    if card.certificate.evaluation_time() != policy.at || !profile_matches(request.profile, twic) {
        return Err(Error::Argument);
    }
    if request.encoded.len() > policy.parsing.max_input {
        return Err(Error::Limit);
    }
    budget.charge(request.encoded.len())?;

    let mut verification = options.verification;
    verification.attributes.oids = if twic {
        AttributeOids::PivTwic
    } else {
        AttributeOids::Piv
    };
    let options = CmsOptions {
        verification,
        max_candidate_bytes: options.max_candidate_bytes,
    };
    // Parsing uses the existing path frames and releases them before CMS verification.
    let envelope = unsafe {
        ChuidEnvelope::read_with_frames(
            request.encoded,
            request.encoding,
            request.profile,
            verification,
            policy.parsing,
            &scratch.trust.validation.native.frames,
            &mut budget.remaining,
        )
    }?;
    check_binding(&card.identity, envelope.chuid(), policy.at, budget)?;

    let detached = envelope.signed_content().map(MessagePart::new);
    let signer = envelope.cms().signer_certificate();
    let cms = SignedDataRequest {
        encoded: envelope.cms().encoded(),
        signer_index: 0,
        expected_content_type_oid: envelope.cms().content_type_oid(),
        detached_content: &detached,
        signer_certificate: Some(signer),
    };
    let card_not_after = card.identity.not_after();
    // The native policy only borrows the pinned signer's DER and static
    // OIDs for path requirements. Those bytes outlive the CMS operation.
    let result = unsafe {
        authenticate_signed_data_with_policy(
            trust,
            cms,
            &options,
            scratch,
            budget,
            |path, workspace, work| {
                status(sys::tc_piv_apply_content_signer_policy(
                    span(signer),
                    profile.native(),
                    &card_not_after.native(),
                    path,
                    workspace,
                    work,
                ))
            },
            verify,
        )
    }?;
    Ok(result.map_accepted(|accepted| AuthenticatedChuid {
        envelope,
        signer: accepted.into_signer(),
        profile,
        trust,
        card_not_after,
    }))
}
