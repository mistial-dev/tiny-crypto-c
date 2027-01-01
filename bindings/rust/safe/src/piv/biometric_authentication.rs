// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate the CBEFF header and biometric record under a card's content signer.

use super::{
    chuid_authentication::AuthenticatedChuid,
    objects::cbeff::{Envelope, Metadata},
    signed_objects::{read_bound_biometric_cms, BiometricIdentifiers},
};
use crate::{
    cms::path::{trust::authenticate_signed_data_with_policy, MessagePart, SignedDataRequest},
    span, status,
    x509::{
        trust::{Authenticated, OutcomeFor},
        PublicKey, SignatureBudget, SignatureInput,
    },
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

#[cfg(tc_capability = "piv-biometric-embedded-signer")]
use crate::x509::trust::Context;

pub use super::signed_objects::BiometricSignature;
pub use crate::cms::path::trust::{Options, Scratch};

/// Biometric record profile expected for the object's application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RecordFormat {
    #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
    /// Fingerprint minutiae template.
    FingerprintTemplate,
    #[cfg(tc_capability = "piv-biometric-authenticate-face-piv")]
    /// Facial image using the PIV format.
    PivFaceImage,
    #[cfg(tc_capability = "piv-biometric-authenticate-face-twic")]
    /// Facial image using the TWIC format.
    TwicFaceImage,
}

impl RecordFormat {
    /// The CBEFF format this selection expects. The card profile selects the
    /// face rules, so a face format of the other application is rejected.
    fn native(self, _twic: bool) -> Result<sys::TC_PIV_CBEFF_format, Error> {
        match self {
            #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
            Self::FingerprintTemplate => {
                Ok(sys::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FINGERPRINT_TEMPLATE)
            }
            #[cfg(tc_capability = "piv-biometric-authenticate-face-piv")]
            Self::PivFaceImage if !_twic => Ok(sys::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FACE_IMAGE),
            #[cfg(tc_capability = "piv-biometric-authenticate-face-twic")]
            Self::TwicFaceImage if _twic => Ok(sys::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FACE_IMAGE),
            #[cfg(any(
                tc_capability = "piv-biometric-authenticate-face-piv",
                tc_capability = "piv-biometric-authenticate-face-twic"
            ))]
            _ => Err(Error::Invalid),
        }
    }
}

/// Whether the CBEFF header must be current at the CHUID's evaluation time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Validity {
    /// Require validity at the evaluation time.
    Current,
    /// Permit records outside the current validity window.
    AllowHistorical,
}

/// The exact CBEFF value from the object's BC field, after any outer decryption.
pub struct Request<'input> {
    cbeff: &'input [u8],
    format: RecordFormat,
    signature: BiometricSignature,
    validity: Validity,
    #[cfg(tc_capability = "piv-biometric-embedded-signer")]
    embedded_trust: Option<&'input Context<'input>>,
}

crate::opaque_debug!(['input] Request<'input>, Request);

impl<'input> Request<'input> {
    /// Select the expected format, standard signed attributes and current validity.
    pub const fn new(cbeff: &'input [u8], format: RecordFormat) -> Self {
        Self {
            cbeff,
            format,
            signature: BiometricSignature::Standard,
            validity: Validity::Current,
            #[cfg(tc_capability = "piv-biometric-embedded-signer")]
            embedded_trust: None,
        }
    }

    /// Select the signature rules for the biometric record.
    pub const fn with_signature_profile(mut self, profile: BiometricSignature) -> Self {
        self.signature = profile;
        self
    }

    /// Choose whether to require a record current at the evaluation time.
    pub const fn with_validity(mut self, validity: Validity) -> Self {
        self.validity = validity;
        self
    }

    /// Allow the embedded signer under this explicit trust context.
    /// Its evaluation time must equal the CHUID's. The embedded key must
    /// differ from the CHUID key.
    #[cfg(tc_capability = "piv-biometric-embedded-signer")]
    pub const fn with_embedded_signer_trust(mut self, trust: &'input Context<'input>) -> Self {
        self.embedded_trust = Some(trust);
        self
    }

    /// The transaction form of [Self::with_embedded_signer_trust], for an
    /// optional context. `None` keeps the CHUID signer.
    #[cfg(tc_capability = "piv-biometric-embedded-signer")]
    #[cfg_attr(
        not(any(
            tc_federal_biometric,
            tc_legacy_live_biometric,
            tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer"
        )),
        allow(dead_code)
    )]
    pub(crate) const fn with_optional_embedded_signer_trust(
        mut self,
        trust: Option<&'input Context<'input>>,
    ) -> Self {
        self.embedded_trust = trust;
        self
    }
}

/// Signed CBEFF content bound to the authenticated CHUID identifiers.
pub struct AuthenticatedBiometric<'input> {
    envelope: Envelope<'input>,
    metadata: Metadata<'input>,
    format: RecordFormat,
    signer: Authenticated<'input>,
}

crate::opaque_debug!(['input] AuthenticatedBiometric<'input>, AuthenticatedBiometric);

impl<'input> AuthenticatedBiometric<'input> {
    /// Exact bytes authenticated by the signature.
    pub const fn signed_content(&self) -> &'input [u8] {
        self.envelope.signed_content
    }

    /// Return the authenticated biometric record bytes.
    pub const fn record(&self) -> &'input [u8] {
        self.envelope.record
    }

    /// Return the CBEFF header metadata covered by the signature.
    pub const fn metadata(&self) -> Metadata<'input> {
        self.metadata
    }

    /// Return the record format checked during authentication.
    pub const fn format(&self) -> RecordFormat {
        self.format
    }

    /// Return the authenticated signer and trust evidence.
    pub const fn signer(&self) -> &Authenticated<'input> {
        &self.signer
    }
}

/// Verify the original detached CBEFF bytes and the selected content signer's
/// path and revocation evidence. An omitted certificate uses the CHUID's
/// signer and trust context. The work budget covers parsing and verification.
pub fn authenticate<
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    chuid: &AuthenticatedChuid<'input>,
    request: Request<'input>,
    options: &Options,
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<OutcomeFor<AuthenticatedBiometric<'input>>, Error> {
    let chuid_trust = chuid.trust_context();
    let policy = chuid_trust.cms_path_inputs().1;
    let profile = chuid.profile();
    let twic = profile.is_twic();
    if request.cbeff.len() > policy.parsing.max_input {
        return Err(Error::Limit);
    }
    budget.charge(request.cbeff.len())?;
    let format = request.format.native(twic)?;
    let mut cbeff = MaybeUninit::uninit();
    let mut checked = MaybeUninit::uninit();
    // SAFETY: The CBEFF encoding and CHUID FASC-N are live immutable bytes, and
    // the outputs are separate writable values.
    status(unsafe {
        sys::tc_piv_biometric_contents_check(
            span(request.cbeff),
            profile.native(),
            format,
            &policy.at.native(),
            i32::from(request.validity == Validity::Current),
            span(chuid.chuid().fascn),
            cbeff.as_mut_ptr(),
            checked.as_mut_ptr(),
        )
    })?;
    let envelope = Envelope::read(request.cbeff)?;
    let metadata = Metadata::read(request.cbeff)?;

    let verification = super::signed_objects::profile_verification(options.verification, profile);
    let options = Options {
        verification,
        max_candidate_bytes: options.max_candidate_bytes,
    };
    // SAFETY: The path workspace is exclusively borrowed while the native reader uses its frames.
    let cms = unsafe {
        read_bound_biometric_cms(
            envelope.signature,
            request.signature,
            verification,
            policy.parsing,
            &scratch.trust.validation.native.frames,
            &mut budget.remaining,
            BiometricIdentifiers {
                fascn: chuid.chuid().fascn,
                uuid: chuid.chuid().card_uuid,
            },
        )
    }?;
    super::signed_objects::check_digest_profile(profile, cms.digest_oid)?;
    let chuid_signer = chuid.signer().der();
    let (trust, signer) = match cms.signer_certificate() {
        None => (chuid_trust, chuid_signer),
        #[cfg(tc_capability = "piv-biometric-embedded-signer")]
        Some(signer) => {
            let trust = request.embedded_trust.ok_or(Error::Unsupported)?;
            if trust.cms_path_inputs().1.at != policy.at {
                return Err(Error::Argument);
            }
            (trust, signer)
        }
        #[cfg(not(tc_capability = "piv-biometric-embedded-signer"))]
        Some(_) => return Err(Error::Unsupported),
    };

    let parts = [MessagePart::new(envelope.signed_content)];
    let descriptor = SignedDataRequest {
        encoded: cms.encoded(),
        signer_index: 0,
        expected_content_type_oid: cms.content_type_oid(),
        detached_content: &parts,
        signer_certificate: Some(signer),
    };
    let card_expiration = chuid.card_not_after().native();
    // SAFETY: Either policy overlay borrows only pinned certificates and static policy OIDs.
    let outcome = unsafe {
        authenticate_signed_data_with_policy(
            trust,
            descriptor,
            &options,
            scratch,
            budget,
            |path, workspace, work| {
                #[cfg(tc_capability = "piv-biometric-embedded-signer")]
                if cms.signer_certificate().is_some() {
                    return status(sys::tc_piv_apply_distinct_biometric_signer_policy(
                        span(signer),
                        span(chuid_signer),
                        profile.native(),
                        &card_expiration,
                        path,
                        workspace,
                        work,
                    ));
                }
                status(sys::tc_piv_apply_content_signer_policy(
                    span(signer),
                    profile.native(),
                    &card_expiration,
                    path,
                    workspace,
                    work,
                ))
            },
            verify,
        )
    }?;
    Ok(outcome.map_accepted(|accepted| AuthenticatedBiometric {
        envelope,
        metadata,
        format: request.format,
        signer: accepted.into_signer(),
    }))
}
