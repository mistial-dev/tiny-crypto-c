// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    accepted, unix, validate_retained, AuthenticatedCredential, AuthenticationError, Cancellation,
    Check, Credential, Execution, Link, Policy, PublicKey, Scratch, SignatureBudget,
    SignatureInput, Transport, UtcTime,
};
use crate::{
    piv::{
        objects::{
            certificate::{read, EncodedCertificate, ReadProfile},
            ContainerEncoding,
        },
        security_authentication::{self, AuthenticatedSecurity, DataPart, DigestCheck},
        DataObject, ObjectForm,
    },
    tlv::Frames,
    Entropy, Error,
};
use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;

#[cfg(tc_nexgen_live_biometric)]
use crate::{
    credentials::twic::PrivacyKey,
    piv::biometric_authentication::{self, RecordFormat},
    tlv::{Iso7816, Limits},
};

// TWIC Part 2 v5 §§4.6–4.7, on the TWIC application.
const CARD: [u8; 3] = [0x5f, 0xc1, 0x01];
const CHUID: [u8; 3] = [0x5f, 0xc1, 0x02];
const SECURITY: [u8; 3] = [0xdf, 0xc1, 0x0f];
const CHUID_ID: u16 = 0x3000;

/// Storage for the objects acquired by the on-link transaction. Keep buffers
/// separate so the original card bytes survive parsing and digest checks.
pub struct LiveReads<'input> {
    pub certificate: &'input mut [u8],
    pub signed_chuid: &'input mut [u8],
    pub security: &'input mut [u8],
    /// Needed only when CMS encodes the LDS data in multiple BER chunks.
    pub joined_lds: &'input mut [u8],
    #[cfg(tc_nexgen_live_biometric)]
    pub biometrics: Option<BiometricReads<'input>>,
}

/// Optional requirements for signed NEXGEN biometric objects. Each supplied
/// buffer makes that biometric mandatory for this transaction.
#[cfg(tc_nexgen_live_biometric)]
pub struct BiometricReads<'input> {
    /// The application obtains this key for the card, such as from its barcode.
    pub privacy_key: &'input PrivacyKey,
    #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
    pub fingerprint: Option<BiometricBuffers<'input>>,
    #[cfg(tc_capability = "piv-biometric-authenticate-face-twic")]
    pub face: Option<BiometricBuffers<'input>>,
}

#[cfg(tc_nexgen_live_biometric)]
pub struct BiometricBuffers<'input> {
    pub response: &'input mut [u8],
    /// Buffer for the BC payload. Its capacity must cover the encrypted value,
    /// including padding. The signed digest is checked over the original
    /// stored value, including its framing. Clear this caller-owned buffer
    /// after use to remove the decrypted biometric record.
    pub plaintext: &'input mut [u8],
}

/// Proof for a TWIC application transaction with on-link 9E, CHUID and
/// Security Object acquisition and all explicitly requested biometric checks.
pub struct LiveCredential<'input> {
    credential: AuthenticatedCredential<'input>,
    #[cfg(tc_nexgen_live_biometric)]
    checked_fingerprint: bool,
    #[cfg(tc_nexgen_live_biometric)]
    checked_face: bool,
}

impl<'input> LiveCredential<'input> {
    pub const fn credential(&self) -> &AuthenticatedCredential<'input> {
        &self.credential
    }

    #[cfg(tc_nexgen_live_biometric)]
    pub const fn checked_fingerprint(&self) -> bool {
        self.checked_fingerprint
    }

    #[cfg(tc_nexgen_live_biometric)]
    pub const fn checked_face(&self) -> bool {
        self.checked_face
    }
}

#[cfg(tc_nexgen_live_biometric)]
struct BiometricRoute {
    tag: [u8; 3],
    container: u16,
}

impl<T: Transport> Link<'_, T> {
    /// Read and verify the NEXGEN credential from the selected TWIC application.
    ///
    /// The Security Object must authenticate under the exact CHUID signer and
    /// cover the original signed-CHUID container value. Requested biometric
    /// containers must match their LDS digests and contain valid signed CBEFF.
    /// These checks cover the required evidence subset. They do not compare a
    /// live sample to a stored biometric.
    pub fn authenticate_twic_nexgen<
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
        reads: LiveReads<'input>,
        policy: Policy<'input>,
        cancellation: Cancellation<'_, '_, '_, '_>,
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
    ) -> Result<LiveCredential<'input>, AuthenticationError> {
        let link = self.state();
        if link.application != super::super::TWIC_APPLICATION
            || link.profile != sys::TC_PIV_card_profile_TC_TWIC_NEXGEN_CARD
        {
            return Err(AuthenticationError::Proof(super::CardError::Refused));
        }
        let at = (execution.now)().map_err(AuthenticationError::Time)?;
        let card = self.card_object(&CARD, 0x0500, reads.certificate)?;
        let limits = policy.card.cms_path_inputs().1.parsing;
        let max_encoded = NonZeroUsize::new(limits.max_input)
            .ok_or(AuthenticationError::Certificate(Error::Argument))?;
        let certificate = read(card.encoded, ReadProfile::Twic, max_encoded)
            .map_err(AuthenticationError::Certificate)?;
        let der = match certificate.certificate {
            EncodedCertificate::Plain(der) => der,
            EncodedCertificate::Gzip(_) => {
                return Err(AuthenticationError::Certificate(Error::Unsupported));
            }
        };
        let chuid = self.card_object(&CHUID, CHUID_ID, reads.signed_chuid)?;
        let checked = validate_retained(
            Credential {
                certificate_der: der,
                signed_chuid: chuid.encoded,
                chuid_encoding: ContainerEncoding::Container,
            },
            &policy,
            &mut scratch,
            at,
            execution.signature_work,
            &mut verify,
        )?;
        cancellation.check(checked.chuid.chuid().fascn, unix(at)?)?;

        let security = self.card_object(&SECURITY, 0x9000, reads.security)?;
        let security = accepted(
            security_authentication::authenticate(
                &checked.chuid,
                security_authentication::Request {
                    encoded: security.encoded,
                    encoding: ContainerEncoding::Container,
                },
                &policy.cms,
                reads.joined_lds,
                scratch.cms(),
                execution.signature_work,
                &mut verify,
            )
            .map_err(AuthenticationError::Security)?,
            Check::SecurityObject,
        )?;
        if !security.uses_sha256() {
            return Err(AuthenticationError::Security(Error::Invalid));
        }
        match_digest(&security, CHUID_ID, chuid.value, execution.signature_work)?;

        #[cfg(tc_nexgen_live_biometric)]
        let (checked_fingerprint, checked_face) = if let Some(biometrics) = reads.biometrics {
            #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
            let fingerprint = if let Some(storage) = biometrics.fingerprint {
                let record = self.biometric_record(
                    BiometricRoute {
                        tag: [0xdf, 0xc1, 0x03],
                        container: 0x2003,
                    },
                    biometrics.privacy_key,
                    storage,
                    limits,
                    &security,
                    execution.signature_work,
                )?;
                accepted(
                    biometric_authentication::authenticate(
                        &checked.chuid,
                        biometric_authentication::Request::new(
                            record,
                            RecordFormat::FingerprintTemplate,
                        )
                        .require_sha256(),
                        &policy.cms,
                        scratch.cms(),
                        execution.signature_work,
                        &mut verify,
                    )
                    .map_err(|error| AuthenticationError::Biometric {
                        container: 0x2003,
                        error,
                    })?,
                    Check::Biometric(0x2003),
                )?;
                true
            } else {
                false
            };
            #[cfg(not(tc_capability = "piv-biometric-authenticate-fingerprint"))]
            let fingerprint = false;

            #[cfg(tc_capability = "piv-biometric-authenticate-face-twic")]
            let face = if let Some(storage) = biometrics.face {
                let record = self.biometric_record(
                    BiometricRoute {
                        tag: [0xdf, 0xc1, 0x08],
                        container: 0x6030,
                    },
                    biometrics.privacy_key,
                    storage,
                    limits,
                    &security,
                    execution.signature_work,
                )?;
                accepted(
                    biometric_authentication::authenticate(
                        &checked.chuid,
                        biometric_authentication::Request::new(record, RecordFormat::TwicFaceImage)
                            .require_sha256(),
                        &policy.cms,
                        scratch.cms(),
                        execution.signature_work,
                        &mut verify,
                    )
                    .map_err(|error| AuthenticationError::Biometric {
                        container: 0x6030,
                        error,
                    })?,
                    Check::Biometric(0x6030),
                )?;
                true
            } else {
                false
            };
            #[cfg(not(tc_capability = "piv-biometric-authenticate-face-twic"))]
            let face = false;
            (fingerprint, face)
        } else {
            (false, false)
        };

        let credential = self.complete_proof(
            checked,
            cancellation,
            policy.padding,
            scratch.proof,
            execution,
            verify,
        )?;
        Ok(LiveCredential {
            credential,
            #[cfg(tc_nexgen_live_biometric)]
            checked_fingerprint,
            #[cfg(tc_nexgen_live_biometric)]
            checked_face,
        })
    }

    fn card_object<'input>(
        &mut self,
        tag: &[u8],
        container: u16,
        buffer: &'input mut [u8],
    ) -> Result<DataObject<'input>, AuthenticationError> {
        let object = self
            .get_twic_data(tag, buffer)
            .map_err(|error| AuthenticationError::Read { container, error })?;
        if object.form != ObjectForm::Container || object.value.is_empty() {
            return Err(AuthenticationError::Read {
                container,
                error: Error::Invalid.into(),
            });
        }
        Ok(object)
    }

    #[cfg(tc_nexgen_live_biometric)]
    fn biometric_record<'input>(
        &mut self,
        route: BiometricRoute,
        key: &PrivacyKey,
        storage: BiometricBuffers<'input>,
        limits: Limits,
        security: &AuthenticatedSecurity<'_, '_>,
        budget: &mut SignatureBudget,
    ) -> Result<&'input [u8], AuthenticationError> {
        let container = route.container;
        let object = self.card_object(&route.tag, container, storage.response)?;
        match_digest(security, container, object.value, budget)?;
        let error = |error| AuthenticationError::Biometric { container, error };
        let payload = Iso7816::read(object.value, limits).map_err(error)?;
        if payload.header().tag() != [0xbc] || payload.encoded().len() != object.value.len() {
            return Err(error(Error::Invalid));
        }
        budget.charge(payload.value().len()).map_err(error)?;
        let plaintext = storage
            .plaintext
            .get_mut(..payload.value().len())
            .ok_or_else(|| error(Error::Limit))?;
        plaintext.copy_from_slice(payload.value());
        key.decrypt_in_place(plaintext).map_err(error)
    }
}

fn match_digest(
    security: &AuthenticatedSecurity<'_, '_>,
    container: u16,
    value: &[u8],
    budget: &mut SignatureBudget,
) -> Result<(), AuthenticationError> {
    let result = security.check_digest(
        container,
        &[DataPart::new(value)],
        &mut Frames::<4>::new(),
        budget,
    );
    match result {
        Ok(DigestCheck::Match) => Ok(()),
        Ok(DigestCheck::Mismatch | DigestCheck::Unmapped) => Err(AuthenticationError::Digest {
            container,
            error: Error::Invalid,
        }),
        Err(error) => Err(AuthenticationError::Digest { container, error }),
    }
}
