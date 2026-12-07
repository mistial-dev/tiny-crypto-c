// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate a Security Object under its CHUID signer and check mapped data.

use super::{
    chuid_authentication::AuthenticatedChuid,
    objects::{security::DataGroupMap, ContainerEncoding},
    signed_objects::SecurityEnvelope,
};
use crate::{
    borrowed_span, buffer,
    cms::{
        path::{
            trust::{authenticate_signed_data_with_policy, Outcome},
            SignedDataRequest,
        },
        AttributeOids, SignerEncoding,
    },
    span, status,
    x509::{
        trust::{Authenticated, OutcomeFor},
        PublicKey, SignatureBudget, SignatureInput,
    },
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

pub use crate::cms::path::trust::{Options, Scratch};

#[cfg(tc_piv_security_digest)]
pub use crate::byte_part::BytePart as DataPart;

/// A Security Object signed by the authenticated CHUID signer. Its LDS group
/// numbers match the outer map.
pub struct AuthenticatedSecurity<'input, 'content> {
    envelope: SecurityEnvelope<'input>,
    signer: Authenticated<'input>,
    lds_der: &'content [u8],
    #[cfg(tc_piv_security_digest)]
    lds: sys::TC_LDS_security_object,
    #[cfg(tc_piv_security_digest)]
    limits: crate::tlv::Limits,
}

impl<'input, 'content> AuthenticatedSecurity<'input, 'content> {
    /// The original Security Object, including its outer map.
    pub const fn encoded(&self) -> &'input [u8] {
        self.envelope.encoded()
    }

    /// The checked outer map. It stays outside the CMS signature.
    pub const fn mapping(&self) -> DataGroupMap<'input> {
        self.envelope.object().mapping
    }

    /// Original attached CMS octets from the card response.
    pub const fn content_octets(&self) -> &'input [u8] {
        self.envelope.cms().content_octets()
    }

    /// The signed LDS structure in DER. Constructed BER content can borrow the
    /// join buffer supplied to authentication.
    pub const fn lds_der(&self) -> &'content [u8] {
        self.lds_der
    }

    pub const fn signer(&self) -> &Authenticated<'input> {
        &self.signer
    }

    #[cfg(tc_capability = "twic-nexgen-authenticate-live")]
    pub(super) fn uses_sha256(&self) -> bool {
        self.envelope.cms().digest_oid == super::signed_objects::SHA256_OID
            && self.lds.hash == sys::TC_hash_algorithm_TC_HASH_SHA256
    }

    #[cfg(tc_capability = "twic-legacy-authenticate-live")]
    pub(super) fn uses_twic_legacy_digests(&self) -> bool {
        super::signed_objects::accepts_twic_legacy_digest(self.envelope.cms().digest_oid)
            && matches!(
                self.lds.hash,
                sys::TC_hash_algorithm_TC_HASH_SHA1 | sys::TC_hash_algorithm_TC_HASH_SHA256
            )
    }

    /// Compare the signed LDS digest for the container's declared group.
    ///
    /// Supply the exact container value bytes in order. For a 53 or 7E
    /// container, pass its value. For TWIC printed information, supply the
    /// decrypted value. Check the required containers and their application
    /// semantics before relying on a match.
    #[cfg(tc_piv_security_digest)]
    pub fn check_digest<const N: usize>(
        &self,
        container_id: u16,
        parts: &[DataPart<'_>],
        frames: &mut crate::tlv::Frames<N>,
        budget: &mut SignatureBudget,
    ) -> Result<DigestCheck, Error> {
        if parts.is_empty() {
            return Err(Error::Argument);
        }
        // Each map entry is three octets and the parsed map is bounded to 16.
        budget.charge(self.mapping().encoded().len())?;
        let Some(group) = self.mapping().group_for(container_id) else {
            return Ok(DigestCheck::Unmapped);
        };
        let mut matched = 0;
        // The authenticated LDS, map and requested parts borrow immutable bytes.
        status(unsafe {
            sys::tc_piv_security_hash_check(
                &self.lds,
                group.into(),
                DataPart::native_parts(parts),
                parts.len(),
                &self.limits.into(),
                frames.native(),
                &mut budget.remaining,
                &mut matched,
            )
        })?;
        match matched {
            0 => Ok(DigestCheck::Mismatch),
            1 => Ok(DigestCheck::Match),
            _ => Err(Error::NativeFailure),
        }
    }
}

/// The result of checking one container value against the signed LDS digest.
#[cfg(tc_piv_security_digest)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestCheck {
    Match,
    Mismatch,
    Unmapped,
}

/// The original Security Object in the selected container encoding.
pub struct Request<'input> {
    pub encoded: &'input [u8],
    pub encoding: ContainerEncoding,
}

/// Authenticate attached Security Object content and reconcile its outer map.
///
/// The operation uses the CHUID's exact signer, trust context and evaluation
/// time. Original CMS octets are verified before reading or joining the LDS
/// content. DER and single-chunk BER borrow the original bytes. For multiple
/// BER chunks, supply a join buffer at least as large as the encoded OCTET
/// STRING. An empty buffer suffices for contiguous content.
///
/// The callback receives temporary signatures under their supplied keys.
/// A single budget covers parsing, authentication and CRL resolution.
pub fn authenticate<
    'input,
    'content,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    chuid: &AuthenticatedChuid<'input>,
    request: Request<'input>,
    options: &Options,
    content: &'content mut [u8],
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<OutcomeFor<AuthenticatedSecurity<'input, 'content>>, Error>
where
    'input: 'content,
{
    let trust = chuid.trust_context();
    let path = trust.cms_path_inputs().1;
    let limits = path.parsing;
    if request.encoded.len() > limits.max_input {
        return Err(Error::Limit);
    }
    budget.charge(request.encoded.len())?;
    let profile = chuid.profile();
    let mut verification = options.verification;
    verification.attributes.oids = if profile.is_twic() {
        AttributeOids::PivTwic
    } else {
        AttributeOids::Piv
    };
    let options = Options {
        verification,
        max_candidate_bytes: options.max_candidate_bytes,
    };
    // The path frame storage is exclusively borrowed for each decoder call.
    let envelope = unsafe {
        SecurityEnvelope::read_with_frames(
            request.encoded,
            request.encoding,
            verification,
            limits,
            &scratch.trust.validation.native.frames,
            &mut budget.remaining,
        )
    }?;
    let signer = chuid.signer().der();
    let cms = SignedDataRequest {
        encoded: envelope.cms().encoded(),
        signer_index: 0,
        expected_content_type_oid: envelope.cms().content_type_oid(),
        detached_content: &[],
        signer_certificate: Some(signer),
    };
    let card_not_after = chuid.card_not_after().native();
    // The native policy only borrows the pinned signer and static policy OIDs.
    let verified = unsafe {
        authenticate_signed_data_with_policy(
            trust,
            cms,
            &options,
            Scratch {
                trust: crate::x509::trust::Scratch {
                    validation: &mut *scratch.trust.validation,
                    search: scratch.trust.search,
                    held_path: scratch.trust.held_path,
                    revocation: scratch.trust.revocation,
                },
                signer: scratch.signer,
                signature: scratch.signature,
            },
            budget,
            |path, workspace, work| {
                status(sys::tc_piv_apply_content_signer_policy(
                    span(signer),
                    profile.native(),
                    &card_not_after,
                    path,
                    workspace,
                    work,
                ))
            },
            verify,
        )
    }?;
    let signer = match verified {
        Outcome::Accepted(accepted) => accepted.into_signer(),
        Outcome::MissingEvidence { certificate_index } => {
            return Ok(OutcomeFor::MissingEvidence { certificate_index });
        }
        Outcome::Revoked {
            certificate_index,
            revoked_at,
            invalidity_date,
            reason,
        } => {
            return Ok(OutcomeFor::Revoked {
                certificate_index,
                revoked_at,
                invalidity_date,
                reason,
            });
        }
    };

    let framing = match verification.signer {
        SignerEncoding::Der => sys::TC_TLV_profile_TC_TLV_DER,
        #[cfg(tc_capability = "cms-verify-ber")]
        SignerEncoding::Ber => sys::TC_TLV_profile_TC_TLV_BER,
    };
    let octets = envelope.cms().content_octets();
    let frames = &scratch.trust.validation.native.frames;
    let mut raw = MaybeUninit::uninit();
    // LDS decoding preserves the original octets and joins chunks only in content.
    let lds = unsafe {
        status(sys::tc_lds_read_content_profile(
            span(octets),
            framing,
            &limits.into(),
            sys::TC_TLV_frames {
                data: frames.data,
                capacity: frames.capacity,
            },
            &mut budget.remaining,
            buffer(content),
            raw.as_mut_ptr(),
        ))?;
        raw.assume_init()
    };
    if envelope.object().mapping.group_mask() != lds.groups {
        return Err(Error::Invalid);
    }
    let lds_der = borrowed_span(octets, span_descriptor(&lds.encoded))
        .or_else(|_| borrowed_span(content, span_descriptor(&lds.encoded)))?;
    Ok(OutcomeFor::Accepted(AuthenticatedSecurity {
        envelope,
        signer,
        lds_der,
        #[cfg(tc_piv_security_digest)]
        lds,
        #[cfg(tc_piv_security_digest)]
        limits,
    }))
}

fn span_descriptor(bytes: &sys::TC_bytes) -> sys::TC_bytes {
    sys::TC_bytes {
        data: bytes.data,
        length: bytes.length,
    }
}
