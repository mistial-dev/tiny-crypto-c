// SPDX-License-Identifier: GPL-2.0-or-later
//! Read CMS SignedData and authenticate signers against supplied public keys.
//!
//! Readers preserve the signed wire encodings. When verifying a signature,
//! the application still establishes the signer's identity and trust.

#[cfg(any(tc_cms_signed_data, tc_cms_verify_content))]
use crate::tlv::{Frames, Limits};
#[cfg(tc_cms_signed_data)]
use crate::{borrowed_span, optional_borrowed_span};
#[cfg(any(tc_cms_signed_data, tc_cms_verify_content))]
use crate::{span, status, Error};
#[cfg(tc_cms_signed_data)]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

#[cfg(tc_cms_attributes)]
mod attributes;
#[cfg(tc_cms_attributes)]
pub use attributes::{read_signed_attributes, FascnAttribute, SignedAttributes};
#[cfg(any(tc_cms_attributes, tc_cms_verify, tc_cms_signer_path, tc_piv_cms))]
mod policy;
#[cfg(any(tc_cms_attributes, tc_cms_verify, tc_cms_signer_path, tc_piv_cms))]
pub use policy::{AttributeEncoding, AttributeOids, AttributePolicy, OtherAttributes};
#[cfg(any(tc_cms_verify, tc_cms_signer_path, tc_piv_cms))]
pub use policy::{SignerEncoding, VerificationPolicy};
#[cfg(tc_cms_verify)]
mod verification;
#[cfg(tc_cms_verify_content)]
pub use verification::Content;
#[cfg(tc_cms_verify)]
pub use verification::{SignatureWorkspace, SignerVerification};
#[cfg(tc_cms_signer_path)]
pub mod path;
#[cfg(tc_cms_signers)]
mod signer;
#[cfg(tc_cms_signers)]
pub use crate::der_algorithm::AlgorithmIdentifier;
#[cfg(tc_cms_signers)]
pub use signer::{read_signer_info, EnvelopeEncoding, SignerIdentifier, SignerInfo, Signers};

/// Borrowed fields of a complete CMS SignedData ContentInfo.
#[cfg(tc_cms_signed_data)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedData<'a> {
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Version declared by the encoded object.
    pub version: u32,
    /// Encoded set of digest algorithms declared by SignedData.
    pub digest_algorithms: &'a [u8],
    /// Framing the reader accepted, used by the digest algorithm check.
    envelope: sys::TC_CMS_envelope_encoding,
    /// The content-type OID value without its tag and length.
    pub content_type_oid: &'a [u8],
    /// Encoded OCTET STRING. `None` means the content is detached.
    pub content: Option<&'a [u8]>,
    /// Optional certificate set embedded in the CMS object.
    pub certificates: Option<&'a [u8]>,
    /// Encoded revocation information carried by SignedData.
    pub revocations: Option<&'a [u8]>,
    /// The encoded SignerInfos SET.
    pub signers: &'a [u8],
}

#[cfg(all(tc_cms_signed_data, tc_cms_signers))]
impl SignedData<'_> {
    /// Resolve a signer's digest algorithm and check its membership in
    /// `digestAlgorithms` (RFC 5652 section 5.1). Requires both reader families.
    ///
    /// Unlisted algorithms and bad parameters return `Error::Invalid`.
    /// An unknown digest returns `Error::Unsupported`. A listed SHA identifier
    /// can be resolved even when its hash implementation is disabled.
    pub fn check_digest_algorithm<const DEPTH: usize>(
        &self,
        algorithm: AlgorithmIdentifier<'_>,
        limits: Limits,
        frames: &mut Frames<DEPTH>,
        work: &mut crate::WorkBudget,
    ) -> Result<crate::DigestAlgorithm, Error> {
        let work = &mut work.remaining;
        // The check reads only the encoded SET. Other fields are nullable
        // spans and integers, for which all-zero is a valid empty value.
        let data = sys::TC_CMS_signed_data {
            digest_algorithms: span(self.digest_algorithms),
            envelope: self.envelope,
            // SAFETY: The unused C fields admit zero values and null spans.
            ..unsafe { core::mem::zeroed() }
        };
        let mut hash = sys::TC_hash_algorithm_TC_HASH_UNKNOWN;
        // SAFETY: The algorithm set is borrowed for this call and hash is a separate output.
        status(unsafe {
            sys::TC_CMS_digest_algorithms_check(
                &data,
                &algorithm.native(),
                &limits.into(),
                frames.native(),
                work,
                &mut hash,
            )
        })?;
        crate::DigestAlgorithm::from_native(hash)
    }
}

/// Hash the value bytes of a complete CMS eContent OCTET STRING (RFC 5652
/// section 5.4). Pass the original encoding, including any BER chunk headers.
/// Use the ordinary hash API for detached message bytes.
///
/// Select `cms-verify-content-<hash>` and enable BER for constructed content.
/// Returns the written prefix of `output`. A short output or exhausted budget
/// returns `Error::Limit`. Errors leave the output unchanged.
#[cfg(tc_cms_verify_content)]
pub fn content_digest<'out, const DEPTH: usize>(
    encoded: &[u8],
    algorithm: crate::DigestAlgorithm,
    limits: Limits,
    frames: &mut Frames<DEPTH>,
    work: &mut crate::WorkBudget,
    output: &'out mut [u8],
) -> Result<&'out [u8], Error> {
    let work = &mut work.remaining;
    // SAFETY: The digest destination has exclusive capacity separate from content.
    status(unsafe {
        sys::TC_CMS_content_digest(
            span(encoded),
            algorithm.native(),
            &limits.into(),
            frames.native(),
            work,
            crate::buffer(output),
        )
    })?;
    output
        .get(..algorithm.digest_len())
        .ok_or(Error::NativeFailure)
}

/// Read a complete DER ContentInfo. `work` is the remaining work budget.
///
/// The result borrows the encoding, which has to outlive it.
///
/// ```compile_fail,E0597
/// use tiny_crypto_rust::{cms::read_signed_data_der, tlv::{Frames, Limits}};
/// let limits = Limits { max_input: 1024, max_value: 1024, max_elements: 100, max_depth: 12 };
/// let mut frames = Frames::<12>::new();
/// let mut work = tiny_crypto_rust::WorkBudget::new(4096);
/// let signed = {
///     let encoded = [0_u8; 16];
///     read_signed_data_der(&encoded, limits, &mut frames, &mut work)
/// };
/// let _ = signed;
/// ```
#[cfg(tc_capability = "cms-signed-data-der")]
pub fn read_signed_data_der<'a, const N: usize>(
    encoded: &'a [u8],
    limits: Limits,
    frames: &mut Frames<N>,
    work: &mut crate::WorkBudget,
) -> Result<SignedData<'a>, Error> {
    let work = &mut work.remaining;
    read_signed_data(
        encoded,
        limits,
        frames,
        work,
        sys::TC_CMS_envelope_encoding_TC_CMS_ENVELOPE_DER,
    )
}

/// Read a complete BER ContentInfo, including indefinite-length envelopes.
///
/// Embedded content can be a constructed OCTET STRING. The returned
/// view preserves its encoding. `work` is the remaining work budget.
#[cfg(tc_capability = "cms-signed-data-ber")]
pub fn read_signed_data_ber<'a, const N: usize>(
    encoded: &'a [u8],
    limits: Limits,
    frames: &mut Frames<N>,
    work: &mut crate::WorkBudget,
) -> Result<SignedData<'a>, Error> {
    let work = &mut work.remaining;
    read_signed_data(
        encoded,
        limits,
        frames,
        work,
        sys::TC_CMS_envelope_encoding_TC_CMS_ENVELOPE_BER,
    )
}

fn read_policy(envelope: sys::TC_CMS_envelope_encoding) -> sys::TC_CMS_verification_policy {
    sys::TC_CMS_verification_policy {
        envelope,
        attributes: sys::TC_CMS_attribute_encoding_TC_CMS_ATTRIBUTES_DER,
        rsa_parameters: sys::TC_CMS_rsa_parameters_TC_CMS_RSA_PARAMETERS_NULL,
        attribute_oids: sys::TC_CMS_attribute_oids_TC_CMS_ATTRIBUTE_OIDS_CMS,
        other_attributes: sys::TC_CMS_other_attributes_TC_CMS_OTHER_ATTRIBUTES_SKIP_LISTED,
        signer_key_usage: sys::TC_CMS_signer_key_usage_TC_CMS_SIGNER_KEY_USAGE_SIGNING,
        signing_certificate: sys::TC_CMS_signing_certificate_TC_CMS_SIGNING_CERTIFICATE_CHECK,
    }
}

#[cfg(tc_cms_signed_data)]
fn read_signed_data<'a, const N: usize>(
    encoded: &'a [u8],
    limits: Limits,
    frames: &mut Frames<N>,
    work: &mut usize,
    envelope: sys::TC_CMS_envelope_encoding,
) -> Result<SignedData<'a>, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: The input survives the read and the decoder has separate scratch and output.
    status(unsafe {
        sys::TC_CMS_signed_data_read(
            span(encoded),
            &read_policy(envelope),
            &limits.into(),
            frames.native(),
            work,
            output.as_mut_ptr(),
        )
    })?;
    // SAFETY: Only a successful read initializes the signed-data descriptor.
    let raw = unsafe { output.assume_init() };

    Ok(SignedData {
        encoded: borrowed_span(encoded, raw.encoded)?,
        version: raw.version,
        digest_algorithms: borrowed_span(encoded, raw.digest_algorithms)?,
        envelope: raw.envelope,
        content_type_oid: borrowed_span(encoded, raw.content_type)?,
        content: if raw.has_content != 0 {
            Some(borrowed_span(encoded, raw.content)?)
        } else {
            None
        },
        certificates: optional_borrowed_span(encoded, raw.certificates)?,
        revocations: optional_borrowed_span(encoded, raw.revocations)?,
        signers: borrowed_span(encoded, raw.signers)?,
    })
}
