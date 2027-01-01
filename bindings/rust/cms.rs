// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow CMS fields from an unchanged input. Verify signatures and trust separately.
//!
//! Host modules: `ffi`, `parse`, `apdu`, `drbg`, `hashing`, `identity`, `key_challenge`,
//! `piv_link`, `piv_objects`, `piv_proof`, `validation`, `asymmetric`, `x509_crl_prepare`,
//! `x509_extensions`.

use super::parse::abi;
use super::{
    ffi,
    parse::{buffer, check, span, verdict, Layout, ParseLimits, BAD_LAYOUT},
};

pub use super::parse::{Algorithm, Error, Verdict};

/// Envelope framing. Constructed OCTET STRINGs require BER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Encoding {
    /// Require canonical DER encoding.
    Der = ffi::TC_FFI_TLV_DER,
    /// Permit BER framing for the selected operation.
    Ber = ffi::TC_FFI_TLV_BER,
}

/// Original fields from a ContentInfo carrying SignedData.
#[derive(Debug, Eq, PartialEq)]
pub struct SignedData<'a> {
    /// Framing that read this object.
    pub encoding: Encoding,
    /// Version declared by the encoded object.
    pub version: u32,
    /// Encoded set of digest algorithms declared by SignedData.
    pub digest_algorithms: &'a [u8],
    /// OID contents without the tag and length.
    pub content_type: &'a [u8],
    /// Complete encoded OCTET STRING, or None for detached content.
    pub content: Option<&'a [u8]>,
    /// Optional certificate set embedded in the CMS object.
    pub certificates: Option<&'a [u8]>,
    /// Encoded revocation information carried by SignedData.
    pub revocations: Option<&'a [u8]>,
    /// Encoded SignerInfos set. Check the selected signer separately.
    pub signers: &'a [u8],
}

/// A single SignerInfo. Key identifiers and signatures retain their tags.
#[derive(Debug, Eq, PartialEq)]
pub struct SignerInfo<'a> {
    /// Version declared by the encoded object.
    pub version: u32,
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Issuer identifier in the original encoding.
    pub issuer: Option<&'a [u8]>,
    /// INTEGER contents, including any sign padding.
    pub serial: Option<&'a [u8]>,
    /// Whether the ASN.1 INTEGER sign bit indicates a negative serial.
    pub serial_negative: bool,
    /// Signer key identifier when this form replaces issuer and serial.
    pub subject_key_id: Option<&'a [u8]>,
    /// Algorithm used to hash the content.
    pub digest_algorithm: Algorithm<'a>,
    /// Algorithm identifier for the signature, including any parameters.
    pub signature_algorithm: Algorithm<'a>,
    /// Encoded attributes covered by the signer.
    pub signed_attributes: Option<&'a [u8]>,
    /// Additional attributes outside this signature.
    pub unsigned_attributes: Option<&'a [u8]>,
    /// Signature bytes to check against the original signed data.
    pub signature: &'a [u8],
}

/// Content to authenticate against one SignerInfo.
pub enum Input<'a> {
    /// Use the supplied bytes as the message to hash.
    Raw(&'a [u8]),
    /// Process the content octets of the encoded OCTET STRING.
    Octets(&'a [u8]),
    /// Use the precomputed digest.
    Digest(&'a [u8]),
}

/// Signature policy and expected eContentType OID contents.
pub struct Verification<'a> {
    /// Expected content type as OID value bytes.
    pub content_type: &'a [u8],
    /// Attribute identifier profile used to recognize signed fields.
    pub oids: AttributeOids,
    /// Treatment of attributes outside the selected profile.
    pub other: OtherAttributes,
    /// Explicit policy exceptions, with zero selecting strict verification.
    pub compatibility: super::validation::ValidationCompatibility,
    /// DER certificate holding the verification key. A signingCertificate or
    /// signingCertificateV2 attribute is compared with it, and `None` returns
    /// an unsupported status for such a signer.
    pub signer_certificate: Option<&'a [u8]>,
}

impl SignerInfo<'_> {
    /// Verify under a supplied DER SubjectPublicKeyInfo. Check identity and trust separately.
    ///
    /// # Errors
    ///
    /// Invalid for a failed signature, content binding, cmsAlgorithmProtection
    /// or signing-certificate comparison. Unsupported for an unsupported
    /// algorithm, or a signing-certificate attribute with no certificate to
    /// compare.
    pub fn verify(
        &self,
        spki: &[u8],
        input: Input<'_>,
        policy: &Verification<'_>,
        limits: &mut ParseLimits,
    ) -> Result<(), Error> {
        self.verify_with(spki, input, policy, limits, false)
    }

    /// [SignerInfo::verify] without the comparison of signingCertificate and
    /// signingCertificateV2 with the signer certificate. Use it only when the
    /// application compares the attribute itself, because another certificate
    /// for the same key is then accepted.
    ///
    /// Footgun (`footgun-unchecked-signing-certificate`): see docs/footguns-rust-host.md.
    ///
    /// # Errors
    ///
    /// As [SignerInfo::verify], apart from the signing-certificate comparison.
    #[cfg(feature = "footgun-unchecked-signing-certificate")]
    pub fn verify_with_unchecked_signing_certificate(
        &self,
        spki: &[u8],
        input: Input<'_>,
        policy: &Verification<'_>,
        limits: &mut ParseLimits,
    ) -> Result<(), Error> {
        self.verify_with(spki, input, policy, limits, true)
    }

    fn verify_with(
        &self,
        spki: &[u8],
        input: Input<'_>,
        policy: &Verification<'_>,
        limits: &mut ParseLimits,
        unchecked_signing_certificate: bool,
    ) -> Result<(), Error> {
        abi()?;
        let (kind, bytes) = match input {
            Input::Raw(bytes) => (ffi::TC_FFI_CMS_INPUT_RAW, bytes),
            Input::Octets(bytes) => (ffi::TC_FFI_CMS_INPUT_OCTETS, bytes),
            Input::Digest(bytes) => (ffi::TC_FFI_CMS_INPUT_DIGEST, bytes),
        };
        // SAFETY: All input spans remain borrowed, and the counter is local.
        check(unsafe {
            ffi::TC_FFI_cms_signer_verify(
                span(self.encoded),
                span(policy.content_type),
                span(spki),
                span(bytes),
                kind,
                policy.compatibility.0,
                policy.oids as u32,
                policy.other as u32,
                signing_certificate_rule(unchecked_signing_certificate),
                span(policy.signer_certificate.unwrap_or_default()),
                limits.native(),
                &mut limits.work,
            )
        })
    }
}

pub(crate) fn signing_certificate_rule(unchecked: bool) -> u32 {
    if unchecked {
        ffi::TC_FFI_CMS_SIGNING_CERTIFICATE_UNCHECKED
    } else {
        ffi::TC_FFI_CMS_SIGNING_CERTIFICATE_CHECK
    }
}

const WIDTH: usize = ffi::TC_FFI_CMS_SIGNER_ENTRIES as usize;

/// Caller-owned scratch for one signer. Supply one slot per expected member.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct SignerSlot([usize; WIDTH]);

impl SignerSlot {
    /// Vacant slot for a signer discovered during verification.
    pub const EMPTY: Self = Self([0; WIDTH]);
}

impl<'a> Layout<'a, '_> {
    fn signer(self) -> Result<SignerInfo<'a>, Error> {
        Ok(SignerInfo {
            version: u32::try_from(self.row[0]).map_err(|_| BAD_LAYOUT)?,
            serial_negative: self.row[1] != 0,
            encoded: self.required(2)?,
            issuer: self.optional(4)?,
            serial: self.optional(6)?,
            subject_key_id: self.optional(8)?,
            digest_algorithm: self.algorithm(10)?,
            signature_algorithm: self.algorithm(14)?,
            signed_attributes: self.optional(18)?,
            unsigned_attributes: self.optional(20)?,
            signature: self.required(22)?,
        })
    }
}

impl Encoding {
    /// Parse one complete ContentInfo and keep its original encodings.
    pub fn read_signed_data<'a>(
        self,
        input: &'a [u8],
        limits: &mut ParseLimits,
    ) -> Result<SignedData<'a>, Error> {
        abi()?;
        let mut row = [0; ffi::TC_FFI_CMS_SIGNED_DATA_ENTRIES as usize];
        // SAFETY: The input is immutable and the two writable regions are disjoint.
        check(unsafe {
            ffi::TC_FFI_cms_signed_data_read(
                span(input),
                self as u32,
                limits.native(),
                &mut limits.work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        self.decode_signed_data(input, &row)
    }

    fn decode_signed_data<'a>(
        self,
        input: &'a [u8],
        row: &[usize],
    ) -> Result<SignedData<'a>, Error> {
        let fields = Layout { input, row };
        Ok(SignedData {
            encoding: self,
            version: u32::try_from(row[0]).map_err(|_| BAD_LAYOUT)?,
            digest_algorithms: fields.required(2)?,
            content_type: fields.required(4)?,
            content: fields.optional(6)?,
            certificates: fields.optional(8)?,
            revocations: fields.optional(10)?,
            signers: fields.required(12)?,
        })
    }

    /// Parse one complete SignerInfo.
    pub fn read_signer_info<'a>(
        self,
        input: &'a [u8],
        limits: &mut ParseLimits,
    ) -> Result<SignerInfo<'a>, Error> {
        abi()?;
        let mut row = [0; WIDTH];
        // SAFETY: All pointers remain valid for this call. Only offsets survive it.
        check(unsafe {
            ffi::TC_FFI_cms_signer_info_read(
                span(input),
                self as u32,
                limits.native(),
                &mut limits.work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        Layout { input, row: &row }.signer()
    }

    /// Parse the entire SET once. A short slot slice returns LIMIT.
    /// Each iterator item checks its offsets before borrowing the input.
    pub fn read_signers<'a: 's, 's>(
        self,
        input: &'a [u8],
        limits: &mut ParseLimits,
        slots: &'s mut [SignerSlot],
    ) -> Result<impl ExactSizeIterator<Item = Result<SignerInfo<'a>, Error>> + 's, Error> {
        abi()?;
        let mut count = 0;
        // SAFETY: SignerSlot is transparent over a contiguous array of WIDTH size_t entries.
        check(unsafe {
            ffi::TC_FFI_cms_signers_read(
                span(input),
                self as u32,
                limits.native(),
                &mut limits.work,
                slots.as_mut_ptr().cast(),
                slots.len() * WIDTH,
                &mut count,
            )
        })?;
        Ok(slots
            .get(..count)
            .ok_or(BAD_LAYOUT)?
            .iter()
            .map(move |slot| {
                Layout {
                    input,
                    row: &slot.0,
                }
                .signer()
            }))
    }
}

/// Hashes permitted for CMS content by the installed ABI. It is narrower than
/// [hashing::Algorithm](super::hashing::Algorithm), which also offers MD5 for
/// file checksums.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DigestAlgorithm {
    /// SHA-1 for legacy profiles.
    Sha1 = ffi::TC_FFI_SHA1,
    /// SHA-224 with a 28-byte digest.
    Sha224 = ffi::TC_FFI_SHA224,
    /// SHA-256 with a 32-byte digest.
    Sha256 = ffi::TC_FFI_SHA256,
    /// SHA-384 with a 48-byte digest.
    Sha384 = ffi::TC_FFI_SHA384,
    /// SHA-512 with a 64-byte digest.
    Sha512 = ffi::TC_FFI_SHA512,
}

impl DigestAlgorithm {
    fn from_native(id: u32) -> Result<Self, Error> {
        match id {
            ffi::TC_FFI_SHA1 => Ok(Self::Sha1),
            ffi::TC_FFI_SHA224 => Ok(Self::Sha224),
            ffi::TC_FFI_SHA256 => Ok(Self::Sha256),
            ffi::TC_FFI_SHA384 => Ok(Self::Sha384),
            ffi::TC_FFI_SHA512 => Ok(Self::Sha512),
            _ => Err(BAD_LAYOUT),
        }
    }
}

impl From<DigestAlgorithm> for super::hashing::Algorithm {
    fn from(algorithm: DigestAlgorithm) -> Self {
        match algorithm {
            DigestAlgorithm::Sha1 => Self::Sha1,
            DigestAlgorithm::Sha224 => Self::Sha224,
            DigestAlgorithm::Sha256 => Self::Sha256,
            DigestAlgorithm::Sha384 => Self::Sha384,
            DigestAlgorithm::Sha512 => Self::Sha512,
        }
    }
}

/// Attribute encoding is independent of the ContentInfo envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AttributeEncoding {
    /// Require canonical DER encoding.
    Der = ffi::TC_FFI_CMS_ATTRIBUTES_DER,
    /// Preserve definite lengths and the original order of SET members.
    BerDefiniteOrder = ffi::TC_FFI_CMS_ATTRIBUTES_BER_DEFINITE_ORDER,
}

/// Identifiers to interpret when reading signed attributes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AttributeOids {
    /// Recognize CMS attribute identifiers.
    Cms = ffi::TC_FFI_CMS_OIDS_CMS,
    /// Federal Personal Identity Verification (PIV) profile.
    Piv = ffi::TC_FFI_CMS_OIDS_PIV,
    /// Accept the permitted PIV and TWIC attribute identifier pairs.
    PivTwic = ffi::TC_FFI_CMS_OIDS_PIV_TWIC,
}

/// Skipped attributes stay covered by the signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum OtherAttributes {
    /// Skip only cmsAlgorithmProtection, signingCertificate and signingCertificateV2.
    SkipListed = ffi::TC_FFI_CMS_OTHER_SKIP_LISTED,
    /// Reject unrecognized attributes.
    Reject = ffi::TC_FFI_CMS_OTHER_REJECT,
    /// Skip attributes outside the recognized set.
    SkipAll = ffi::TC_FFI_CMS_OTHER_SKIP_ALL,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Encoding and identifier rules for processing signed attributes.
pub struct AttributePolicy {
    /// Framing rules applied while decoding the signed data.
    pub encoding: AttributeEncoding,
    /// Attribute identifier profile used to recognize signed fields.
    pub oids: AttributeOids,
    /// Treatment of attributes outside the selected profile.
    pub other_attributes: OtherAttributes,
}

/// UTC time asserted by the signer. Establish trusted time separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SigningTime {
    /// Calendar year.
    pub year: u16,
    /// Month number, starting with January as 1.
    pub month: u8,
    /// Day of the month, starting at 1.
    pub day: u8,
    /// Hour on the 24-hour clock.
    pub hour: u8,
    /// Minutes past the hour.
    pub minute: u8,
    /// Seconds past the minute.
    pub second: u8,
}

/// Original PIV or TWIC OID contents and encoded OCTET STRING.
#[derive(Debug, Eq, PartialEq)]
pub struct FascnAttribute<'a> {
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Octet string contents, excluding the tag and length.
    pub octets: &'a [u8],
}

/// Parsed fields borrow the complete implicit `[0]` signedAttrs encoding.
#[derive(Debug, Eq, PartialEq)]
pub struct SignedAttributes<'a> {
    /// OID contents without the tag and length.
    pub content_type: &'a [u8],
    /// Digest asserted in the signed attributes.
    pub message_digest: &'a [u8],
    /// Time claimed by the signer, if included.
    pub signing_time: Option<SigningTime>,
    /// Feed the SET OF tag, then the original length and contents to the verifier.
    pub signature_input: [&'a [u8]; 2],
    /// Optional S/MIME capabilities advertised by the signer.
    pub smime_capabilities: Option<&'a [u8]>,
    /// Encoded signer name attribute, if present.
    pub signer_name: Option<&'a [u8]>,
    /// Federal Agency Smart Credential Number.
    pub fascn: Option<FascnAttribute<'a>>,
    /// UUID value carried by the entryUUID attribute.
    pub entry_uuid_octets: Option<&'a [u8]>,
    /// Encoded SigningCertificate value (RFC 2634). Verification compares it.
    pub signing_certificate: Option<&'a [u8]>,
    /// Encoded SigningCertificateV2 value (RFC 5035). Verification compares it.
    pub signing_certificate_v2: Option<&'a [u8]>,
    /// Encoded CMSAlgorithmProtection value (RFC 6211).
    pub algorithm_protection: Option<&'a [u8]>,
}

impl SignedData<'_> {
    /// Check a signer's digest identifier and parameters against digestAlgorithms
    /// (RFC 5652 section 5.1) under the framing that read this object. Hashing
    /// separately checks provider availability.
    pub fn check_digest_algorithm(
        &self,
        algorithm: &Algorithm<'_>,
        limits: &mut ParseLimits,
    ) -> Result<DigestAlgorithm, Error> {
        abi()?;
        let mut id = 0;
        // SAFETY: Inputs stay borrowed and both writable regions are separate.
        check(unsafe {
            ffi::TC_FFI_cms_digest_algorithms_check_envelope(
                span(self.digest_algorithms),
                self.encoding as u32,
                span(algorithm.oid),
                parameters(algorithm),
                limits.native(),
                &mut limits.work,
                &mut id,
            )
        })?;
        DigestAlgorithm::from_native(id)
    }
}

/// Check a digest identifier and parameters against a complete digestAlgorithms
/// SET held on its own, in any framing the build reads, BER included. For a set
/// read into [SignedData], call [SignedData::check_digest_algorithm].
pub fn check_digest_algorithm_set(
    digest_algorithms: &[u8],
    algorithm: &Algorithm<'_>,
    limits: &mut ParseLimits,
) -> Result<DigestAlgorithm, Error> {
    abi()?;
    let mut id = 0;
    // SAFETY: Inputs stay borrowed and both writable regions are separate.
    check(unsafe {
        ffi::TC_FFI_cms_digest_algorithms_check(
            span(digest_algorithms),
            span(algorithm.oid),
            parameters(algorithm),
            limits.native(),
            &mut limits.work,
            &mut id,
        )
    })?;
    DigestAlgorithm::from_native(id)
}

fn parameters(algorithm: &Algorithm<'_>) -> ffi::TC_FFI_bytes {
    algorithm.parameters.map(span).unwrap_or(ffi::TC_FFI_bytes {
        data: core::ptr::null(),
        length: 0,
    })
}

/// Read a complete signedAttrs field. Authenticate the signature and signer separately.
pub fn read_signed_attributes<'a>(
    encoded: &'a [u8],
    policy: AttributePolicy,
    limits: &mut ParseLimits,
) -> Result<SignedAttributes<'a>, Error> {
    abi()?;
    let mut row = [0; ffi::TC_FFI_CMS_ATTRIBUTE_ENTRIES as usize];
    // SAFETY: The native reader returns offsets into the unchanged input.
    check(unsafe {
        ffi::TC_FFI_cms_signed_attributes_read(
            span(encoded),
            policy.encoding as u32,
            policy.oids as u32,
            policy.other_attributes as u32,
            limits.native(),
            &mut limits.work,
            row.as_mut_ptr(),
            row.len(),
        )
    })?;
    decode_attributes(encoded, &row)
}

fn decode_attributes<'a>(encoded: &'a [u8], row: &[usize]) -> Result<SignedAttributes<'a>, Error> {
    let fields = Layout {
        input: encoded,
        row,
    };
    let signing_time = match row[0] {
        0 => None,
        1 => Some(SigningTime {
            year: row[1].try_into().map_err(|_| BAD_LAYOUT)?,
            month: row[2].try_into().map_err(|_| BAD_LAYOUT)?,
            day: row[3].try_into().map_err(|_| BAD_LAYOUT)?,
            hour: row[4].try_into().map_err(|_| BAD_LAYOUT)?,
            minute: row[5].try_into().map_err(|_| BAD_LAYOUT)?,
            second: row[6].try_into().map_err(|_| BAD_LAYOUT)?,
        }),
        _ => return Err(BAD_LAYOUT),
    };
    // RFC 5652 section 5.4 replaces only the implicit tag.
    if row[7] != 0x31 || row[12] != 1 || row[13].checked_add(1) != Some(encoded.len()) {
        return Err(BAD_LAYOUT);
    }
    let fascn = match (fields.optional(18)?, fields.optional(20)?) {
        (None, None) => None,
        (Some(oid), Some(octets)) => Some(FascnAttribute { oid, octets }),
        _ => return Err(BAD_LAYOUT),
    };
    Ok(SignedAttributes {
        content_type: fields.required(8)?,
        message_digest: fields.required(10)?,
        signature_input: [b"\x31", fields.required(12)?],
        signing_time,
        smime_capabilities: fields.optional(14)?,
        signer_name: fields.optional(16)?,
        fascn,
        entry_uuid_octets: fields.optional(22)?,
        signing_certificate: fields.optional(24)?,
        signing_certificate_v2: fields.optional(26)?,
        algorithm_protection: fields.optional(28)?,
    })
}

/// Hash the value bytes of a complete OCTET STRING, excluding BER framing.
/// Return the written prefix. Errors leave the output unchanged.
pub fn content_digest<'out>(
    encoded: &[u8],
    algorithm: DigestAlgorithm,
    limits: &mut ParseLimits,
    output: &'out mut [u8],
) -> Result<&'out [u8], Error> {
    abi()?;
    let mut written = 0;
    // SAFETY: The caller lends exclusive output storage for this synchronous call.
    check(unsafe {
        ffi::TC_FFI_cms_content_digest(
            span(encoded),
            algorithm as u32,
            limits.native(),
            &mut limits.work,
            buffer(output),
            &mut written,
        )
    })?;
    output.get(..written).ok_or(BAD_LAYOUT)
}

impl SignedAttributes<'_> {
    /// Compare the expected content type OID contents and full digest.
    /// A mismatch returns [`Verdict::Fail`]. A wrong digest length is an argument error.
    pub fn check_content_digest(
        &self,
        expected_type: &[u8],
        algorithm: DigestAlgorithm,
        digest: &[u8],
        work: &mut usize,
    ) -> Result<Verdict, Error> {
        abi()?;
        let mut matched = 0;
        // SAFETY: All borrowed slices stay valid and the scalar outputs are disjoint.
        check(unsafe {
            ffi::TC_FFI_cms_content_digest_check(
                span(self.content_type),
                span(self.message_digest),
                span(expected_type),
                algorithm as u32,
                span(digest),
                work,
                &mut matched,
            )
        })?;
        verdict(matched as usize)
    }
}

/// Signed object profile selected by the application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PivCmsKind {
    /// Cardholder Unique Identifier object.
    Chuid = ffi::constants::PIV_CMS_CHUID as u32,
    /// Biometric data and its accompanying signature.
    Biometric = ffi::constants::PIV_CMS_BIOMETRIC as u32,
    /// Legacy biometric signature profile from FIPS 201-1.
    BiometricFips201_1 = ffi::constants::PIV_CMS_BIOMETRIC_FIPS201_1 as u32,
    /// Security Object carrying the signed data group hashes.
    Security = ffi::constants::PIV_CMS_SECURITY as u32,
}

/// A single-signer CMS object. Validate the content, signature and trust separately.
pub struct PivCms<'a> {
    /// Parsed CMS SignedData containing this object.
    pub envelope: SignedData<'a>,
    /// Requested signer selection mode.
    pub signer: SignerInfo<'a>,
    /// Parsed signed attributes for the selected signer.
    pub attributes: SignedAttributes<'a>,
    /// Certificate bytes borrowed from the decoded object.
    pub certificate: Option<&'a [u8]>,
    /// None when no FASC-N and GUID were supplied.
    pub identifiers_match: Option<bool>,
}

impl Encoding {
    /// Parse a PIV or TWIC envelope, optionally comparing the signed identifier
    /// attributes against the supplied CHUID's FASC-N and GUID.
    pub fn read_piv<'a>(
        self,
        input: &'a [u8],
        kind: PivCmsKind,
        policy: AttributePolicy,
        identifiers: Option<(&[u8; 25], &[u8; 16])>,
        limits: &mut ParseLimits,
    ) -> Result<PivCms<'a>, Error> {
        abi()?;
        let (fascn, guid): (&[u8], &[u8]) = match identifiers {
            Some((fascn, guid)) => (fascn, guid),
            None => (&[], &[]),
        };
        let mut row = [0; ffi::TC_FFI_PIV_CMS_ENTRIES as usize];
        // SAFETY: Inputs outlive the call and both output buffers are exclusive.
        check(unsafe {
            ffi::TC_FFI_piv_cms_read(
                span(input),
                kind as u32,
                self as u32,
                policy.encoding as u32,
                policy.oids as u32,
                policy.other_attributes as u32,
                span(fascn),
                span(guid),
                limits.native(),
                &mut limits.work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        let (data, tail) = row.split_at(ffi::TC_FFI_CMS_SIGNED_DATA_ENTRIES as usize);
        let (info, tail) = tail.split_at(WIDTH);
        let (attrs, tail) = tail.split_at(ffi::TC_FFI_CMS_ATTRIBUTE_ENTRIES as usize);
        let signer = Layout { input, row: info }.signer()?;
        let attributes = decode_attributes(signer.signed_attributes.ok_or(BAD_LAYOUT)?, attrs)?;
        let identifiers_match = match tail[2] {
            usize::MAX if identifiers.is_none() => None,
            0 | 1 if identifiers.is_some() => Some(tail[2] == 1),
            _ => return Err(BAD_LAYOUT),
        };
        Ok(PivCms {
            envelope: self.decode_signed_data(input, data)?,
            signer,
            attributes,
            certificate: Layout { input, row: tail }.optional(0)?,
            identifiers_match,
        })
    }
}
