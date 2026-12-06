// SPDX-License-Identifier: GPL-2.0-or-later
use super::read_policy;
use crate::optional_borrowed_span as optional_span;
use crate::tlv::{Frames, Limits};
use crate::x509::UtcTime;
use crate::{borrowed_span, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Framing and ordering rules for the signedAttrs field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributeEncoding {
    /// RFC 5652 framing with DER SET OF ordering.
    #[cfg(tc_capability = "cms-attributes-der")]
    Der,
    /// Preserve the signer's original BER order. Every length must be definite.
    #[cfg(tc_capability = "cms-attributes-ber-definite")]
    BerDefiniteOrder,
}

/// Identifier sets interpreted by the signed-attribute reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributeOids {
    Cms,
    /// CMS and PIV identifiers. The TWIC FASC-N alias is rejected.
    Piv,
    /// CMS and PIV identifiers plus the TWIC FASC-N alias.
    PivTwic,
}

/// Handling of attributes outside the interpreted identifier set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OtherAttributes {
    Reject,
    /// Skip cmsAlgorithmProtection, signingCertificate and signingCertificateV2
    /// when each has a single SEQUENCE value.
    SkipListed,
    /// Also skip unknown types with nonempty value sets. Repeated types and
    /// unsupported card aliases still fail.
    SkipAll,
}

/// Explicit signed-attribute compatibility policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttributePolicy {
    pub encoding: AttributeEncoding,
    pub oids: AttributeOids,
    pub other_attributes: OtherAttributes,
}

impl AttributePolicy {
    /// Use CMS identifiers and allow skipping the listed standard attributes.
    pub const fn new(encoding: AttributeEncoding) -> Self {
        Self {
            encoding,
            oids: AttributeOids::Cms,
            other_attributes: OtherAttributes::SkipListed,
        }
    }

    fn native(self) -> sys::TC_CMS_verification_policy {
        let mut policy = read_policy(sys::TC_CMS_envelope_encoding_TC_CMS_ENVELOPE_DER);
        policy.attributes = match self.encoding {
            #[cfg(tc_capability = "cms-attributes-der")]
            AttributeEncoding::Der => sys::TC_CMS_attribute_encoding_TC_CMS_ATTRIBUTES_DER,
            #[cfg(tc_capability = "cms-attributes-ber-definite")]
            AttributeEncoding::BerDefiniteOrder => {
                sys::TC_CMS_attribute_encoding_TC_CMS_ATTRIBUTES_BER_DEFINITE_ORDER
            }
        };
        policy.attribute_oids = match self.oids {
            AttributeOids::Cms => sys::TC_CMS_attribute_oids_TC_CMS_ATTRIBUTE_OIDS_CMS,
            AttributeOids::Piv => sys::TC_CMS_attribute_oids_TC_CMS_ATTRIBUTE_OIDS_PIV,
            AttributeOids::PivTwic => sys::TC_CMS_attribute_oids_TC_CMS_ATTRIBUTE_OIDS_PIV_TWIC,
        };
        policy.other_attributes = match self.other_attributes {
            OtherAttributes::Reject => sys::TC_CMS_other_attributes_TC_CMS_OTHER_ATTRIBUTES_REJECT,
            OtherAttributes::SkipListed => {
                sys::TC_CMS_other_attributes_TC_CMS_OTHER_ATTRIBUTES_SKIP_LISTED
            }
            OtherAttributes::SkipAll => {
                sys::TC_CMS_other_attributes_TC_CMS_OTHER_ATTRIBUTES_SKIP_ALL
            }
        };
        policy
    }
}

/// A FASC-N attribute in its original PIV or TWIC encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FascnAttribute<'input> {
    /// Contents of the attribute type's OBJECT IDENTIFIER.
    pub oid: &'input [u8],
    /// Encoded OCTET STRING, including any BER chunk headers.
    pub octets: &'input [u8],
}

/// Checked signed-attribute fields that borrow from the original input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedAttributes<'input> {
    /// Contents of the signed contentType OBJECT IDENTIFIER.
    pub content_type_oid: &'input [u8],
    /// Contents of the signed messageDigest OCTET STRING.
    pub message_digest: &'input [u8],
    /// Time asserted by the signer.
    pub signing_time: Option<UtcTime>,
    /// Encoded SMIMECapabilities SEQUENCE.
    pub smime_capabilities: Option<&'input [u8]>,
    /// Encoded Name from the pivSigner-DN attribute.
    pub signer_name: Option<&'input [u8]>,
    pub fascn: Option<FascnAttribute<'input>>,
    /// Encoded entryUUID OCTET STRING, including any BER chunks.
    pub entry_uuid_octets: Option<&'input [u8]>,
    /// Signature input in order: a universal SET OF tag and the original
    /// length and contents. Feed both slices to the verifier without re-encoding.
    pub signature_input: [&'input [u8]; 2],
}

/// Check and interpret one complete implicit `[0]` signedAttrs field.
///
/// Select `cms-attributes-der` or `cms-attributes-ber-definite`. Both require
/// exactly one content type and message digest. Malformed, repeated, or
/// disordered DER attributes return `Error::Invalid`. Disallowed attributes
/// return `Error::Unsupported`. Exhausted frames, limits or work return
/// `Error::Limit`. Frames and work may change on failure.
///
/// To authenticate the message, compare the type and digest against the
/// content, verify the signature input, and establish signer trust.
pub fn read_signed_attributes<'input, const DEPTH: usize>(
    encoded: &'input [u8],
    policy: AttributePolicy,
    limits: Limits,
    frames: &mut Frames<DEPTH>,
    work: &mut usize,
) -> Result<SignedAttributes<'input>, Error> {
    let mut output = MaybeUninit::uninit();
    // Scratch and output are exclusive, and input stays borrowed through conversion.
    status(unsafe {
        sys::TC_CMS_signed_attributes_read(
            span(encoded),
            &policy.native(),
            &limits.into(),
            frames.native(),
            work,
            output.as_mut_ptr(),
        )
    })?;
    let raw = unsafe { output.assume_init() };
    let fascn = if let Some(octets) = optional_span(encoded, raw.fascn_octets)? {
        Some(FascnAttribute {
            oid: borrowed_span(encoded, raw.fascn_oid)?,
            octets,
        })
    } else {
        None
    };
    let [_, signed_tail] = raw.signature_input;
    Ok(SignedAttributes {
        content_type_oid: borrowed_span(encoded, raw.content_type)?,
        message_digest: borrowed_span(encoded, raw.message_digest)?,
        signing_time: if raw.has_signing_time != 0 {
            Some(UtcTime::from_native(raw.signing_time)?)
        } else {
            None
        },
        smime_capabilities: optional_span(encoded, raw.smime_capabilities)?,
        signer_name: optional_span(encoded, raw.signer_name)?,
        fascn,
        entry_uuid_octets: optional_span(encoded, raw.entry_uuid_octets)?,
        signature_input: [b"\x31", borrowed_span(encoded, signed_tail)?],
    })
}
