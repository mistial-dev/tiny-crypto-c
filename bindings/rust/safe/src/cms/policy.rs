// SPDX-License-Identifier: GPL-2.0-or-later
use super::read_policy;
use tiny_crypto_c_sys as sys;

/// Framing and ordering rules for the signedAttrs field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributeEncoding {
    /// RFC 5652 framing with DER SET OF ordering.
    #[cfg(any(tc_capability = "cms-attributes-der", tc_cms_verify))]
    Der,
    /// Preserve the signer's original BER order. Every length must be definite.
    #[cfg(any(
        tc_capability = "cms-attributes-ber-definite",
        tc_capability = "cms-verify-ber"
    ))]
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

    pub(super) fn native(
        self,
        envelope: sys::TC_CMS_envelope_encoding,
    ) -> sys::TC_CMS_verification_policy {
        let mut policy = read_policy(envelope);
        policy.attributes = match self.encoding {
            #[cfg(any(tc_capability = "cms-attributes-der", tc_cms_verify))]
            AttributeEncoding::Der => sys::TC_CMS_attribute_encoding_TC_CMS_ATTRIBUTES_DER,
            #[cfg(any(
                tc_capability = "cms-attributes-ber-definite",
                tc_capability = "cms-verify-ber"
            ))]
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
