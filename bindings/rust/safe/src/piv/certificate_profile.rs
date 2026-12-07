// SPDX-License-Identifier: GPL-2.0-or-later
//! Card certificate identifiers and key-purpose requirements.

use crate::{
    optional_borrowed_span, span, status,
    tlv::Limits,
    x509::{CertificateWorkspace, UtcTime},
    Error,
};
use core::{mem::MaybeUninit, ptr};
use tiny_crypto_c_sys as sys;

/// CertiPath `id-civContentSigning` OID contents for use as an initial policy.
///
/// Supplying this policy for CIV validation requires the signer and its path
/// to assert it explicitly.
pub fn civ_content_signing_policy_oid() -> &'static [u8] {
    let oid = unsafe { sys::TC_PIV_civ_content_signing_policy() };
    // The native accessor returns a non-null, immutable span with static lifetime.
    unsafe { core::slice::from_raw_parts(oid.data, oid.length) }
}

/// Credential rules for the certificate. Select the profile you expect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Piv,
    PivI,
    Civ,
    #[cfg(tc_capability = "twic-certificate-profile")]
    TwicLegacy,
    #[cfg(tc_capability = "twic-certificate-profile")]
    TwicNexgen,
}

impl Profile {
    pub(super) fn native(self) -> sys::TC_PIV_card_profile {
        match self {
            Self::Piv => sys::TC_PIV_card_profile_TC_PIV_CARD,
            Self::PivI => sys::TC_PIV_card_profile_TC_PIVI_CARD,
            Self::Civ => sys::TC_PIV_card_profile_TC_CIV_CARD,
            #[cfg(tc_capability = "twic-certificate-profile")]
            Self::TwicLegacy => sys::TC_PIV_card_profile_TC_TWIC_LEGACY_CARD,
            #[cfg(tc_capability = "twic-certificate-profile")]
            Self::TwicNexgen => sys::TC_PIV_card_profile_TC_TWIC_NEXGEN_CARD,
        }
    }
    #[cfg(tc_capability = "piv-chuid-authenticate")]
    pub(super) fn is_twic(self) -> bool {
        match self {
            Self::Piv | Self::PivI | Self::Civ => false,
            #[cfg(tc_capability = "twic-certificate-profile")]
            Self::TwicLegacy | Self::TwicNexgen => true,
        }
    }
}

/// Which authentication key the certificate describes.
#[derive(Clone, Copy)]
pub enum Usage<'a> {
    /// Card Authentication, slot 9E.
    CardAuthentication,
    /// PIV Authentication, slot 9A in the PIV application.
    PivAuthentication {
        /// Card GUID from the authenticated CHUID.
        card_guid: &'a [u8; 16],
    },
}

/// Borrowed fields of the certificate's subjectAltName.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identifiers<'a> {
    pub fascn: Option<&'a [u8]>,
    /// Encoded FASC-N OID contents, including the namespace actually used.
    pub fascn_oid: Option<&'a [u8]>,
    pub card_uuid_urn: Option<&'a [u8]>,
    pub cardholder_uuid_urn: Option<&'a [u8]>,
}

/// A certificate that matches the selected identifier and key-purpose rules.
#[derive(Debug)]
pub struct Identity<'a> {
    certificate: &'a [u8],
    profile: Profile,
    not_after: UtcTime,
    identifiers: Identifiers<'a>,
    extended_key_usage: Option<&'a [u8]>,
    required_key_usage: u16,
}

impl<'a> Identity<'a> {
    /// Original certificate DER. Use these bytes for path validation.
    pub const fn certificate_der(&self) -> &'a [u8] {
        self.certificate
    }

    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// The expiration encoded in the certificate.
    pub const fn not_after(&self) -> UtcTime {
        self.not_after
    }

    pub const fn identifiers(&self) -> Identifiers<'a> {
        self.identifiers
    }

    /// Required KeyUsage mask in the native X.509 numbering.
    pub const fn required_key_usage(&self) -> u16 {
        self.required_key_usage
    }

    /// Exact card-authentication EKU contents for 9E. Use them as the
    /// required path purpose and inhibit anyExtendedKeyUsage.
    pub const fn extended_key_usage(&self) -> Option<&'a [u8]> {
        self.extended_key_usage
    }
}

/// Read identifiers and check the certificate's key purpose for its slot.
///
/// Both slots require digitalSignature. 9E requires one recognized
/// card-authentication EKU. For 9A, the path policy requires no specific
/// EKU. TWIC profiles use their reader's SAN rules for the PIV application
/// as well as the TWIC application where applicable. The reader accepts
/// an absent TWIC Card UUID and validates any UUID that is present.
///
/// The result borrows the original DER and survives workspace reuse.
/// Validate the signature, trust path, validity, and revocation separately.
/// Use a fresh challenge if the operation requires proof of possession.
pub fn read<'der, const DEPTH: usize, const OIDS: usize>(
    certificate: &'der [u8],
    profile: Profile,
    usage: Usage<'_>,
    limits: Limits,
    workspace: &mut CertificateWorkspace<DEPTH, OIDS>,
    work: &mut usize,
) -> Result<Identity<'der>, Error> {
    let (key_reference, card_guid) = match usage {
        Usage::CardAuthentication => (
            0x9e,
            sys::TC_bytes {
                data: ptr::null(),
                length: 0,
            },
        ),
        Usage::PivAuthentication { card_guid } => (0x9a, span(card_guid)),
    };
    let request = sys::TC_PIV_certificate_identity_request {
        certificate: span(certificate),
        card_guid,
        profile: profile.native(),
        key_reference,
    };
    let mut native = MaybeUninit::uninit();
    status(unsafe {
        sys::TC_PIV_certificate_identity_read(
            &request,
            &limits.into(),
            &workspace.native(),
            work,
            native.as_mut_ptr(),
        )
    })?;
    // Success initializes the record. All returned spans are checked before
    // borrowing them from the original certificate.
    let native = unsafe { native.assume_init() };
    Ok(Identity {
        certificate,
        profile,
        not_after: UtcTime::from_native_ref(&native.not_after)?,
        identifiers: Identifiers {
            fascn: optional_borrowed_span(certificate, native.identifiers.fascn)?,
            fascn_oid: optional_borrowed_span(certificate, native.identifiers.fascn_oid)?,
            card_uuid_urn: optional_borrowed_span(certificate, native.identifiers.uuid_urn)?,
            cardholder_uuid_urn: optional_borrowed_span(
                certificate,
                native.identifiers.cardholder_uuid_urn,
            )?,
        },
        extended_key_usage: optional_borrowed_span(certificate, native.extended_key_usage)?,
        required_key_usage: native.required_key_usage,
    })
}
