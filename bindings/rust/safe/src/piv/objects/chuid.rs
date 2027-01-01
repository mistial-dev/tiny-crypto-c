// SPDX-License-Identifier: GPL-2.0-or-later

use super::{read_status, ContainerEncoding};
use crate::{borrowed_span, optional_borrowed_span, span, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

/// Application from which the cardholder identifier was read.
#[cfg(all(tc_piv_card_report, tc_piv_certificate_identity))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChuidApplication {
    /// Federal Personal Identity Verification (PIV) profile.
    Piv,
    /// Transportation Worker Identification Credential profile.
    Twic,
}

/// Structure rules for the application that supplied a cardholder unique identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ChuidProfile {
    /// SP 800-73-5 PIV application. Checks the card and cardholder UUID formats.
    #[cfg(tc_capability = "piv-object-chuid")]
    Piv,
    /// SP 800-73-4 PIV application, including the PIV application on TWIC cards.
    #[cfg(tc_capability = "piv-object-chuid-legacy")]
    PivSp80073_4,
    /// Signed CHUID from the TWIC application on a Legacy or NEXGEN card.
    #[cfg(tc_capability = "twic-object-chuid-signed")]
    TwicSigned,
    /// Unsigned CHUID from the TWIC application on a Legacy or NEXGEN card.
    ///
    /// Footgun (`footgun-unsigned-chuid`): an unsigned CHUID is unauthenticated data.
    /// See docs/footguns-rust.md.
    #[cfg(tc_capability = "twic-object-chuid-unsigned")]
    TwicUnsigned,
}

impl ChuidProfile {
    /// Select rules for a card and its application under the native card-check policy.
    /// Pass PIV or SP 800-73-4 rules for ordinary PIV credentials. A TWIC credential
    /// selects the appropriate signed profile for each application.
    #[cfg(all(tc_piv_card_report, tc_piv_certificate_identity))]
    pub fn for_card(
        application: ChuidApplication,
        credential: crate::piv::certificate_profile::Profile,
        piv_rules: Self,
    ) -> Result<Self, Error> {
        let app = match application {
            ChuidApplication::Piv => ffi::TC_PIV_application_id_TC_PIV_APPLICATION_PIV,
            ChuidApplication::Twic => ffi::TC_PIV_application_id_TC_PIV_APPLICATION_TWIC,
        };
        let mut selected = 0;
        // SAFETY: the only pointer is an exclusive scalar output.
        crate::status(unsafe {
            ffi::TC_PIV_card_chuid_profile(
                app,
                credential.native(),
                piv_rules.native(),
                &mut selected,
            )
        })?;
        // A card may require a reader omitted from a narrow build.
        [
            #[cfg(tc_capability = "piv-object-chuid")]
            Self::Piv,
            #[cfg(tc_capability = "piv-object-chuid-legacy")]
            Self::PivSp80073_4,
            #[cfg(tc_capability = "twic-object-chuid-signed")]
            Self::TwicSigned,
            #[cfg(tc_capability = "twic-object-chuid-unsigned")]
            Self::TwicUnsigned,
        ]
        .into_iter()
        .find(|profile| profile.native() == selected)
        .ok_or(Error::Unsupported)
    }

    pub(in crate::piv) const fn native(self) -> ffi::TC_PIV_CHUID_profile {
        match self {
            #[cfg(tc_capability = "piv-object-chuid")]
            Self::Piv => ffi::TC_PIV_CHUID_profile_TC_CHUID_PROFILE_PIV,
            #[cfg(tc_capability = "piv-object-chuid-legacy")]
            Self::PivSp80073_4 => ffi::TC_PIV_CHUID_profile_TC_CHUID_PROFILE_PIV_SP800_73_4,
            #[cfg(tc_capability = "twic-object-chuid-signed")]
            Self::TwicSigned => ffi::TC_PIV_CHUID_profile_TC_CHUID_PROFILE_TWIC_SIGNED,
            #[cfg(tc_capability = "twic-object-chuid-unsigned")]
            Self::TwicUnsigned => ffi::TC_PIV_CHUID_profile_TC_CHUID_PROFILE_TWIC_UNSIGNED,
        }
    }
}

/// The CMS object and detached content of a signed CHUID.
#[cfg(tc_piv_chuid_signature)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ChuidSignature<'a> {
    /// The encoded CMS value of the `3E` field.
    pub cms: &'a [u8],
    /// Hash these original encoded segments in order. The final segment is the
    /// error-detection TLV, and a legacy Buffer Length TLV is excluded.
    pub signed_content: [&'a [u8]; 2],
}

#[cfg(tc_piv_chuid_signature)]
crate::opaque_debug!(['a] ChuidSignature<'a>, ChuidSignature);

/// Fields of a cardholder unique identifier borrowed from its original encoding.
///
/// Authenticate the CMS object and signed content before using the fields as
/// credential evidence.
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct Chuid<'a> {
    /// Encoded Federal Agency Smart Credential Number.
    pub fascn: &'a [u8; 25],
    /// Card GUID. The TWIC profiles accept the zero-filled Legacy TWIC GUID.
    pub card_uuid: &'a [u8; 16],
    /// Optional cardholder UUID.
    pub cardholder_uuid: Option<&'a [u8; 16]>,
    /// An expiration date in `YYYYMMDD` format.
    pub expiration: &'a str,
    /// Optional legacy Authentication Key Map value, covered by the signature.
    #[cfg(tc_capability = "piv-object-chuid-legacy")]
    pub authentication_key_map: Option<&'a [u8]>,
    /// Signature and exact detached content when reading a signed profile.
    #[cfg(tc_piv_chuid_signature)]
    pub signature: Option<ChuidSignature<'a>>,
}

crate::opaque_debug!(['a] Chuid<'a>, Chuid);

impl ContainerEncoding {
    pub(in crate::piv) const fn chuid_encoding(self) -> ffi::TC_PIV_CHUID_encoding {
        match self {
            ContainerEncoding::Contents => ffi::TC_PIV_CHUID_encoding_TC_PIV_CHUID_CONTENTS,
            ContainerEncoding::Container => ffi::TC_PIV_CHUID_encoding_TC_PIV_CHUID_CONTAINER,
        }
    }
}

impl<'a> Chuid<'a> {
    /// Read the CHUID with the rules for the application that returned it.
    pub fn read(
        input: &'a [u8],
        encoding: ContainerEncoding,
        profile: ChuidProfile,
    ) -> Result<Self, Error> {
        let encoding = encoding.chuid_encoding();
        let mut output = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and output is a separate writable value.
        read_status(unsafe {
            ffi::TC_PIV_CHUID_read(span(input), encoding, profile.native(), output.as_mut_ptr())
        })?;
        // SAFETY: the reader initializes the output when it returns OK.
        Self::from_native(input, unsafe { output.assume_init_ref() })
    }

    /// Read an unsigned TWIC CHUID whose bytes an accepted Security Object
    /// covers. [Chuid::read] offers that form only under its footgun.
    #[cfg(tc_twic_unsigned_chuid_validation)]
    pub(in crate::piv) fn read_bound_unsigned(
        input: &'a [u8],
        encoding: ContainerEncoding,
    ) -> Result<Self, Error> {
        extern "C" {
            // src/piv_chuid_bound_internal.h
            fn tc_piv_chuid_read_bound(
                encoded: ffi::TC_bytes,
                encoding: ffi::TC_PIV_CHUID_encoding,
                out: *mut ffi::TC_PIV_CHUID,
            ) -> ffi::TC_TLV_result;
        }
        let mut output = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and output is a separate writable value.
        read_status(unsafe {
            tc_piv_chuid_read_bound(span(input), encoding.chuid_encoding(), output.as_mut_ptr())
        })?;
        // SAFETY: the reader initializes the output when it returns OK.
        Self::from_native(input, unsafe { output.assume_init_ref() })
    }

    pub(in crate::piv) fn from_native(
        input: &'a [u8],
        raw: &ffi::TC_PIV_CHUID,
    ) -> Result<Self, Error> {
        let expiration = borrowed_span(input, crate::copy_span(&raw.expiration))?;
        let expiration = core::str::from_utf8(expiration).map_err(|_| Error::NativeFailure)?;
        #[cfg(tc_piv_chuid_signature)]
        let signature = match optional_borrowed_span(input, crate::copy_span(&raw.signature))? {
            None => None,
            Some(cms) => {
                let [first, last] = &raw.signed_content;
                Some(ChuidSignature {
                    cms,
                    signed_content: [
                        borrowed_span(input, crate::copy_span(first))?,
                        borrowed_span(input, crate::copy_span(last))?,
                    ],
                })
            }
        };
        Ok(Self {
            fascn: fixed_span(borrowed_span(input, crate::copy_span(&raw.fascn))?)?,
            card_uuid: fixed_span(borrowed_span(input, crate::copy_span(&raw.card_uuid))?)?,
            cardholder_uuid: optional_borrowed_span(input, crate::copy_span(&raw.cardholder_uuid))?
                .map(fixed_span)
                .transpose()?,
            expiration,
            #[cfg(tc_capability = "piv-object-chuid-legacy")]
            authentication_key_map: optional_borrowed_span(
                input,
                crate::copy_span(&raw.authentication_key_map),
            )?,
            #[cfg(tc_piv_chuid_signature)]
            signature,
        })
    }
}

fn fixed_span<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::NativeFailure)
}
