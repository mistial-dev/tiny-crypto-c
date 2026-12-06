// SPDX-License-Identifier: GPL-2.0-or-later

use super::{read_status, ContainerEncoding};
use crate::{borrowed_span, span, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

/// Structure rules for the application that supplied a cardholder unique identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
    #[cfg(tc_capability = "twic-object-chuid-unsigned")]
    TwicUnsigned,
}

impl ChuidProfile {
    const fn native(self) -> ffi::TC_PIV_CHUID_profile {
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

/// Fields of a cardholder unique identifier borrowed from its original encoding.
///
/// Authenticate the CMS object and signed content before using the fields as
/// credential evidence.
#[derive(Clone, Copy, Eq, PartialEq)]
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

impl<'a> Chuid<'a> {
    /// Read the CHUID with the rules for the application that returned it.
    pub fn read(
        input: &'a [u8],
        encoding: ContainerEncoding,
        profile: ChuidProfile,
    ) -> Result<Self, Error> {
        let encoding = match encoding {
            ContainerEncoding::Contents => ffi::TC_PIV_CHUID_encoding_TC_PIV_CHUID_CONTENTS,
            ContainerEncoding::Container => ffi::TC_PIV_CHUID_encoding_TC_PIV_CHUID_CONTAINER,
        };
        let mut output = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and output is a separate writable value.
        read_status(unsafe {
            ffi::TC_PIV_CHUID_read(span(input), encoding, profile.native(), output.as_mut_ptr())
        })?;
        // SAFETY: the reader initializes the output when it returns OK.
        let raw = unsafe { output.assume_init() };
        let expiration = borrowed_span(input, raw.expiration)?;
        let expiration = core::str::from_utf8(expiration).map_err(|_| Error::NativeFailure)?;
        #[cfg(tc_piv_chuid_signature)]
        let signature = match optional_span(input, raw.signature)? {
            None => None,
            Some(cms) => {
                let [first, last] = raw.signed_content;
                Some(ChuidSignature {
                    cms,
                    signed_content: [borrowed_span(input, first)?, borrowed_span(input, last)?],
                })
            }
        };
        Ok(Self {
            fascn: fixed_span(borrowed_span(input, raw.fascn)?)?,
            card_uuid: fixed_span(borrowed_span(input, raw.card_uuid)?)?,
            cardholder_uuid: optional_span(input, raw.cardholder_uuid)?
                .map(fixed_span)
                .transpose()?,
            expiration,
            #[cfg(tc_capability = "piv-object-chuid-legacy")]
            authentication_key_map: optional_span(input, raw.authentication_key_map)?,
            #[cfg(tc_piv_chuid_signature)]
            signature,
        })
    }
}

fn optional_span(input: &[u8], bytes: ffi::TC_bytes) -> Result<Option<&[u8]>, Error> {
    if bytes.data.is_null() && bytes.length == 0 {
        return Ok(None);
    }
    borrowed_span(input, bytes).map(Some)
}

fn fixed_span<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::NativeFailure)
}
