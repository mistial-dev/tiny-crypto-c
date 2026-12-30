// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(tc_piv_discovery)]
use super::read_status;
#[cfg(tc_piv_discovery_pin)]
use crate::piv::PinReference;
#[cfg(tc_piv_discovery)]
use crate::{borrowed_span, span, Error};
#[cfg(tc_piv_discovery)]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

/// Rules for locating an application AID and PIN usage policy.
#[cfg(tc_piv_discovery)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DiscoveryProfile {
    /// PIV application on a PIV card (SP 800-73-5 Part 1, Table 19).
    #[cfg(tc_capability = "piv-object-discovery")]
    Piv,
    /// PIV or TWIC application on a Legacy or NEXGEN TWIC card (TWIC Part 2 v5).
    #[cfg(tc_capability = "twic-object-discovery")]
    Twic,
}

/// The two encoded PIN policy bytes from a Discovery Object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinUsage {
    /// First PIN usage policy byte, as defined by the card profile.
    pub policy: u8,
    /// Second PIN usage policy byte.
    pub preference: u8,
}

#[cfg(tc_piv_discovery_pin)]
impl PinUsage {
    /// Choose the reference for a PIV application's VERIFY command.
    ///
    /// The Global PIN is used when it is both enabled and preferred. Other
    /// policies choose the application PIN. Use the policy from an authenticated
    /// Discovery Object for PIN decisions on a card.
    pub fn preferred_pin(self) -> PinReference {
        let raw = ffi::TC_PIV_discovery {
            aid: ffi::TC_bytes {
                data: core::ptr::null(),
                length: 0,
            },
            policy: self.policy,
            preference: self.preference,
            profile: 0,
            secured: 0,
        };
        // SAFETY: the classifier reads just the policy bytes of this live struct.
        match unsafe { ffi::TC_PIV_discovery_pin_reference(&raw) } {
            0 => PinReference::Global,
            _ => PinReference::Application,
        }
    }
}

/// Application identifier and policy from a Discovery Object.
#[cfg(tc_piv_discovery)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Discovery<'a> {
    /// The application AID, borrowed from its `4F` field.
    pub aid: &'a [u8; 11],
    /// The validated policy bytes from the `5F2F` field.
    pub pin_usage: PinUsage,
}

#[cfg(tc_piv_discovery)]
impl<'a> Discovery<'a> {
    /// Read the complete `7E` template under the selected card profile.
    pub fn read(input: &'a [u8], profile: DiscoveryProfile) -> Result<Self, Error> {
        let profile = match profile {
            #[cfg(tc_capability = "piv-object-discovery")]
            DiscoveryProfile::Piv => ffi::TC_PIV_discovery_profile_TC_PIV_DISCOVERY_PIV,
            #[cfg(tc_capability = "twic-object-discovery")]
            DiscoveryProfile::Twic => ffi::TC_PIV_discovery_profile_TC_PIV_DISCOVERY_TWIC,
        };
        let mut output = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and output is a separate writable value.
        read_status(unsafe {
            ffi::TC_PIV_discovery_read(span(input), profile, output.as_mut_ptr())
        })?;
        // SAFETY: the reader initializes the output when it returns OK.
        let raw = unsafe { output.assume_init() };
        let aid = borrowed_span(input, raw.aid)?
            .try_into()
            .map_err(|_| Error::NativeFailure)?;
        Ok(Self {
            aid,
            pin_usage: PinUsage {
                policy: raw.policy,
                preference: raw.preference,
            },
        })
    }
}
