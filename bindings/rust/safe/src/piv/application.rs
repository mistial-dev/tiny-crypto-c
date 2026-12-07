// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(tc_capability = "twic-application")]
use super::TwicCompatibility;
use super::{CardLimits, CardProfile};
use crate::{borrowed_span, Error};
#[cfg(any(tc_capability = "piv-application", tc_capability = "twic-application"))]
use crate::{span, status};
#[cfg(any(tc_capability = "piv-application", tc_capability = "twic-application"))]
use core::mem::MaybeUninit;
use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;

/// Application properties borrowed from a SELECT response's data field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Application<'a> {
    /// Application identifier returned in the SELECT response.
    pub aid: &'a [u8],
    /// Optional application label from the response.
    pub label: Option<&'a [u8]>,
    /// Optional URL advertised by the application.
    pub url: Option<&'a [u8]>,
    /// Contents of the algorithm list (AC).
    pub algorithms: Option<&'a [u8]>,
    /// Limits for complete encoded APDUs.
    pub limits: CardLimits,
    pub profile: CardProfile,
    /// Profile version bytes from the SELECT response.
    pub version: [u8; 2],
    /// Advertised secure messaging algorithm identifier.
    pub secure_messaging_suite: Option<u8>,
}

impl<'a> Application<'a> {
    pub(super) fn from_native(
        input: &'a [u8],
        result: sys::TC_PIV_application,
    ) -> Result<Self, Error> {
        let optional = |field: sys::TC_bytes| {
            if field.data.is_null() && field.length == 0 {
                Ok(None)
            } else {
                borrowed_span(input, field).map(Some)
            }
        };
        Ok(Self {
            aid: borrowed_span(input, result.aid)?,
            label: optional(result.label)?,
            url: optional(result.url)?,
            algorithms: optional(result.algorithms)?,
            limits: CardLimits {
                command_bytes: NonZeroUsize::new(result.max_command_bytes),
                response_bytes: NonZeroUsize::new(result.max_response_bytes),
            },
            profile: CardProfile::from_native(result.profile)?,
            version: result.version,
            secure_messaging_suite: (result.sm_suite != 0).then_some(result.sm_suite),
        })
    }
}

/// Read the data field of a successful PIV SELECT response.
#[cfg(tc_capability = "piv-application")]
pub fn read_piv_application(data: &[u8]) -> Result<Application<'_>, Error> {
    read(data, sys::TC_PIV_application_id_TC_PIV_APPLICATION_PIV, 0)
}

/// Read the data field of a successful TWIC SELECT response.
#[cfg(tc_capability = "twic-application")]
pub fn read_twic_application(
    data: &[u8],
    compatibility: TwicCompatibility,
) -> Result<Application<'_>, Error> {
    read(
        data,
        sys::TC_PIV_application_id_TC_PIV_APPLICATION_TWIC,
        compatibility.native(),
    )
}

#[cfg(any(tc_capability = "piv-application", tc_capability = "twic-application"))]
fn read(
    data: &[u8],
    expected: sys::TC_PIV_application_id,
    flags: core::ffi::c_uint,
) -> Result<Application<'_>, Error> {
    let mut native = MaybeUninit::uninit();
    status(unsafe {
        sys::TC_PIV_application_read(span(data), expected, flags, native.as_mut_ptr())
    })?;
    Application::from_native(data, unsafe { native.assume_init() })
}
