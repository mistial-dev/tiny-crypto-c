// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(tc_piv_application, tc_piv_link, tc_capability = "apdu-channel"))]
use core::num::NonZeroUsize;
#[cfg(any(tc_piv_link, tc_capability = "apdu-channel"))]
use core::{
    ffi::c_void,
    slice::{from_raw_parts, from_raw_parts_mut},
};
#[cfg(any(
    tc_piv_link,
    tc_capability = "apdu-command",
    tc_capability = "apdu-channel"
))]
use tiny_crypto_c_sys as sys;

/// Length-field format supported by the card.
#[cfg(any(
    tc_piv_link,
    tc_capability = "apdu-command",
    tc_capability = "apdu-channel"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LengthFormat {
    Short,
    /// Use extended length fields only when short fields cannot represent the lengths.
    Extended,
}

#[cfg(any(
    tc_piv_link,
    tc_capability = "apdu-command",
    tc_capability = "apdu-channel"
))]
impl LengthFormat {
    pub(crate) fn native(self) -> sys::TC_APDU_length_format {
        match self {
            Self::Short => sys::TC_APDU_length_format_TC_APDU_SHORT,
            Self::Extended => sys::TC_APDU_length_format_TC_APDU_EXTENDED,
        }
    }
}

/// Scratch bytes sufficient for any short command fragment.
#[cfg(any(tc_piv_link, tc_capability = "apdu-channel"))]
pub const SHORT_COMMAND_SCRATCH_BYTES: usize = sys::TC_APDU_SHORT_COMMAND_MAX_BYTES as usize;

/// Delivery failed or may have failed.
#[cfg(any(tc_piv_link, tc_capability = "apdu-channel"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportError;

/// A synchronous transport for complete command and response APDUs.
#[cfg(any(tc_piv_link, tc_capability = "apdu-channel"))]
pub trait Transport {
    /// Send a complete command and return the number of response bytes written.
    ///
    /// Include SW1 and SW2. Keep the implementation panic-free across the
    /// native call, and return an error if delivery failed or is uncertain.
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError>;
}

/// Card-advertised bounds on entire encoded APDUs.
#[cfg(any(tc_piv_application, tc_piv_link, tc_capability = "apdu-channel"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CardLimits {
    /// Maximum encoded command size, including the APDU header and length fields.
    pub command_bytes: Option<NonZeroUsize>,
    /// Maximum encoded response size, including SW1 and SW2.
    pub response_bytes: Option<NonZeroUsize>,
}

#[cfg(any(tc_piv_link, tc_capability = "apdu-channel"))]
unsafe extern "C" fn transmit<T: Transport>(
    context: *mut c_void,
    command: sys::TC_bytes,
    response: sys::TC_buffer,
    length: *mut usize,
) -> sys::TC_status {
    // The channel keeps these borrows disjoint and limits them to the callback.
    let transport = unsafe { &mut *context.cast::<T>() };
    let command = unsafe { from_raw_parts(command.data, command.length) };
    let output = unsafe { from_raw_parts_mut(response.data, response.capacity) };
    match transport.exchange(command, output) {
        Ok(written) if (2..=output.len()).contains(&written) => {
            unsafe { *length = written };
            sys::TC_result_TC_RESULT_OK
        }
        _ => sys::TC_result_TC_RESULT_ERROR,
    }
}

#[cfg(any(tc_piv_link, tc_capability = "apdu-channel"))]
pub(crate) fn native_transport<T: Transport>(transport: &mut T) -> sys::TC_APDU_transport {
    sys::TC_APDU_transport {
        transmit: Some(transmit::<T>),
        context: (transport as *mut T).cast(),
    }
}
