// SPDX-License-Identifier: GPL-2.0-or-later
//! ISO/IEC 7816-4 APDU encoding, response parsing, and bounded exchanges.

#![cfg_attr(
    tc_capability = "apdu-command",
    doc = r#"
```
use core::num::NonZeroU32;
use tiny_crypto_rust::{apdu::{Command, LengthFormat}, Error};

# fn main() -> Result<(), Error> {
let command = Command::new(0, 0xCA, [0, 0]).expecting(NonZeroU32::new(256).unwrap());
let mut buffer = [0; 5];
let encoded = command.encode(LengthFormat::Short, &mut buffer)?;
assert_eq!(encoded, &[0, 0xCA, 0, 0, 0]);
# Ok(())
# }
```
"#
)]
#![cfg_attr(
    tc_capability = "apdu-channel",
    doc = r#"
```no_run
use core::num::{NonZeroU32, NonZeroUsize};
use tiny_crypto_rust::{
    apdu::{Channel, ChannelOptions, Command, LengthFormat, Response, Transport,
           SHORT_COMMAND_SCRATCH_BYTES},
    Error,
};

fn request<'out>(
    transport: &mut impl Transport,
    output: &'out mut [u8],
) -> Result<Response<'out>, Error> {
    let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let options = ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(4).unwrap());
    let mut channel = Channel::new(transport, &mut scratch, options)?;
    let command = Command::new(0, 0xCA, [0, 0]).expecting(NonZeroU32::new(256).unwrap());
    channel.exchange(&command, output)
}
```
"#
)]

#[cfg(any(tc_capability = "apdu-command", tc_capability = "apdu-response"))]
use crate::status;
#[cfg(any(
    tc_capability = "apdu-command",
    tc_capability = "apdu-response",
    tc_capability = "apdu-channel"
))]
use crate::{span, Error};
use tiny_crypto_c_sys as sys;

#[cfg(tc_capability = "apdu-channel")]
mod channel;
#[cfg(tc_capability = "apdu-channel")]
pub use channel::{Channel, ChannelOptions, GetResponseClass};

#[cfg(any(tc_capability = "apdu-command", tc_capability = "apdu-channel"))]
pub use crate::card_transport::LengthFormat;
#[cfg(tc_capability = "apdu-channel")]
pub use crate::card_transport::{
    CardLimits, Transport, TransportError, SHORT_COMMAND_SCRATCH_BYTES,
};

/// Command APDU with borrowed data and an optional expected response length.
#[cfg(any(tc_capability = "apdu-command", tc_capability = "apdu-channel"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Command<'a> {
    class: u8,
    instruction: u8,
    parameters: [u8; 2],
    data: &'a [u8],
    expected: u32,
}

#[cfg(any(tc_capability = "apdu-command", tc_capability = "apdu-channel"))]
impl<'a> Command<'a> {
    /// Create a header-only command using the class, instruction, P1 and P2.
    pub const fn new(class: u8, instruction: u8, parameters: [u8; 2]) -> Self {
        Self {
            class,
            instruction,
            parameters,
            data: &[],
            expected: 0,
        }
    }

    /// Borrow command data until encoding or exchange completes.
    pub const fn with_data(mut self, data: &'a [u8]) -> Self {
        self.data = data;
        self
    }

    /// Request up to the given number of response bytes, excluding the status word.
    pub const fn expecting(mut self, expected: core::num::NonZeroU32) -> Self {
        self.expected = expected.get();
        self
    }

    #[cfg(tc_capability = "apdu-command")]
    /// Count the bytes required for this command and length format.
    pub fn encoded_len(&self, format: LengthFormat) -> Result<usize, Error> {
        let mut bytes = 0;
        status(unsafe { sys::TC_APDU_command_size(&self.native(), format.native(), &mut bytes) })?;
        Ok(bytes)
    }

    #[cfg(tc_capability = "apdu-command")]
    /// Encode the command and return the initialized prefix of `output`.
    pub fn encode<'out>(
        &self,
        format: LengthFormat,
        output: &'out mut [u8],
    ) -> Result<&'out mut [u8], Error> {
        let mut written = 0;
        status(unsafe {
            sys::TC_APDU_command_encode(
                &self.native(),
                format.native(),
                crate::buffer(output),
                &mut written,
            )
        })?;
        output.get_mut(..written).ok_or(Error::NativeFailure)
    }

    fn native(&self) -> sys::TC_APDU_command {
        sys::TC_APDU_command {
            data: span(self.data),
            ne: self.expected,
            cla: self.class,
            ins: self.instruction,
            p1: self.parameters[0],
            p2: self.parameters[1],
        }
    }
}

/// The two status bytes at the end of a response APDU.
#[cfg(any(
    tc_capability = "apdu-response",
    tc_capability = "apdu-status",
    tc_capability = "apdu-channel"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatusWord(u16);

#[cfg(any(
    tc_capability = "apdu-response",
    tc_capability = "apdu-status",
    tc_capability = "apdu-channel"
))]
impl StatusWord {
    /// Combine SW1 and SW2 in wire order.
    pub const fn from_bytes(bytes: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(bytes))
    }

    /// Return SW1 and SW2 in wire order.
    pub const fn to_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    /// Classify this word using the interindustry status classes.
    #[cfg(tc_capability = "apdu-status")]
    pub fn classify(self) -> StatusClass {
        match unsafe { sys::TC_APDU_status_classify(self.0) } {
            sys::TC_APDU_status_class_TC_APDU_SW_SUCCESS => StatusClass::Success,
            sys::TC_APDU_status_class_TC_APDU_SW_MORE_DATA => StatusClass::MoreData,
            sys::TC_APDU_status_class_TC_APDU_SW_WARNING => StatusClass::Warning,
            sys::TC_APDU_status_class_TC_APDU_SW_EXECUTION => StatusClass::Execution,
            sys::TC_APDU_status_class_TC_APDU_SW_WRONG_LE => StatusClass::WrongLength,
            sys::TC_APDU_status_class_TC_APDU_SW_CHECKING => StatusClass::Checking,
            sys::TC_APDU_status_class_TC_APDU_SW_PROPRIETARY => StatusClass::Proprietary,
            _ => StatusClass::Invalid,
        }
    }
}

/// Informational classification from ISO/IEC 7816-4.
#[cfg(tc_capability = "apdu-status")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatusClass {
    /// `9000`, successful completion.
    Success,
    /// The response indicates that more bytes are available through GET RESPONSE.
    MoreData,
    /// A warning status; the command may have completed with a condition to report.
    Warning,
    /// The command failed during execution.
    Execution,
    /// The card rejected the expected response length.
    WrongLength,
    /// The card is processing or checking the command result.
    Checking,
    /// The status uses a proprietary class.
    Proprietary,
    /// The status bytes do not match a recognized interindustry class.
    Invalid,
}

/// Parsed response data and its status word.
#[cfg(any(tc_capability = "apdu-response", tc_capability = "apdu-channel"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Response<'a> {
    data: &'a [u8],
    status: StatusWord,
}

#[cfg(any(tc_capability = "apdu-response", tc_capability = "apdu-channel"))]
impl<'a> Response<'a> {
    #[cfg(tc_capability = "apdu-response")]
    /// Read one complete response and borrow its data.
    pub fn parse(encoded: &'a [u8]) -> Result<Self, Error> {
        let mut response = core::mem::MaybeUninit::uninit();
        status(unsafe { sys::TC_APDU_response_read(span(encoded), response.as_mut_ptr()) })?;
        Self::from_native(encoded, unsafe { response.assume_init() })
    }

    fn from_native(buffer: &'a [u8], response: sys::TC_APDU_response) -> Result<Self, Error> {
        Ok(Self {
            data: buffer
                .get(..response.data.length)
                .ok_or(Error::NativeFailure)?,
            status: StatusWord(response.sw),
        })
    }

    /// Borrow the data bytes that precede SW1 and SW2.
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Return the parsed status word.
    pub const fn status(&self) -> StatusWord {
        self.status
    }
}
