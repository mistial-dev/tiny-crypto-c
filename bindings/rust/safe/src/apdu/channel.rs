// SPDX-License-Identifier: GPL-2.0-or-later
use super::{Command, LengthFormat, Response};
use crate::{buffer, status, Error};
use core::{
    ffi::c_void,
    marker::PhantomData,
    mem::MaybeUninit,
    num::NonZeroUsize,
    slice::{from_raw_parts, from_raw_parts_mut},
};
use tiny_crypto_c_sys as sys;

/// Scratch bytes sufficient for any short command fragment.
pub const SHORT_COMMAND_SCRATCH_BYTES: usize = sys::TC_APDU_SHORT_COMMAND_MAX_BYTES as usize;

/// Delivery failed or may have failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportError;

/// A synchronous transport for complete command and response APDUs.
pub trait Transport {
    /// Send a complete command and return the number of response bytes written.
    ///
    /// Include SW1 and SW2. Keep the implementation panic-free across the
    /// native call, and return an error if delivery failed or is uncertain.
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError>;
}

/// Card-advertised bounds on entire encoded APDUs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CardLimits {
    pub command_bytes: Option<NonZeroUsize>,
    pub response_bytes: Option<NonZeroUsize>,
}

/// Class byte used by a GET RESPONSE command.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GetResponseClass {
    /// Use the command class.
    #[default]
    Command,
    /// Keep only the logical channel bits.
    LogicalChannel,
}

impl GetResponseClass {
    fn flags(self) -> core::ffi::c_uint {
        match self {
            Self::Command => 0,
            Self::LogicalChannel => sys::TC_APDU_GET_RESPONSE_PLAIN_CLA,
        }
    }
}

/// Configuration for a bounded channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelOptions {
    pub format: LengthFormat,
    pub exchanges: NonZeroUsize,
    pub limits: CardLimits,
    pub get_response_class: GetResponseClass,
}

impl ChannelOptions {
    /// Set the length format and total exchange budget.
    pub fn new(format: LengthFormat, exchanges: NonZeroUsize) -> Self {
        Self {
            format,
            exchanges,
            limits: CardLimits::default(),
            get_response_class: GetResponseClass::default(),
        }
    }
}

/// An APDU channel borrowing a transport and command scratch buffer.
pub struct Channel<'a, T: Transport> {
    native: MaybeUninit<sys::TC_APDU_channel>,
    borrowed: PhantomData<(&'a mut T, &'a mut [u8])>,
}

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

impl<'a, T: Transport> Channel<'a, T> {
    /// Start a channel. Scratch holds one encoded command or chain fragment.
    /// [SHORT_COMMAND_SCRATCH_BYTES] covers every short fragment.
    pub fn new(
        transport: &'a mut T,
        scratch: &'a mut [u8],
        options: ChannelOptions,
    ) -> Result<Self, Error> {
        let raw_options = sys::TC_APDU_channel_options {
            format: options.format.native(),
            flags: options.get_response_class.flags(),
            exchanges: options.exchanges.get(),
            max_command_bytes: options.limits.command_bytes.map_or(0, NonZeroUsize::get),
            max_response_bytes: options.limits.response_bytes.map_or(0, NonZeroUsize::get),
        };
        let native_transport = sys::TC_APDU_transport {
            transmit: Some(transmit::<T>),
            context: (transport as *mut T).cast(),
        };
        let mut native = MaybeUninit::uninit();
        status(unsafe {
            sys::TC_APDU_channel_init(
                native.as_mut_ptr(),
                native_transport,
                &raw_options,
                buffer(scratch),
            )
        })?;
        Ok(Self {
            native,
            borrowed: PhantomData,
        })
    }

    /// Tighten the command and response limits and set the GET RESPONSE class.
    pub fn restrict(
        &mut self,
        limits: CardLimits,
        get_response_class: GetResponseClass,
    ) -> Result<(), Error> {
        status(unsafe {
            sys::TC_APDU_channel_restrict(
                self.native.as_mut_ptr(),
                limits.command_bytes.map_or(0, NonZeroUsize::get),
                limits.response_bytes.map_or(0, NonZeroUsize::get),
                get_response_class.flags(),
            )
        })
    }

    /// Remaining transmissions, including chain fragments and procedure steps.
    pub fn exchanges_left(&self) -> usize {
        unsafe { sys::TC_APDU_channel_exchanges_left(self.native.as_ptr()) }
    }

    /// Send a command and collect its response into caller-owned storage.
    ///
    /// The returned response borrows `output`. Transport failure stops this
    /// channel. Drop it and open a new channel to recover the transport.
    pub fn exchange<'out>(
        &mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<Response<'out>, Error> {
        let mut response = MaybeUninit::uninit();
        status(unsafe {
            sys::TC_APDU_transceive(
                self.native.as_mut_ptr(),
                &command.native(),
                buffer(output),
                response.as_mut_ptr(),
            )
        })?;
        Response::from_native(output, unsafe { response.assume_init() })
    }
}

impl<T: Transport> Drop for Channel<'_, T> {
    fn drop(&mut self) {
        unsafe { sys::TC_APDU_channel_clear(self.native.as_mut_ptr()) }
    }
}
