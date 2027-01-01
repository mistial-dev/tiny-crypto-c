// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

/// AES key width for a GlobalPlatform secure channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum KeyWidth {
    /// Use a 16-byte AES key.
    Aes128 = 16,
    /// Use a 24-byte AES key.
    Aes192 = 24,
    /// Use a 32-byte AES key.
    Aes256 = 32,
}

impl KeyWidth {
    /// The size of one key in bytes.
    pub const fn bytes(self) -> usize {
        self as usize
    }

    pub(crate) const fn from_bytes(bytes: usize) -> Option<Self> {
        match bytes {
            16 => Some(Self::Aes128),
            24 => Some(Self::Aes192),
            32 => Some(Self::Aes256),
            _ => None,
        }
    }
}

pub(crate) fn session_layout(bytes: usize, alignment: usize) -> Option<core::alloc::Layout> {
    if bytes == 0 {
        return None;
    }
    core::alloc::Layout::from_size_align(bytes, alignment).ok()
}

pub(crate) fn session_words(layout: core::alloc::Layout) -> Option<usize> {
    // Every u64 slice must satisfy the native alignment, including subslices.
    (core::mem::align_of::<u64>() % layout.align() == 0)
        .then(|| layout.size().div_ceil(core::mem::size_of::<u64>()))
}

use crate::apdu::Response;
use crate::apdu::{command_from_scp, scp_command_parts, Command};
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
use crate::apdu::{Channel, SecureExchangeScratch, Transport};
use crate::{buffer, span, Error, TransitionError};
use core::{marker::PhantomData, mem::size_of_val, mem::MaybeUninit};
use tiny_crypto_c_sys as sys;

pub(crate) fn check_output<S>(
    state: S,
    required: usize,
    capacity: usize,
) -> Result<S, TransitionError<S>> {
    if capacity < required {
        Err(TransitionError::Buffer { state, required })
    } else {
        Ok(state)
    }
}

/// Keep the stage when a read-only preflight query fails.
pub(crate) fn preflight<S, T>(
    state: S,
    query: impl FnOnce(&S) -> Result<T, Error>,
) -> Result<(S, T), TransitionError<S>> {
    match query(&state) {
        Ok(value) => Ok((state, value)),
        Err(error) => Err(TransitionError::Rejected { state, error }),
    }
}

type SessionControl = unsafe extern "C" fn(sys::TC_buffer);
type CapacityQuery = unsafe extern "C" fn(
    sys::TC_buffer,
    sys::TC_SCP_message_operation,
    u16,
    usize,
    *mut usize,
) -> sys::TC_SCP_result;
/// Protects or unprotects one response.
type ResponseTransform = unsafe extern "C" fn(
    sys::TC_buffer,
    sys::TC_bytes,
    u16,
    sys::TC_buffer,
    *mut usize,
) -> sys::TC_SCP_result;

/// The native session operations of one AES secure messaging protocol.
pub(crate) trait Protocol {
    const SIZE: unsafe extern "C" fn(usize) -> usize;
    const ALIGNMENT: unsafe extern "C" fn() -> usize;
    const CAPACITY: CapacityQuery;
    const ABORT: SessionControl;
    const CLEAR: SessionControl;
}

#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) trait HostProtocol: Protocol {
    const RESPONSE_NE: unsafe extern "C" fn(sys::TC_buffer, u32, *mut u32) -> sys::TC_SCP_result;
    const COMMAND_PROTECT: unsafe extern "C" fn(
        sys::TC_buffer,
        sys::TC_SCP_command,
        sys::TC_buffer,
        *mut sys::TC_SCP_command,
        *mut usize,
    ) -> sys::TC_SCP_result;
    const RESPONSE_UNPROTECT: ResponseTransform;
}

#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
pub(crate) trait CardProtocol: Protocol {
    const COMMAND_UNPROTECT: unsafe extern "C" fn(
        sys::TC_buffer,
        sys::TC_SCP_command,
        sys::TC_buffer,
        *mut sys::TC_SCP_command,
    ) -> sys::TC_SCP_result;
    const RESPONSE_PROTECT: ResponseTransform;
}

/// Native session size and alignment in bytes, or None for an unavailable width.
pub(crate) fn storage_layout<P: Protocol>(width: KeyWidth) -> Option<core::alloc::Layout> {
    // SAFETY: Both queries take only scalar arguments.
    unsafe { session_layout(P::SIZE(width.bytes()), P::ALIGNMENT()) }
}

/// Required u64 words, or None if the width or slice alignment is unsupported.
pub(crate) fn storage_words<P: Protocol>(width: KeyWidth) -> Option<usize> {
    session_words(storage_layout::<P>(width)?)
}

/// Borrowed native session words. Dropping it wipes them.
pub(crate) struct Storage<'a, P: Protocol> {
    words: &'a mut [u64],
    /// The MAC width of the negotiated mode.
    #[cfg_attr(
        not(any(
            tc_capability = "scp03-host-core",
            tc_capability = "scp11-host-core",
            tc_capability = "scp11-card-core"
        )),
        allow(dead_code)
    )]
    pub(crate) mac_bytes: usize,
    /// Whether the session protects commands only.
    pub(crate) offline: bool,
    protocol: PhantomData<P>,
}

impl<'a, P: Protocol> Storage<'a, P> {
    /// Take the words one session of this key width needs.
    pub(crate) fn borrow(
        words: &'a mut [u64],
        width: KeyWidth,
        mac_bytes: usize,
        offline: bool,
    ) -> Result<Self, Error> {
        let required = storage_words::<P>(width).ok_or(Error::Unsupported)?;
        Ok(Self {
            words: words.get_mut(..required).ok_or(Error::Limit)?,
            mac_bytes,
            offline,
            protocol: PhantomData,
        })
    }

    pub(crate) fn native(&mut self) -> sys::TC_buffer {
        sys::TC_buffer {
            data: self.words.as_mut_ptr().cast(),
            capacity: size_of_val(self.words),
        }
    }

    /// Wipe the session keys and end the session.
    pub(crate) fn abort(mut self) {
        // SAFETY: The session exclusively borrows this storage.
        unsafe { P::ABORT(self.native()) };
    }

    pub(crate) fn capacity(
        &self,
        operation: sys::TC_SCP_message_operation,
        status_word: u16,
        input_length: usize,
    ) -> Result<usize, Error> {
        let session = sys::TC_buffer {
            data: self.words.as_ptr().cast_mut().cast(),
            capacity: size_of_val(self.words),
        };
        let mut required = 0;
        // SAFETY: The native sizing functions read the session and write only to required.
        crate::status(unsafe {
            P::CAPACITY(session, operation, status_word, input_length, &mut required)
        })?;
        Ok(required)
    }

    /// The bytes needed to protect or unprotect this command.
    pub(crate) fn command_capacity(
        &self,
        operation: sys::TC_SCP_message_operation,
        command: &Command<'_>,
    ) -> Result<usize, Error> {
        self.capacity(operation, 0, command.data().len())
    }

    /// The bytes needed to protect or unprotect this response.
    pub(crate) fn response_capacity(
        &self,
        operation: sys::TC_SCP_message_operation,
        response: Response<'_>,
    ) -> Result<usize, Error> {
        let status_word = u16::from_be_bytes(response.status().to_bytes());
        self.capacity(operation, status_word, response.data().len())
    }
}

impl<P: Protocol> Drop for Storage<'_, P> {
    fn drop(&mut self) {
        // SAFETY: The session owns this initialized, aligned storage exclusively.
        unsafe { P::CLEAR(self.native()) };
    }
}

#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
impl<P: HostProtocol> Storage<'_, P> {
    /// The response length the card returns for a command expecting `clear_ne` bytes.
    pub(crate) fn response_ne(&mut self, clear_ne: u32) -> Result<u32, Error> {
        let mut protected_ne = 0;
        // SAFETY: Native storage and the result descriptor are disjoint.
        crate::status(unsafe { P::RESPONSE_NE(self.native(), clear_ne, &mut protected_ne) })?;
        Ok(protected_ne)
    }

    pub(crate) fn protect_command<'out>(
        &mut self,
        command: &Command<'_>,
        response_length: u32,
        output: &'out mut [u8],
    ) -> Result<Command<'out>, Error> {
        let (command, _) = scp_command_parts(command);
        let mut protected = MaybeUninit::uninit();
        let mut written = 0;
        // SAFETY: Plaintext, output and active storage are disjoint.
        crate::status(unsafe {
            P::COMMAND_PROTECT(
                self.native(),
                command,
                buffer(output),
                protected.as_mut_ptr(),
                &mut written,
            )
        })?;
        // SAFETY: Success initialized the command descriptor.
        command_from_scp(unsafe { protected.assume_init() }, response_length, output)
    }

    pub(crate) fn unprotect_response<'out>(
        &mut self,
        response: Response<'_>,
        clear_ne: u32,
        output: &'out mut [u8],
    ) -> Result<Response<'out>, Error> {
        let status_word = response.status();
        let mut written = 0;
        // SAFETY: Response, output and active storage are disjoint.
        crate::status(unsafe {
            P::RESPONSE_UNPROTECT(
                self.native(),
                span(response.data()),
                u16::from_be_bytes(status_word.to_bytes()),
                buffer(output),
                &mut written,
            )
        })?;
        crate::apdu::checked_scp_response(output, written, clear_ne, status_word)
    }
}

#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
impl<P: CardProtocol> Storage<'_, P> {
    /// Verify and decrypt a command into `output`. The returned native
    /// descriptor borrows it.
    pub(crate) fn open_command(
        &mut self,
        command: sys::TC_SCP_command,
        output: &mut [u8],
    ) -> Result<sys::TC_SCP_command, Error> {
        let mut clear = MaybeUninit::uninit();
        // SAFETY: Input, output and live session storage are disjoint.
        crate::status(unsafe {
            P::COMMAND_UNPROTECT(self.native(), command, buffer(output), clear.as_mut_ptr())
        })?;
        // SAFETY: Success initialized the clear command descriptor.
        Ok(unsafe { clear.assume_init() })
    }

    pub(crate) fn protect_response<'out>(
        &mut self,
        response: Response<'_>,
        output: &'out mut [u8],
    ) -> Result<Response<'out>, Error> {
        let status_word = response.status();
        let mut written = 0;
        // SAFETY: The response data, output and session are disjoint.
        crate::status(unsafe {
            P::RESPONSE_PROTECT(
                self.native(),
                span(response.data()),
                u16::from_be_bytes(status_word.to_bytes()),
                buffer(output),
                &mut written,
            )
        })?;
        let data = output.get(..written).ok_or(Error::NativeFailure)?;
        Ok(Response::from_parts(data, status_word))
    }
}

/// The session state a card stage owns.
#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
pub(crate) trait CardStore<'a>: Sized {
    type Protocol: CardProtocol;

    fn storage(&self) -> &Storage<'a, Self::Protocol>;
    fn storage_mut(&mut self) -> &mut Storage<'a, Self::Protocol>;

    /// Verify and decrypt one command whose output size has been checked.
    fn open<'out>(
        self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(Self, Command<'out>), Error>;
}

#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
impl<'a, P: CardProtocol> CardStore<'a> for Storage<'a, P> {
    type Protocol = P;

    fn storage(&self) -> &Self {
        self
    }

    fn storage_mut(&mut self) -> &mut Self {
        self
    }

    fn open<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(Self, Command<'out>), Error> {
        let (command, expected) = scp_command_parts(command);
        let clear = self.open_command(command, output)?;
        let command = command_from_scp(clear, expected, output)?;
        Ok((self, command))
    }
}

/// Run a command verification for a card stage. The session type and output are
/// checked first, and a refusal returns the stage. `offline` states whether the
/// operation is the command-only one.
#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
pub(crate) fn open_command<'a, 'out, S, C: CardStore<'a>>(
    stage: S,
    store: impl Fn(&S) -> &C,
    take: impl FnOnce(S) -> C,
    offline: bool,
    command: &Command<'_>,
    output: &'out mut [u8],
) -> Result<(C, Command<'out>), TransitionError<S>> {
    if store(&stage).storage().offline != offline {
        return Err(TransitionError::Rejected {
            state: stage,
            error: Error::Invalid,
        });
    }
    let (stage, required) = preflight(stage, |stage| {
        store(stage).storage().command_capacity(
            sys::TC_SCP_message_operation_TC_SCP_COMMAND_UNPROTECT,
            command,
        )
    })?;
    let stage = check_output(stage, required, output.len())?;
    Ok(take(stage).open(command, output)?)
}

/// `unprotect_command` and its capacity query for one card stage.
#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
macro_rules! card_command_stage {
    ($stage:ident, $pending:ident) => {
        impl<'a> $stage<'a> {
            /// Return the bytes needed to authenticate and decrypt this command.
            /// This borrows the session so a caller can resize its buffer before advancing it.
            pub fn unprotect_command_capacity(
                &self,
                command: &crate::apdu::Command<'_>,
            ) -> Result<usize, crate::Error> {
                crate::scp::CardStore::storage(&self.0).command_capacity(
                    tiny_crypto_c_sys::TC_SCP_message_operation_TC_SCP_COMMAND_UNPROTECT,
                    command,
                )
            }

            /// Verify and decrypt a command before dispatching it.
            /// A short output returns the current stage. Other errors clear the session.
            pub fn unprotect_command<'out>(
                self,
                command: &crate::apdu::Command<'_>,
                output: &'out mut [u8],
            ) -> Result<($pending<'a>, crate::apdu::Command<'out>), crate::TransitionError<Self>>
            {
                let (state, command) = crate::scp::open_command(
                    self,
                    |stage| &stage.0,
                    |stage| stage.0,
                    false,
                    command,
                    output,
                )?;
                Ok(($pending(state), command))
            }
        }
    };
}
#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
pub(crate) use card_command_stage;

/// The response half of a card exchange, from `$pending` back to `$active`.
#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
macro_rules! card_response_stage {
    ($pending:ident, $active:ident) => {
        impl<'a> $pending<'a> {
            /// Return the bytes needed to protect this response.
            /// This borrows the session so a caller can resize its buffer before advancing it.
            pub fn protect_response_capacity(
                &self,
                response: crate::apdu::Response<'_>,
            ) -> Result<usize, crate::Error> {
                crate::scp::CardStore::storage(&self.0).response_capacity(
                    tiny_crypto_c_sys::TC_SCP_message_operation_TC_SCP_RESPONSE_PROTECT,
                    response,
                )
            }

            /// Protect the response data and retain its status word for transport.
            /// A short output returns the current stage. Other errors clear the session.
            pub fn protect_response<'out>(
                mut self,
                response: crate::apdu::Response<'_>,
                output: &'out mut [u8],
            ) -> Result<($active<'a>, crate::apdu::Response<'out>), crate::TransitionError<Self>>
            {
                let (ready, required) =
                    crate::scp::preflight(self, |card| card.protect_response_capacity(response))?;
                self = crate::scp::check_output(ready, required, output.len())?;
                let response = crate::scp::CardStore::storage_mut(&mut self.0)
                    .protect_response(response, output)?;
                Ok(($active(self.0), response))
            }
        }
    };
}
#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
pub(crate) use card_response_stage;

/// Check the session type and output, then protect one command. A refusal
/// returns the stage. Also returns the response length the caller expects in
/// the clear. A command-only session asks for no response MAC.
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) fn seal_command<'a, 'out, S, P: HostProtocol + 'a>(
    mut stage: S,
    storage: impl Fn(&mut S) -> &mut Storage<'a, P>,
    offline: bool,
    command: &Command<'_>,
    output: &'out mut [u8],
) -> Result<(S, u32, Command<'out>), TransitionError<S>> {
    if storage(&mut stage).offline != offline {
        return Err(TransitionError::Rejected {
            state: stage,
            error: Error::Invalid,
        });
    }
    let required = storage(&mut stage).command_capacity(
        sys::TC_SCP_message_operation_TC_SCP_COMMAND_PROTECT,
        command,
    );
    let required = match required {
        Ok(required) => required,
        Err(error) => {
            return Err(TransitionError::Rejected {
                state: stage,
                error,
            })
        }
    };
    let mut stage = check_output(stage, required, output.len())?;
    let clear_ne = scp_command_parts(command).1;
    let wire_ne = if offline {
        Ok(clear_ne)
    } else {
        storage(&mut stage).response_ne(clear_ne)
    };
    let wire_ne = match wire_ne {
        Ok(wire_ne) => wire_ne,
        Err(error) => {
            return Err(TransitionError::Rejected {
                state: stage,
                error,
            })
        }
    };
    let command = storage(&mut stage).protect_command(command, wire_ne, output)?;
    Ok((stage, clear_ne, command))
}

/// The host stages between two commands, shared by SCP03 and SCP11. `$active`
/// wraps the session storage and `$pending` adds the expected clear length.
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
macro_rules! host_stages {
    ($active:ident, $pending:ident) => {
        impl<'a> $active<'a> {
            /// Return the bytes needed to protect this command.
            /// This borrows the session so a caller can resize its buffer before advancing it.
            pub fn protect_command_capacity(
                &self,
                command: &crate::apdu::Command<'_>,
            ) -> Result<usize, crate::Error> {
                self.0.command_capacity(
                    tiny_crypto_c_sys::TC_SCP_message_operation_TC_SCP_COMMAND_PROTECT,
                    command,
                )
            }

            /// Protect one command. The returned command borrows output and requests
            /// enough wire bytes for the protected response. The returned stage must
            /// handle the response before another command can be sent. A short
            /// output returns the current stage. Other errors clear the session.
            pub fn protect_command<'out>(
                self,
                command: &crate::apdu::Command<'_>,
                output: &'out mut [u8],
            ) -> Result<($pending<'a>, crate::apdu::Command<'out>), crate::TransitionError<Self>>
            {
                let (stage, clear_ne, command) =
                    crate::scp::seal_command(self, |stage| &mut stage.0, false, command, output)?;
                let pending = $pending {
                    storage: stage.0,
                    clear_ne,
                };
                Ok((pending, command))
            }

            /// Send and verify one protected exchange. Scratch holds the protected
            /// command body and wire response. The returned response borrows output.
            /// The session type and both buffers are checked before anything is
            /// sent: `output` must hold the largest response the command requests.
            /// A refusal returns the session stage. Errors after transmission clear
            /// the session. Handle procedure status words at the application layer.
            pub fn exchange<'out>(
                self,
                channel: &mut crate::apdu::Channel<'_, impl crate::apdu::Transport>,
                command: &crate::apdu::Command<'_>,
                scratch: &mut crate::apdu::SecureExchangeScratch<'_>,
                output: &'out mut [u8],
            ) -> Result<($active<'a>, crate::apdu::Response<'out>), crate::TransitionError<Self>>
            {
                if self.0.offline {
                    return Err(crate::TransitionError::Rejected {
                        state: self,
                        error: crate::Error::Invalid,
                    });
                }
                crate::scp::exchange(self, channel, command, scratch, output)
            }

            /// Wipe the session keys and end the session.
            pub fn abort(self) {
                self.0.abort();
            }
        }

        impl<'a> crate::scp::HostStage for $active<'a> {
            type Pending = $pending<'a>;

            fn capacity(&self, command: &crate::apdu::Command<'_>) -> Result<usize, crate::Error> {
                self.protect_command_capacity(command)
            }

            fn response_ne(&mut self, clear_ne: u32) -> Result<u32, crate::Error> {
                self.0.response_ne(clear_ne)
            }

            fn mac_bytes(&self) -> usize {
                self.0.mac_bytes
            }

            fn protect<'out>(
                self,
                command: &crate::apdu::Command<'_>,
                output: &'out mut [u8],
            ) -> Result<(Self::Pending, crate::apdu::Command<'out>), crate::TransitionError<Self>>
            {
                self.protect_command(command, output)
            }

            fn unprotect<'out>(
                pending: Self::Pending,
                response: crate::apdu::Response<'_>,
                output: &'out mut [u8],
            ) -> Result<(Self, crate::apdu::Response<'out>), crate::TransitionError<Self::Pending>>
            {
                pending.unprotect_response(response, output)
            }
        }

        impl<'a> $pending<'a> {
            /// Return the padded capacity needed to authenticate and decrypt this response.
            /// This borrows the session so a caller can resize its buffer before advancing it.
            pub fn unprotect_response_capacity(
                &self,
                response: crate::apdu::Response<'_>,
            ) -> Result<usize, crate::Error> {
                self.storage.response_capacity(
                    tiny_crypto_c_sys::TC_SCP_message_operation_TC_SCP_RESPONSE_UNPROTECT,
                    response,
                )
            }

            /// Verify and decrypt the response. A short output returns the current stage.
            /// Other errors clear the session. Size `output` for the padded ciphertext
            /// length excluding the MAC. The returned response borrows the decrypted prefix.
            pub fn unprotect_response<'out>(
                mut self,
                response: crate::apdu::Response<'_>,
                output: &'out mut [u8],
            ) -> Result<($active<'a>, crate::apdu::Response<'out>), crate::TransitionError<Self>>
            {
                let (ready, required) = crate::scp::preflight(self, |pending| {
                    pending.unprotect_response_capacity(response)
                })?;
                self = crate::scp::check_output(ready, required, output.len())?;
                let response = self
                    .storage
                    .unprotect_response(response, self.clear_ne, output)?;
                Ok(($active(self.storage), response))
            }
        }
    };
}
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) use host_stages;

#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
/// The host stages of one secure messaging protocol, as `exchange` drives them.
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) trait HostStage: Sized {
    type Pending;

    fn capacity(&self, command: &Command<'_>) -> Result<usize, crate::Error>;
    fn response_ne(&mut self, clear_ne: u32) -> Result<u32, crate::Error>;
    fn mac_bytes(&self) -> usize;
    fn protect<'out>(
        self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(Self::Pending, Command<'out>), TransitionError<Self>>;
    fn unprotect<'out>(
        pending: Self::Pending,
        response: Response<'_>,
        output: &'out mut [u8],
    ) -> Result<(Self, Response<'out>), TransitionError<Self::Pending>>;
}

/// Send one protected command and verify its response. Every buffer and the
/// channel's limits are checked before the command is protected, and a refusal
/// returns the session stage.
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) fn exchange<'out, S: HostStage>(
    state: S,
    channel: &mut Channel<'_, impl Transport>,
    command: &Command<'_>,
    scratch: &mut SecureExchangeScratch<'_>,
    output: &'out mut [u8],
) -> Result<(S, Response<'out>), TransitionError<S>> {
    let (mut ready, required) = preflight(state, |host| host.capacity(command))?;
    ready = check_output(ready, required, scratch.command.len())?;
    let protected_bytes = required;
    let clear_ne = scp_command_parts(command).1;
    let protected_ne = match ready.response_ne(clear_ne) {
        Ok(value) => value,
        Err(error) => {
            return Err(TransitionError::Rejected {
                state: ready,
                error,
            });
        }
    };
    let required = response_bound(
        clear_ne,
        protected_ne,
        ready.mac_bytes(),
        scratch.response.len(),
    );
    ready = check_output(ready, required, output.len())?;
    if let Err(error) =
        channel.admit_proprietary(protected_bytes, protected_ne, scratch.response.len())
    {
        return Err(TransitionError::Rejected {
            state: ready,
            error,
        });
    }
    let (pending, protected) = ready
        .protect(command, scratch.command)
        .map_err(|error| error.into_error())?;
    let response = channel.exchange_proprietary(&protected, scratch.response)?;
    S::unprotect(pending, response, output).map_err(|error| error.into_error().into())
}

/// Clear output bytes needed before a protected exchange is sent. Response data
/// is the wire data less its MAC when the response is protected.
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
fn response_bound(
    clear_ne: u32,
    protected_ne: u32,
    mac_bytes: usize,
    wire_capacity: usize,
) -> usize {
    let wire = (protected_ne as usize).min(wire_capacity.saturating_sub(2));
    if protected_ne > clear_ne {
        wire.min((protected_ne as usize).saturating_sub(mac_bytes))
    } else {
        wire
    }
}

#[cfg(test)]
mod tests {
    use super::{session_layout, session_words};

    #[test]
    fn session_storage_requires_a_usable_native_layout() {
        let alignment = core::mem::align_of::<u64>();
        assert!(session_layout(0, alignment).is_none());
        assert!(session_layout(1, 0).is_none());
        assert!(session_layout(1, 3).is_none());
        assert_eq!(
            session_layout(9, alignment).and_then(session_words),
            Some(2)
        );
        assert_eq!(
            session_layout(9, alignment * 2).and_then(session_words),
            None
        );
    }
}
