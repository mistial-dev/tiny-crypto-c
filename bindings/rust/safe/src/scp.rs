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

#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
use crate::apdu::Response;
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
use crate::apdu::{command_from_scp, scp_command_parts, Command};
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
use crate::apdu::{Channel, SecureExchangeScratch, Transport};
#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
use tiny_crypto_c_sys as sys;

/// An unsuccessful secure-message transition.
#[non_exhaustive]
pub enum TransitionError<S> {
    /// No message was processed. Retry with the returned stage and a larger buffer.
    Buffer {
        /// The original, unchanged session stage.
        state: S,
        /// Output bytes needed for this operation.
        required: usize,
    },
    /// A check made before processing failed. The session is unchanged and
    /// nothing was sent, so the returned stage stays usable.
    Rejected {
        /// The original, unchanged session stage.
        state: S,
        /// Why the request was refused.
        error: crate::Error,
    },
    /// The operation failed and the session was cleared.
    Failed(crate::Error),
}

impl<S> TransitionError<S> {
    /// The plain error for this outcome. A retained session is dropped and
    /// wiped, so match on the variants to keep it.
    pub fn into_error(self) -> crate::Error {
        match self {
            Self::Buffer { .. } => crate::Error::Limit,
            Self::Rejected { error, .. } | Self::Failed(error) => error,
        }
    }
}

impl<S> core::fmt::Debug for TransitionError<S> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Buffer { required, .. } => formatter
                .debug_struct("Buffer")
                .field("required", required)
                .finish_non_exhaustive(),
            Self::Rejected { error, .. } => formatter
                .debug_struct("Rejected")
                .field("error", error)
                .finish_non_exhaustive(),
            Self::Failed(error) => formatter.debug_tuple("Failed").field(error).finish(),
        }
    }
}

impl<S> core::fmt::Display for TransitionError<S> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Buffer { required, .. } => write!(formatter, "output requires {required} bytes"),
            Self::Rejected { error, .. } | Self::Failed(error) => error.fmt(formatter),
        }
    }
}

impl<S> core::error::Error for TransitionError<S> {}

impl<S> From<crate::Error> for TransitionError<S> {
    fn from(error: crate::Error) -> Self {
        Self::Failed(error)
    }
}

#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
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

#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
pub(crate) type CapacityQuery = unsafe extern "C" fn(
    sys::TC_buffer,
    sys::TC_SCP_message_operation,
    u16,
    usize,
    *mut usize,
) -> sys::TC_SCP_result;
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) type ResponseNeQuery =
    unsafe extern "C" fn(sys::TC_buffer, u32, *mut u32) -> sys::TC_SCP_result;
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) type CommandProtect = unsafe extern "C" fn(
    sys::TC_buffer,
    sys::TC_SCP_command,
    sys::TC_buffer,
    *mut sys::TC_SCP_command,
    *mut usize,
) -> sys::TC_SCP_result;
/// Protects or unprotects one response.
#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
pub(crate) type ResponseTransform = unsafe extern "C" fn(
    sys::TC_buffer,
    sys::TC_bytes,
    u16,
    sys::TC_buffer,
    *mut usize,
) -> sys::TC_SCP_result;

/// Native session storage of one secure messaging protocol.
#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
pub(crate) trait Session {
    const CAPACITY: CapacityQuery;

    fn words(&self) -> &[u64];
    fn native(&mut self) -> sys::TC_buffer;
}

#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) trait HostSession: Session {
    const RESPONSE_NE: ResponseNeQuery;
    const COMMAND_PROTECT: CommandProtect;
    const RESPONSE_UNPROTECT: ResponseTransform;
}

#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
pub(crate) trait CardSession: Session {
    const RESPONSE_PROTECT: ResponseTransform;
}

#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
pub(crate) fn message_capacity<S: Session>(
    session: &S,
    operation: sys::TC_SCP_message_operation,
    status_word: u16,
    input_length: usize,
) -> Result<usize, crate::Error> {
    let words = session.words();
    let buffer = sys::TC_buffer {
        data: words.as_ptr().cast_mut().cast(),
        capacity: core::mem::size_of_val(words),
    };
    let mut required = 0;
    // SAFETY: The native sizing functions read the session and write only to required.
    crate::status(unsafe {
        S::CAPACITY(buffer, operation, status_word, input_length, &mut required)
    })?;
    Ok(required)
}

/// The response length the card returns for a command expecting `clear_ne` bytes.
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) fn response_ne<S: HostSession>(
    session: &mut S,
    clear_ne: u32,
) -> Result<u32, crate::Error> {
    let mut protected_ne = 0;
    // SAFETY: Native storage and the result descriptor are disjoint.
    crate::status(unsafe { S::RESPONSE_NE(session.native(), clear_ne, &mut protected_ne) })?;
    Ok(protected_ne)
}

#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) fn command_protect<'out, S: HostSession>(
    session: &mut S,
    command: &Command<'_>,
    response_length: u32,
    output: &'out mut [u8],
) -> Result<Command<'out>, crate::Error> {
    let (command, _) = scp_command_parts(command);
    let mut protected = core::mem::MaybeUninit::uninit();
    let mut written = 0;
    // SAFETY: Plaintext, output and active storage are disjoint.
    crate::status(unsafe {
        S::COMMAND_PROTECT(
            session.native(),
            command,
            crate::buffer(output),
            protected.as_mut_ptr(),
            &mut written,
        )
    })?;
    // SAFETY: Success initialized the command descriptor.
    command_from_scp(unsafe { protected.assume_init() }, response_length, output)
}

#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp11-host-core"))]
pub(crate) fn response_unprotect<'out, S: HostSession>(
    session: &mut S,
    response: Response<'_>,
    clear_ne: u32,
    output: &'out mut [u8],
) -> Result<Response<'out>, crate::Error> {
    let status_word = response.status();
    let mut written = 0;
    // SAFETY: Response, output and active storage are disjoint.
    crate::status(unsafe {
        S::RESPONSE_UNPROTECT(
            session.native(),
            crate::span(response.data()),
            u16::from_be_bytes(status_word.to_bytes()),
            crate::buffer(output),
            &mut written,
        )
    })?;
    crate::apdu::checked_scp_response(output, written, clear_ne, status_word)
}

#[cfg(any(tc_capability = "scp03-card-core", tc_capability = "scp11-card-core"))]
pub(crate) fn response_protect<'out, S: CardSession>(
    session: &mut S,
    response: Response<'_>,
    output: &'out mut [u8],
) -> Result<Response<'out>, crate::Error> {
    let status_word = response.status();
    let mut written = 0;
    // SAFETY: The response data, output and session are disjoint.
    crate::status(unsafe {
        S::RESPONSE_PROTECT(
            session.native(),
            crate::span(response.data()),
            u16::from_be_bytes(status_word.to_bytes()),
            crate::buffer(output),
            &mut written,
        )
    })?;
    let data = output.get(..written).ok_or(crate::Error::NativeFailure)?;
    Ok(Response::from_parts(data, status_word))
}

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

/// Keep the stage when a read-only preflight query fails.
#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
pub(crate) fn preflight<S, T>(
    state: S,
    query: impl FnOnce(&S) -> Result<T, crate::Error>,
) -> Result<(S, T), TransitionError<S>> {
    match query(&state) {
        Ok(value) => Ok((state, value)),
        Err(error) => Err(TransitionError::Rejected { state, error }),
    }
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
