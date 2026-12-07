// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

/// AES key width for a GlobalPlatform secure channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum KeyWidth {
    Aes128 = 16,
    Aes192 = 24,
    Aes256 = 32,
}

impl KeyWidth {
    /// The size of one key in bytes.
    pub const fn bytes(self) -> usize {
        self as usize
    }

    #[cfg(any(
        tc_capability = "scp03-host-core",
        tc_capability = "scp03-card-core",
        tc_capability = "scp11-card-core"
    ))]
    pub(crate) const fn from_bytes(bytes: usize) -> Option<Self> {
        match bytes {
            16 => Some(Self::Aes128),
            24 => Some(Self::Aes192),
            32 => Some(Self::Aes256),
            _ => None,
        }
    }
}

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
    /// The operation failed and the session was cleared.
    Failed(crate::Error),
}

impl<S> core::fmt::Debug for TransitionError<S> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Buffer { required, .. } => formatter
                .debug_struct("Buffer")
                .field("required", required)
                .finish_non_exhaustive(),
            Self::Failed(error) => formatter.debug_tuple("Failed").field(error).finish(),
        }
    }
}

impl<S> core::fmt::Display for TransitionError<S> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Buffer { required, .. } => write!(formatter, "output requires {required} bytes"),
            Self::Failed(error) => error.fmt(formatter),
        }
    }
}

impl<S> core::error::Error for TransitionError<S> {}

impl<S> From<crate::Error> for TransitionError<S> {
    fn from(error: crate::Error) -> Self {
        Self::Failed(error)
    }
}

impl<S> From<TransitionError<S>> for crate::Error {
    /// Convert to a plain error, dropping any retained session.
    fn from(error: TransitionError<S>) -> Self {
        match error {
            TransitionError::Buffer { .. } => Self::Limit,
            TransitionError::Failed(error) => error,
        }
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
pub(crate) fn message_capacity(
    storage: &[u64],
    operation: tiny_crypto_c_sys::TC_SCP_message_operation,
    status_word: u16,
    input_length: usize,
    query: unsafe extern "C" fn(
        tiny_crypto_c_sys::TC_buffer,
        tiny_crypto_c_sys::TC_SCP_message_operation,
        u16,
        usize,
        *mut usize,
    ) -> tiny_crypto_c_sys::TC_SCP_result,
) -> Result<usize, crate::Error> {
    let buffer = tiny_crypto_c_sys::TC_buffer {
        data: storage.as_ptr().cast_mut().cast(),
        capacity: core::mem::size_of_val(storage),
    };
    let mut required = 0;
    // SAFETY: The native sizing functions read the session and write only to required.
    crate::status(unsafe { query(buffer, operation, status_word, input_length, &mut required) })?;
    Ok(required)
}
