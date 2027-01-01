// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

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
