// SPDX-License-Identifier: GPL-2.0-or-later
//! OCSP request encoding and borrowed response parsing.

#[cfg(tc_capability = "x509-ocsp-request")]
mod request;
#[cfg(tc_capability = "x509-ocsp-request")]
pub use request::{CertId, IssuerHashes, Request};

#[cfg(tc_capability = "x509-ocsp-read")]
mod response;
#[cfg(tc_capability = "x509-ocsp-read")]
pub use response::{read_response, BasicResponse, ResponderId, Response, ResponseError};
