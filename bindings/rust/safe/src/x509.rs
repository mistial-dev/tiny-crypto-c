// SPDX-License-Identifier: GPL-2.0-or-later
//! X.509 certificates and certificate revocation lists.

#[cfg(any(
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_signature,
    tc_x509_anchor,
    tc_capability = "x509-crl-read"
))]
pub use crate::der_algorithm::AlgorithmIdentifier;
#[cfg(tc_x509_certificate)]
mod certificate;
#[cfg(tc_x509_certificate)]
pub use certificate::*;
#[cfg(tc_capability = "x509-crl-read")]
mod crl;
#[cfg(tc_capability = "x509-crl-read")]
pub use crl::{read_revocation_list, RevocationList};
#[cfg(any(tc_x509_extension, tc_x509_name_reader, tc_x509_anchor))]
mod cursor;
#[cfg(tc_x509_extension)]
pub mod extension;
#[cfg(any(
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_signature,
    tc_x509_anchor
))]
mod key;
#[cfg(any(
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_signature,
    tc_x509_anchor
))]
pub use key::*;
#[cfg(tc_x509_native_provider)]
mod native;
#[cfg(tc_x509_native_provider)]
pub use native::NativeVerifier;
#[cfg(tc_x509_name)]
pub mod name;
#[cfg(tc_x509_signature)]
mod signature;
#[cfg(tc_x509_signature)]
pub use signature::*;
#[cfg(any(tc_x509_time, tc_x509_certificate, tc_capability = "x509-crl-read"))]
mod time;
#[cfg(any(tc_x509_time, tc_x509_certificate, tc_capability = "x509-crl-read"))]
pub use time::UtcTime;
#[cfg(tc_x509_anchor)]
pub mod trust_anchor;
#[cfg(any(tc_x509_certificate, tc_x509_anchor))]
mod workspace;
#[cfg(any(tc_x509_certificate, tc_x509_anchor))]
pub use workspace::CertificateWorkspace;
