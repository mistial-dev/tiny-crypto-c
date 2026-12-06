// SPDX-License-Identifier: GPL-2.0-or-later
//! X.509 certificate utilities.

#[cfg(tc_x509_certificate)]
mod certificate;
#[cfg(tc_x509_certificate)]
pub use certificate::*;
#[cfg(any(tc_x509_extension, tc_x509_name_reader))]
mod cursor;
#[cfg(tc_x509_extension)]
pub mod extension;
#[cfg(any(tc_x509_public_key, tc_x509_certificate, tc_x509_signature))]
mod key;
#[cfg(any(tc_x509_public_key, tc_x509_certificate, tc_x509_signature))]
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
#[cfg(any(tc_x509_time, tc_x509_certificate))]
mod time;
#[cfg(any(tc_x509_time, tc_x509_certificate))]
pub use time::UtcTime;
