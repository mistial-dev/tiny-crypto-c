// SPDX-License-Identifier: GPL-2.0-or-later
use crate::{borrowed_span, optional_borrowed_span, Error};
use tiny_crypto_c_sys as sys;

/// Serial and GeneralNames contents for the authority certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityCertificate<'a> {
    pub issuer_names: &'a [u8],
    pub serial: &'a [u8],
    pub serial_negative: bool,
}

/// Key identifier or certificate reference supplied by the issuer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityKeyIdentifier<'a> {
    pub key_identifier: Option<&'a [u8]>,
    pub certificate: Option<AuthorityCertificate<'a>>,
}

impl<'a> AuthorityKeyIdentifier<'a> {
    pub(super) fn from_native(
        input: &'a [u8],
        decoded: sys::TC_X509_authority_key_identifier,
    ) -> Result<Self, Error> {
        let certificate = match optional_borrowed_span(input, decoded.issuer)? {
            Some(issuer_names) => Some(AuthorityCertificate {
                issuer_names,
                serial: borrowed_span(input, decoded.serial)?,
                serial_negative: decoded.serial_negative != 0,
            }),
            None => None,
        };
        Ok(Self {
            key_identifier: optional_borrowed_span(input, decoded.key_identifier)?,
            certificate,
        })
    }
}
