// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(
    tc_der_borrowed,
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_anchor,
    tc_capability = "x509-crl-read"
))]
use crate::{borrowed_span, Error};
use tiny_crypto_c_sys as ffi;

#[cfg(any(
    tc_der_borrowed,
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_anchor,
    tc_capability = "x509-crl-read"
))]
pub(crate) fn optional_span(input: &[u8], value: ffi::TC_bytes) -> Result<Option<&[u8]>, Error> {
    if value.data.is_null() && value.length == 0 {
        return Ok(None);
    }
    borrowed_span(input, value).map(Some)
}

/// The borrowed DER contents of an AlgorithmIdentifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlgorithmIdentifier<'input> {
    /// The OBJECT IDENTIFIER's encoded arcs.
    pub oid: &'input [u8],
    /// The complete parameter element, including its tag and length, if present.
    pub parameters: Option<&'input [u8]>,
}

impl<'input> AlgorithmIdentifier<'input> {
    #[cfg(tc_x509_signature)]
    pub(crate) fn native(self) -> ffi::TC_DER_algorithm {
        ffi::TC_DER_algorithm {
            oid: crate::span(self.oid),
            parameters: self.parameters.map_or(
                ffi::TC_bytes {
                    data: core::ptr::null(),
                    length: 0,
                },
                crate::span,
            ),
        }
    }

    #[cfg(any(
        tc_der_borrowed,
        tc_x509_public_key,
        tc_x509_certificate,
        tc_x509_anchor,
        tc_capability = "x509-crl-read"
    ))]
    pub(crate) fn from_native(
        input: &'input [u8],
        algorithm: ffi::TC_DER_algorithm,
    ) -> Result<Self, Error> {
        Ok(Self {
            oid: borrowed_span(input, algorithm.oid)?,
            parameters: optional_span(input, algorithm.parameters)?,
        })
    }
}
