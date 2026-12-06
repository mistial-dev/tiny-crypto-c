// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow fields from a PIV secure-messaging card verifiable certificate.
//!
//! Reading checks the encoding. Authenticate the chain and complete secure
//! messaging key confirmation before trusting the certificate.

use crate::{borrowed_span, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Curve of the certificate's encoded public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Curve {
    P256,
    P384,
}

/// Subject identifier and its role in the CVC chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Subject<'a> {
    /// UUID of the card application.
    Card(&'a [u8; 16]),
    /// Eight-byte identifier of an intermediate signing key.
    Intermediate(&'a [u8; 8]),
}

/// Signature bytes in the profile's wire encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signature<'a> {
    /// SHA-256 with P-256 or SHA-384 with P-384.
    Ecdsa {
        /// Original DER sequence of the two integers.
        der: &'a [u8],
        /// Unsigned DER integer magnitudes.
        r: &'a [u8],
        s: &'a [u8],
    },
    /// RSA PKCS #1 v1.5 with SHA-256, used by an intermediate CVC.
    RsaSha256(&'a [u8]),
}

/// Borrowed certificate fields from the original `7F21` container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Certificate<'a> {
    /// The encoded TLVs covered by the signature.
    pub signed_data: &'a [u8],
    pub issuer: &'a [u8; 8],
    pub subject: Subject<'a>,
    pub curve: Curve,
    /// Uncompressed SEC 1 point, including its `04` prefix.
    pub public_key: &'a [u8],
    pub signature: Signature<'a>,
}

impl<'a> Certificate<'a> {
    /// Read one complete PIV CVC. Fields borrow `encoded`.
    pub fn read(encoded: &'a [u8]) -> Result<Self, Error> {
        let mut output = MaybeUninit::uninit();
        // The native reader initializes the result on success. Validate the
        // returned spans against the original input before exposing them.
        status(unsafe { sys::TC_PIV_CVC_read(span(encoded), output.as_mut_ptr()) })?;
        let output = unsafe { output.assume_init() };
        let signature = borrowed_span(encoded, output.signature)?;
        let subject = borrowed_span(encoded, output.subject)?;
        let (subject, signature) = match u32::from(output.role) {
            sys::TC_PIV_CVC_role_TC_PIV_CVC_CARD_APPLICATION => (
                Subject::Card(subject.try_into().map_err(|_| Error::NativeFailure)?),
                Signature::Ecdsa {
                    der: signature,
                    r: borrowed_span(encoded, output.ecdsa.r)?,
                    s: borrowed_span(encoded, output.ecdsa.s)?,
                },
            ),
            sys::TC_PIV_CVC_role_TC_PIV_CVC_INTERMEDIATE => (
                Subject::Intermediate(subject.try_into().map_err(|_| Error::NativeFailure)?),
                Signature::RsaSha256(signature),
            ),
            _ => return Err(Error::NativeFailure),
        };
        let curve = match output.key_bits {
            256 => Curve::P256,
            384 => Curve::P384,
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            signed_data: borrowed_span(encoded, output.signed_data)?,
            issuer: borrowed_span(encoded, output.issuer)?
                .try_into()
                .map_err(|_| Error::NativeFailure)?,
            subject,
            curve,
            public_key: borrowed_span(encoded, output.public_key)?,
            signature,
        })
    }
}
