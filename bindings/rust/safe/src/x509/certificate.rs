// SPDX-License-Identifier: GPL-2.0-or-later
use super::{AlgorithmIdentifier, PublicKey, UtcTime};
use crate::der_algorithm::optional_span;
use crate::tlv::{Frames, Limits};
use crate::{borrowed_span, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Scratch for a certificate's nesting depth and number of extensions.
///
/// Allow one frame per constructed level and one slot per extension. The
/// workspace is reusable after parsing. The result borrows only the input.
pub struct CertificateWorkspace<const DEPTH: usize, const EXTENSIONS: usize> {
    frames: Frames<DEPTH>,
    extension_oids: [MaybeUninit<sys::TC_bytes>; EXTENSIONS],
}

impl<const DEPTH: usize, const EXTENSIONS: usize> CertificateWorkspace<DEPTH, EXTENSIONS> {
    pub const fn new() -> Self {
        Self {
            frames: Frames::new(),
            extension_oids: [const { MaybeUninit::uninit() }; EXTENSIONS],
        }
    }
}

impl<const DEPTH: usize, const EXTENSIONS: usize> Default
    for CertificateWorkspace<DEPTH, EXTENSIONS>
{
    fn default() -> Self {
        Self::new()
    }
}

/// Parsed X.509 certificate. Byte slices preserve the original encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Certificate<'der> {
    pub encoded: &'der [u8],
    /// The complete TBSCertificate DER, including the tag and length.
    pub signed_bytes: &'der [u8],
    /// DER two's-complement INTEGER contents, including a sign octet if present.
    pub serial: &'der [u8],
    pub serial_negative: bool,
    pub issuer: &'der [u8],
    pub subject: &'der [u8],
    pub subject_public_key_info: &'der [u8],
    /// The complete Extensions SEQUENCE when present.
    pub extensions: Option<&'der [u8]>,
    /// The signature BIT STRING's byte-aligned payload.
    pub signature: &'der [u8],
    pub signature_algorithm: AlgorithmIdentifier<'der>,
    pub public_key: PublicKey<'der>,
    pub not_before: UtcTime,
    pub not_after: UtcTime,
    pub version: u8,
}

/// Parse one complete DER certificate under the supplied limits.
///
/// Verify the signature, trust path, validity interval and applicable
/// revocation policy before relying on a certificate.
pub fn read_certificate<'a, const DEPTH: usize, const EXTENSIONS: usize>(
    der: &'a [u8],
    limits: Limits,
    workspace: &mut CertificateWorkspace<DEPTH, EXTENSIONS>,
) -> Result<Certificate<'a>, Error> {
    let mut output = MaybeUninit::uninit();
    let native_workspace = sys::TC_X509_workspace {
        frames: workspace.frames.native(),
        extension_oids: workspace.extension_oids.as_mut_ptr().cast(),
        extension_capacity: EXTENSIONS,
    };
    status(unsafe {
        sys::TC_X509_read(
            span(der),
            &limits.into(),
            &native_workspace,
            output.as_mut_ptr(),
        )
    })?;
    let certificate = unsafe { output.assume_init() };
    Ok(Certificate {
        encoded: borrowed_span(der, certificate.encoded)?,
        signed_bytes: borrowed_span(der, certificate.tbs)?,
        serial: borrowed_span(der, certificate.serial)?,
        serial_negative: certificate.serial_negative != 0,
        issuer: borrowed_span(der, certificate.issuer)?,
        subject: borrowed_span(der, certificate.subject)?,
        subject_public_key_info: borrowed_span(der, certificate.spki)?,
        extensions: optional_span(der, certificate.extensions)?,
        signature: borrowed_span(der, certificate.signature)?,
        signature_algorithm: AlgorithmIdentifier::from_native(
            der,
            certificate.signature_algorithm,
        )?,
        public_key: PublicKey::from_native(der, certificate.public_key)?,
        not_before: UtcTime::from_native(certificate.not_before)?,
        not_after: UtcTime::from_native(certificate.not_after)?,
        version: u8::try_from(certificate.version).map_err(|_| Error::NativeFailure)?,
    })
}
