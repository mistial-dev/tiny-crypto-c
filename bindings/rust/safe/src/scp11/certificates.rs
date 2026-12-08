// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

//! Borrowed SCP11 certificate stores and chain authorization.

use crate::{borrowed_span, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

#[cfg(tc_capability = "scp11-gp-certificates-core")]
use crate::{
    ec::{VerificationWorkspace, WorkBudget},
    optional_borrowed_span,
    scp11::Curve,
};

/// The encoding used by all certificates in one BF21 store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateFormat {
    GlobalPlatform,
    X509,
}

/// A parsed BF21 certificate store. All certificate bytes remain borrowed.
pub struct CertificateStore<'a> {
    #[cfg(any(
        tc_capability = "scp11-gp-certificates-core",
        tc_capability = "scp11-x509-certificates-core"
    ))]
    encoded: &'a [u8],
    count: usize,
    format: CertificateFormat,
    intermediates: &'a [u8],
    leaf: &'a [u8],
}

impl<'a> CertificateStore<'a> {
    /// Parse a BF21 response body within the supplied certificate-count limit.
    pub fn parse(encoded: &'a [u8], max_certificates: usize) -> Result<Self, Error> {
        let mut parsed = MaybeUninit::uninit();
        // SAFETY: The output descriptor is exclusively borrowed.
        let parsed = unsafe {
            status(sys::TC_SCP11_certificate_store_parse(
                span(encoded),
                max_certificates,
                parsed.as_mut_ptr(),
            ))?;
            parsed.assume_init()
        };
        let format = match parsed.format {
            sys::TC_SCP11_certificate_format_TC_SCP11_CERTIFICATE_GP => {
                CertificateFormat::GlobalPlatform
            }
            sys::TC_SCP11_certificate_format_TC_SCP11_CERTIFICATE_X509 => CertificateFormat::X509,
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            #[cfg(any(
                tc_capability = "scp11-gp-certificates-core",
                tc_capability = "scp11-x509-certificates-core"
            ))]
            encoded,
            count: parsed.count,
            format,
            intermediates: borrowed_span(encoded, parsed.intermediates)?,
            leaf: borrowed_span(encoded, parsed.leaf)?,
        })
    }

    pub const fn count(&self) -> usize {
        self.count
    }

    pub const fn format(&self) -> CertificateFormat {
        self.format
    }

    /// Encoded intermediates in wire order, starting closest to the trust anchor.
    pub const fn intermediates(&self) -> &'a [u8] {
        self.intermediates
    }

    /// Encoded leaf certificate. Validate the chain before using its key.
    pub const fn leaf(&self) -> &'a [u8] {
        self.leaf
    }

    /// Write borrowed X.509 descriptors in anchor-to-leaf validation order.
    /// Use the expected SCP11 role in the path options before using the leaf key.
    #[cfg(tc_capability = "scp11-x509-certificates-core")]
    pub fn x509_chain<'out>(
        &self,
        output: &'out mut [crate::x509::path::CertificateDer<'a>],
    ) -> Result<&'out [crate::x509::path::CertificateDer<'a>], Error> {
        if self.format != CertificateFormat::X509 {
            return Err(Error::Unsupported);
        }
        let mut written = 0;
        // SAFETY: CertificateDer is transparent over TC_bytes. The native
        // function writes borrowed descriptors into this exclusive output
        // and all referenced bytes come from the encoded store.
        status(unsafe {
            sys::TC_SCP11_certificate_store_chain(
                span(self.encoded),
                output.as_mut_ptr().cast(),
                output.len(),
                &mut written,
            )
        })?;
        output.get(..written).ok_or(Error::NativeFailure)
    }

    /// Verify the chain against a trusted anchor and expected leaf subject.
    /// The deployment applies its revocation policy before using the returned key.
    /// Supply today's date in YYYYMMDD form.
    #[cfg(tc_capability = "scp11-gp-certificates-core")]
    pub fn authorize_gp(
        &self,
        anchor: GpAnchor<'_>,
        expected_subject: &[u8],
        today: u32,
        workspace: &mut VerificationWorkspace,
        budget: &mut WorkBudget,
    ) -> Result<AuthorizedGpPeer<'a>, Error> {
        if self.format != CertificateFormat::GlobalPlatform {
            return Err(Error::Unsupported);
        }
        let anchor = sys::TC_SCP11_gp_anchor {
            identifier: span(anchor.identifier),
            point: span(anchor.public_key),
            curve: anchor.curve as sys::TC_EC_curve,
        };
        let mut leaf = MaybeUninit::uninit();
        // SAFETY: The workspace, budget and descriptor are exclusively borrowed.
        // The encoded store, anchor inputs and expected subject remain readable.
        let leaf = unsafe {
            status(sys::TC_SCP11_gp_store_authorize(
                span(self.encoded),
                self.count,
                &anchor,
                span(expected_subject),
                today,
                workspace.native_ptr(),
                &mut budget.0,
                leaf.as_mut_ptr(),
            ))?;
            leaf.assume_init()
        };
        Ok(AuthorizedGpPeer {
            public_key: borrowed_span(self.leaf, leaf.point)?,
            subject: borrowed_span(self.leaf, leaf.subject)?,
            serial: borrowed_span(self.leaf, leaf.serial)?,
            authorizations: optional_borrowed_span(self.leaf, leaf.authorizations)?.unwrap_or(&[]),
        })
    }
}

/// A provisioned GlobalPlatform trust anchor.
#[cfg(tc_capability = "scp11-gp-certificates-core")]
#[derive(Clone, Copy)]
pub struct GpAnchor<'a> {
    pub identifier: &'a [u8],
    pub public_key: &'a [u8],
    pub curve: Curve,
}

/// The key-agreement leaf of a validated GlobalPlatform chain.
#[cfg(tc_capability = "scp11-gp-certificates-core")]
pub struct AuthorizedGpPeer<'a> {
    public_key: &'a [u8],
    subject: &'a [u8],
    serial: &'a [u8],
    authorizations: &'a [u8],
}

#[cfg(tc_capability = "scp11-gp-certificates-core")]
impl<'a> AuthorizedGpPeer<'a> {
    /// SEC 1 point for the SCP11 handshake, subject to deployment revocation policy.
    pub const fn public_key(&self) -> &'a [u8] {
        self.public_key
    }

    pub const fn subject(&self) -> &'a [u8] {
        self.subject
    }

    pub const fn serial(&self) -> &'a [u8] {
        self.serial
    }

    /// Decode the leaf's BF20 restrictions for use in a card policy.
    pub fn authorization_rules(&self) -> Result<super::authorization::Authorizations<'a>, Error> {
        super::authorization::Authorizations::parse(self.authorizations)
    }

    /// BF20 contents to apply when evaluating command authorization.
    pub const fn authorizations(&self) -> &'a [u8] {
        self.authorizations
    }
}
