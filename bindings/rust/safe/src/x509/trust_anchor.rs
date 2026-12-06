// SPDX-License-Identifier: GPL-2.0-or-later
//! Read configured trust anchors and their normalized certificate path controls.
//!
//! Load anchors from a trusted source. These readers check encoding and policy
//! fields. The application decides which anchors to trust.

#[cfg(tc_capability = "x509-trust-anchor-from-certificate")]
use super::cursor::read_native;
#[cfg(tc_x509_anchor_list)]
use super::cursor::Cursor;
use super::{CertificateWorkspace, PublicKey};
use crate::der_algorithm::optional_span;
use crate::tlv::Limits;
use crate::{span, Error};
#[cfg(tc_x509_anchor_list)]
use core::{iter::FusedIterator, marker::PhantomData};
use tiny_crypto_c_sys as sys;

/// The path policy flags attached to an anchor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyFlags {
    pub require_explicit_policy: bool,
    pub inhibit_mapping: bool,
    pub inhibit_any_policy: bool,
}

/// Fields of CertPathControls that replace the corresponding certificate values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplacedControls {
    pub policy_set: bool,
    pub policy_flags: bool,
    pub name_constraints: bool,
    pub path_length: bool,
}

/// A borrowed trust anchor and its normalized path rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustAnchor<'a> {
    /// A complete DER Name. A TrustAnchorInfo without certPath has no subject.
    pub subject: Option<&'a [u8]>,
    pub public_key: PublicKey<'a>,
    pub key_identifier: Option<&'a [u8]>,
    pub title: Option<&'a str>,
    pub title_language: Option<&'a str>,
    /// GeneralSubtrees contents. The SEQUENCE headers are omitted.
    pub permitted_subtrees: Option<&'a [u8]>,
    pub excluded_subtrees: Option<&'a [u8]>,
    /// The contents of the normalized CertificatePolicies sequence.
    pub policy_set: Option<&'a [u8]>,
    pub policy_flags: PolicyFlags,
    /// Maximum non-self-issued intermediates below the anchor.
    pub path_length: Option<usize>,
    pub allows_crl_signing: bool,
    pub replaced_controls: ReplacedControls,
    /// TrustAnchorInfo and certificate extension sequences, without their headers.
    pub extensions: Option<&'a [u8]>,
    pub certificate_extensions: Option<&'a [u8]>,
}

fn text(input: &[u8], raw: sys::TC_bytes) -> Result<Option<&str>, Error> {
    optional_span(input, raw)?
        .map(|bytes| core::str::from_utf8(bytes).map_err(|_| Error::NativeFailure))
        .transpose()
}

fn anchor(input: &[u8], raw: sys::TC_X509_store_anchor) -> Result<TrustAnchor<'_>, Error> {
    let flags = raw.policy_flags;
    let replaced = raw.replaced_controls;
    Ok(TrustAnchor {
        subject: optional_span(input, raw.trust.name)?,
        public_key: PublicKey::from_native(input, raw.trust.public_key)?,
        key_identifier: optional_span(input, raw.key_id)?,
        title: text(input, raw.title)?,
        title_language: text(input, raw.title_language)?,
        permitted_subtrees: optional_span(input, raw.names.permitted)?,
        excluded_subtrees: optional_span(input, raw.names.excluded)?,
        policy_set: optional_span(input, raw.policy_set)?,
        policy_flags: PolicyFlags {
            require_explicit_policy: flags & sys::TC_X509_PATH_REQUIRE_EXPLICIT_POLICY != 0,
            inhibit_mapping: flags & sys::TC_X509_PATH_INHIBIT_MAPPING != 0,
            inhibit_any_policy: flags & sys::TC_X509_PATH_INHIBIT_ANY_POLICY != 0,
        },
        path_length: (raw.has_path_len != 0).then_some(raw.path_len),
        allows_crl_signing: raw.usage & sys::TC_X509_ANCHOR_USAGE_CRL_SIGN != 0,
        replaced_controls: ReplacedControls {
            policy_set: replaced & sys::TC_X509_ANCHOR_REPLACED_POLICY_SET != 0,
            policy_flags: replaced & sys::TC_X509_ANCHOR_REPLACED_POLICY_FLAGS != 0,
            name_constraints: replaced & sys::TC_X509_ANCHOR_REPLACED_NAMES != 0,
            path_length: replaced & sys::TC_X509_ANCHOR_REPLACED_PATH_LEN != 0,
        },
        extensions: optional_span(input, raw.extensions)?,
        certificate_extensions: optional_span(input, raw.certificate_extensions)?,
    })
}

/// Iterate an RFC 5914 TrustAnchorList.
///
/// Scratch stays exclusively borrowed while the iterator is in use. A
/// returned anchor borrows the input and can outlive the iterator.
#[cfg(tc_x509_anchor_list)]
pub struct TrustAnchors<'a, 'scratch> {
    cursor: Cursor<'a, sys::TC_X509_trust_anchor_reader>,
    workspace: PhantomData<&'scratch mut sys::TC_X509_workspace>,
}

#[cfg(tc_x509_anchor_list)]
impl<'a, 'scratch> TrustAnchors<'a, 'scratch> {
    /// Open a complete nonempty DER list. Consume it to check every anchor.
    ///
    /// A choice omitted from the build returns `Error::Unsupported`.
    pub fn new<const DEPTH: usize, const EXTENSIONS: usize>(
        input: &'a [u8],
        limits: Limits,
        workspace: &'scratch mut CertificateWorkspace<DEPTH, EXTENSIONS>,
    ) -> Result<Self, Error> {
        let descriptor = workspace.bind_anchor_reader();
        let cursor = Cursor::new(input, |out| unsafe {
            sys::TC_X509_trust_anchor_list_init(out, span(input), &limits.into(), descriptor)
        })?;
        Ok(Self {
            cursor,
            workspace: PhantomData,
        })
    }
}

#[cfg(tc_x509_anchor_list)]
impl<'a> Iterator for TrustAnchors<'a, '_> {
    type Item = Result<TrustAnchor<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.cursor.advance(sys::TC_X509_trust_anchor_next, anchor)
    }
}

#[cfg(tc_x509_anchor_list)]
impl FusedIterator for TrustAnchors<'_, '_> {}

/// Read a certificate from a trusted source and normalize its anchor controls.
#[cfg(tc_capability = "x509-trust-anchor-from-certificate")]
pub fn from_certificate_der<'a, const DEPTH: usize, const EXTENSIONS: usize>(
    input: &'a [u8],
    limits: Limits,
    workspace: &mut CertificateWorkspace<DEPTH, EXTENSIONS>,
) -> Result<TrustAnchor<'a>, Error> {
    let limits = limits.into();
    let native_workspace = workspace.native();
    let certificate = read_native(|out| unsafe {
        sys::tc_x509_read(span(input), &limits, &native_workspace, out)
    })
    .map_err(|error| {
        if error == Error::Truncated {
            Error::Invalid
        } else {
            error
        }
    })?;
    let output = read_native(|out| unsafe {
        sys::TC_X509_store_anchor_from_certificate(&certificate, &limits, &native_workspace, out)
    })?;
    anchor(input, output)
}
