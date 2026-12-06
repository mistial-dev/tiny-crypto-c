// SPDX-License-Identifier: GPL-2.0-or-later
//! X.509 extension values and bounded readers.
//!
//! Supply the bytes in the extension's extnValue OCTET STRING. The decoders
//! preserve unknown OIDs and leave application policy to the caller.

#[cfg(tc_x509_extension_borrowed)]
use crate::borrowed_span;
use crate::tlv::Limits;
use crate::{span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

#[cfg(tc_x509_extension_cursor)]
mod cursor;
#[cfg(tc_x509_extension_cursor)]
pub use cursor::*;

fn read_native<R>(call: impl FnOnce(*mut R) -> sys::TC_TLV_result) -> Result<R, Error> {
    let mut output = MaybeUninit::uninit();
    status(call(output.as_mut_ptr()))?;
    Ok(unsafe { output.assume_init() })
}

#[cfg(any(
    tc_capability = "x509-extension-authority-key-id",
    tc_capability = "x509-extension-name-constraints",
    tc_capability = "x509-extension-policies"
))]
fn optional(input: &[u8], raw: sys::TC_bytes) -> Result<Option<&[u8]>, Error> {
    if raw.data.is_null() && raw.length == 0 {
        return Ok(None);
    }
    borrowed_span(input, raw).map(Some)
}

/// Decode the subject key identifier, preserving its arbitrary length.
#[cfg(tc_capability = "x509-extension-subject-key-id")]
pub fn subject_key_identifier(input: &[u8], limits: Limits) -> Result<&[u8], Error> {
    let identifier = read_native(|out| unsafe {
        sys::TC_X509_subject_key_identifier_read(span(input), &limits.into(), out)
    })?;
    borrowed_span(input, identifier)
}

/// Serial and GeneralNames contents for the authority certificate.
#[cfg(tc_capability = "x509-extension-authority-key-id")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityCertificate<'a> {
    pub issuer_names: &'a [u8],
    pub serial: &'a [u8],
    pub serial_negative: bool,
}

/// Key identifier or certificate reference supplied by the issuer.
#[cfg(tc_capability = "x509-extension-authority-key-id")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityKeyIdentifier<'a> {
    pub key_identifier: Option<&'a [u8]>,
    pub certificate: Option<AuthorityCertificate<'a>>,
}

#[cfg(tc_capability = "x509-extension-authority-key-id")]
pub fn authority_key_identifier(
    input: &[u8],
    limits: Limits,
) -> Result<AuthorityKeyIdentifier<'_>, Error> {
    let decoded = read_native(|out| unsafe {
        sys::TC_X509_authority_key_identifier_read(span(input), &limits.into(), out)
    })?;
    let certificate = match optional(input, decoded.issuer)? {
        Some(issuer_names) => Some(AuthorityCertificate {
            issuer_names,
            serial: borrowed_span(input, decoded.serial)?,
            serial_negative: decoded.serial_negative != 0,
        }),
        None => None,
    };
    Ok(AuthorityKeyIdentifier {
        key_identifier: optional(input, decoded.key_identifier)?,
        certificate,
    })
}

/// Encoded GeneralSubtrees contents of a name-constraints extension.
#[cfg(tc_capability = "x509-extension-name-constraints")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NameConstraints<'a> {
    pub permitted: Option<&'a [u8]>,
    pub excluded: Option<&'a [u8]>,
}

#[cfg(tc_capability = "x509-extension-name-constraints")]
pub fn name_constraints(input: &[u8], limits: Limits) -> Result<NameConstraints<'_>, Error> {
    let constraints = read_native(|out| unsafe {
        sys::TC_X509_name_constraints_read(span(input), &limits.into(), out)
    })?;
    Ok(NameConstraints {
        permitted: optional(input, constraints.permitted)?,
        excluded: optional(input, constraints.excluded)?,
    })
}

/// CA bit and optional maximum length of the subordinate CA path.
#[cfg(tc_capability = "x509-extension-basic-constraints")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BasicConstraints {
    pub ca: bool,
    pub path_length: Option<u32>,
}

#[cfg(tc_capability = "x509-extension-basic-constraints")]
pub fn basic_constraints(input: &[u8], limits: Limits) -> Result<BasicConstraints, Error> {
    let constraints = read_native(|out| unsafe {
        sys::TC_X509_basic_constraints_read(span(input), &limits.into(), out)
    })?;
    Ok(BasicConstraints {
        ca: constraints.ca != 0,
        path_length: (constraints.has_path_length != 0).then_some(constraints.path_length),
    })
}

/// One purpose carried by the KeyUsage bit string.
#[cfg(tc_capability = "x509-extension-key-usage")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum KeyPurpose {
    DigitalSignature,
    ContentCommitment,
    KeyEncipherment,
    DataEncipherment,
    KeyAgreement,
    CertificateSigning,
    CrlSigning,
    EncipherOnly,
    DecipherOnly,
}

/// Allowed uses decoded from the KeyUsage extension.
#[cfg(tc_capability = "x509-extension-key-usage")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyUsage(u16);

#[cfg(tc_capability = "x509-extension-key-usage")]
impl KeyUsage {
    pub fn contains(self, purpose: KeyPurpose) -> bool {
        self.0 & (1u16 << purpose as u8) != 0
    }
}

#[cfg(tc_capability = "x509-extension-key-usage")]
pub fn key_usage(input: &[u8], limits: Limits) -> Result<KeyUsage, Error> {
    read_native(|out| unsafe { sys::TC_X509_key_usage_read(span(input), &limits.into(), out) })
        .map(KeyUsage)
}

/// Counts used by certificate policy. Zero applies immediately.
#[cfg(tc_capability = "x509-extension-policy-constraints")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyConstraints {
    pub require_explicit_policy: Option<u32>,
    pub inhibit_policy_mapping: Option<u32>,
}

#[cfg(tc_capability = "x509-extension-policy-constraints")]
pub fn policy_constraints(input: &[u8], limits: Limits) -> Result<PolicyConstraints, Error> {
    let constraints = read_native(|out| unsafe {
        sys::TC_X509_policy_constraints_read(span(input), &limits.into(), out)
    })?;
    Ok(PolicyConstraints {
        require_explicit_policy: (constraints.has_require_explicit_policy != 0)
            .then_some(constraints.require_explicit_policy),
        inhibit_policy_mapping: (constraints.has_inhibit_policy_mapping != 0)
            .then_some(constraints.inhibit_policy_mapping),
    })
}

/// Storage for \`N\` borrowed extension OIDs.
#[cfg(any(
    tc_capability = "x509-extension-policies",
    tc_capability = "x509-extension-extended-key-usage"
))]
pub struct OidWorkspace<const N: usize> {
    slots: [MaybeUninit<sys::TC_bytes>; N],
}

#[cfg(any(
    tc_capability = "x509-extension-policies",
    tc_capability = "x509-extension-extended-key-usage"
))]
impl<const N: usize> OidWorkspace<N> {
    pub const fn new() -> Self {
        Self {
            slots: [const { MaybeUninit::uninit() }; N],
        }
    }
}

#[cfg(any(
    tc_capability = "x509-extension-policies",
    tc_capability = "x509-extension-extended-key-usage"
))]
impl<const N: usize> Default for OidWorkspace<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// A validated list of key-purpose identifiers borrowed from the extension.
#[cfg(tc_capability = "x509-extension-extended-key-usage")]
pub struct ExtendedKeyUsage<'input, 'scratch> {
    input: &'input [u8],
    oids: &'scratch [MaybeUninit<sys::TC_bytes>],
}

#[cfg(tc_capability = "x509-extension-extended-key-usage")]
impl<'input> ExtendedKeyUsage<'input, '_> {
    /// Iterate over the OID contents in their encoded order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Result<&'input [u8], Error>> + '_ {
        self.oids.iter().map(|oid| {
            let oid = unsafe { oid.assume_init_ref() };
            borrowed_span(
                self.input,
                sys::TC_bytes {
                    data: oid.data,
                    length: oid.length,
                },
            )
        })
    }
}

/// Decode every purpose in the extension into caller-owned OID slots.
#[cfg(tc_capability = "x509-extension-extended-key-usage")]
pub fn extended_key_usage<'input, 'scratch, const N: usize>(
    input: &'input [u8],
    limits: Limits,
    workspace: &'scratch mut OidWorkspace<N>,
) -> Result<ExtendedKeyUsage<'input, 'scratch>, Error> {
    let count = read_native(|count| unsafe {
        sys::TC_X509_extended_key_usage_read(
            span(input),
            &limits.into(),
            workspace.slots.as_mut_ptr().cast(),
            N,
            count,
        )
    })?;
    let oids = workspace.slots.get(..count).ok_or(Error::NativeFailure)?;
    Ok(ExtendedKeyUsage { input, oids })
}
