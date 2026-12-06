// SPDX-License-Identifier: GPL-2.0-or-later
use super::{borrowed_span, read_native, span, Limits};
#[cfg(tc_capability = "x509-extension-policies")]
use super::{optional, OidWorkspace};
use crate::{status, Error};
use core::iter::FusedIterator;
#[cfg(tc_capability = "x509-extension-policies")]
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

struct Cursor<'a, State> {
    input: &'a [u8],
    native: State,
    ended: bool,
}

impl<'a, State> Cursor<'a, State> {
    fn new(
        input: &'a [u8],
        init: impl FnOnce(*mut State) -> sys::TC_TLV_result,
    ) -> Result<Self, Error> {
        Ok(Self {
            input,
            native: read_native(init)?,
            ended: false,
        })
    }

    fn advance<Raw, View>(
        &mut self,
        next: unsafe extern "C" fn(*mut State, *mut Raw) -> sys::TC_TLV_result,
        view: impl FnOnce(&'a [u8], Raw) -> Result<View, Error>,
    ) -> Option<Result<View, Error>> {
        if self.ended {
            return None;
        }
        let mut output = MaybeUninit::uninit();
        let result = unsafe { next(&mut self.native, output.as_mut_ptr()) };
        if result == sys::TC_result_TC_RESULT_END {
            self.ended = true;
            return None;
        }
        let item = status(result).and_then(|()| view(self.input, unsafe { output.assume_init() }));
        self.ended = item.is_err();
        Some(item)
    }
}

#[cfg(any(
    tc_capability = "x509-extension-iterate",
    tc_capability = "x509-extension-policy-qualifiers"
))]
fn optional_input(input: Option<&[u8]>) -> sys::TC_bytes {
    input.map_or(
        sys::TC_bytes {
            data: core::ptr::null(),
            length: 0,
        },
        span,
    )
}

/// One certificate extension. The value is the contents of extnValue.
#[cfg(tc_capability = "x509-extension-iterate")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension<'a> {
    pub oid: &'a [u8],
    pub value: &'a [u8],
    pub critical: bool,
}

/// Read a complete Extensions SEQUENCE, or pass None for an absent sequence.
#[cfg(tc_capability = "x509-extension-iterate")]
pub struct Extensions<'a>(Cursor<'a, sys::TC_TLV_reader>);

#[cfg(tc_capability = "x509-extension-iterate")]
impl<'a> Extensions<'a> {
    pub fn new(input: Option<&'a [u8]>, limits: Limits) -> Result<Self, Error> {
        Cursor::new(input.unwrap_or_default(), |out| unsafe {
            sys::TC_X509_extensions_init(out, optional_input(input), &limits.into())
        })
        .map(Self)
    }
}

#[cfg(tc_capability = "x509-extension-iterate")]
impl<'a> Iterator for Extensions<'a> {
    type Item = Result<Extension<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .advance(sys::TC_X509_extension_next, |input, extension| {
                Ok(Extension {
                    oid: borrowed_span(input, extension.oid)?,
                    value: borrowed_span(input, extension.value)?,
                    critical: extension.critical != 0,
                })
            })
    }
}

#[cfg(tc_capability = "x509-extension-iterate")]
impl FusedIterator for Extensions<'_> {}

/// The two policy OIDs in one PolicyMappings entry.
#[cfg(tc_capability = "x509-extension-policy-mappings")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyMapping<'a> {
    pub issuer_policy: &'a [u8],
    pub subject_policy: &'a [u8],
}

#[cfg(tc_capability = "x509-extension-policy-mappings")]
pub struct PolicyMappings<'a>(Cursor<'a, sys::TC_TLV_reader>);

#[cfg(tc_capability = "x509-extension-policy-mappings")]
impl<'a> PolicyMappings<'a> {
    /// Open a nonempty PolicyMappings sequence.
    pub fn new(input: &'a [u8], limits: Limits) -> Result<Self, Error> {
        Cursor::new(input, |out| unsafe {
            sys::TC_X509_policy_mappings_init(out, span(input), &limits.into())
        })
        .map(Self)
    }
}

#[cfg(tc_capability = "x509-extension-policy-mappings")]
impl<'a> Iterator for PolicyMappings<'a> {
    type Item = Result<PolicyMapping<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .advance(sys::TC_X509_policy_mapping_next, |input, mapping| {
                Ok(PolicyMapping {
                    issuer_policy: borrowed_span(input, mapping.issuer_policy)?,
                    subject_policy: borrowed_span(input, mapping.subject_policy)?,
                })
            })
    }
}

#[cfg(tc_capability = "x509-extension-policy-mappings")]
impl FusedIterator for PolicyMappings<'_> {}

/// One policy identifier and its optional complete qualifiers SEQUENCE.
#[cfg(tc_capability = "x509-extension-policies")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy<'a> {
    pub oid: &'a [u8],
    pub qualifiers: Option<&'a [u8]>,
}

/// Bounded CertificatePolicies reader that checks for duplicate OIDs.
#[cfg(tc_capability = "x509-extension-policies")]
pub struct Policies<'a, 'scratch> {
    cursor: Cursor<'a, sys::TC_X509_policy_reader>,
    scratch: PhantomData<&'scratch mut [MaybeUninit<sys::TC_bytes>]>,
}

#[cfg(tc_capability = "x509-extension-policies")]
impl<'a, 'scratch> Policies<'a, 'scratch> {
    /// Open a nonempty policy list. Reserve one slot per policy.
    pub fn new<const N: usize>(
        input: &'a [u8],
        limits: Limits,
        workspace: &'scratch mut OidWorkspace<N>,
    ) -> Result<Self, Error> {
        let cursor = Cursor::new(input, |out| unsafe {
            sys::TC_X509_policies_init(
                out,
                span(input),
                &limits.into(),
                workspace.slots.as_mut_ptr().cast(),
                N,
            )
        })?;
        Ok(Self {
            cursor,
            scratch: PhantomData,
        })
    }
}

#[cfg(tc_capability = "x509-extension-policies")]
impl<'a> Iterator for Policies<'a, '_> {
    type Item = Result<Policy<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.cursor
            .advance(sys::TC_X509_policy_next, |input, policy| {
                Ok(Policy {
                    oid: borrowed_span(input, policy.oid)?,
                    qualifiers: optional(input, policy.qualifiers)?,
                })
            })
    }
}

#[cfg(tc_capability = "x509-extension-policies")]
impl FusedIterator for Policies<'_, '_> {}

/// One qualifier identifier and full DER value under that identifier.
#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyQualifier<'a> {
    pub oid: &'a [u8],
    pub value: &'a [u8],
}

#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
pub struct PolicyQualifiers<'a>(Cursor<'a, sys::TC_TLV_reader>);

#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
impl<'a> PolicyQualifiers<'a> {
    /// Open a qualifier sequence, or pass None for absent qualifiers.
    pub fn new(input: Option<&'a [u8]>, limits: Limits) -> Result<Self, Error> {
        Cursor::new(input.unwrap_or_default(), |out| unsafe {
            sys::TC_X509_policy_qualifiers_init(out, optional_input(input), &limits.into())
        })
        .map(Self)
    }
}

#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
impl<'a> Iterator for PolicyQualifiers<'a> {
    type Item = Result<PolicyQualifier<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .advance(sys::TC_X509_policy_qualifier_next, |input, qualifier| {
                Ok(PolicyQualifier {
                    oid: borrowed_span(input, qualifier.oid)?,
                    value: borrowed_span(input, qualifier.value)?,
                })
            })
    }
}

#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
impl FusedIterator for PolicyQualifiers<'_> {}
