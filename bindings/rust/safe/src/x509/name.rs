// SPDX-License-Identifier: GPL-2.0-or-later
//! Distinguished Names, alternative names, and name constraints.
//!
//! Readers borrow the DER bytes. Consume a reader through its last item to
//! check the complete sequence. Comparison functions use the same bounded
//! matching rules as the C library.

#[cfg(tc_x509_name_reader)]
mod reader;
#[cfg(tc_x509_name_reader)]
pub use reader::*;

#[cfg(any(
    tc_x509_crl_prepare,
    tc_capability = "x509-name-equal",
    tc_capability = "x509-name-within",
    tc_capability = "x509-name-general-within",
    tc_capability = "x509-name-constraints-check"
))]
mod compare;
#[cfg(any(
    tc_x509_crl_prepare,
    tc_capability = "x509-name-equal",
    tc_capability = "x509-name-within",
    tc_capability = "x509-name-general-within",
    tc_capability = "x509-name-constraints-check"
))]
pub use compare::*;

/// ASN.1 choice in a GeneralName.
#[cfg(tc_x509_general_name)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum GeneralNameKind {
    OtherName = 0,
    Rfc822Name = 1,
    DnsName = 2,
    X400Address = 3,
    DirectoryName = 4,
    EdiPartyName = 5,
    Uri = 6,
    IpAddress = 7,
    RegisteredId = 8,
}

/// A GeneralName choice and the bytes inside its context-specific tag.
///
/// For directoryName, these bytes contain a complete DER Name. In a
/// subtree, an IP value contains the address followed by its mask.
#[cfg(tc_x509_general_name)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneralNameValue<'a> {
    pub kind: GeneralNameKind,
    pub contents: &'a [u8],
}

/// A subtree base and its optional distances.
#[cfg(any(
    tc_capability = "x509-name-subtree-read",
    tc_capability = "x509-name-general-within"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubtreeValue<'a> {
    pub base: GeneralNameValue<'a>,
    pub minimum: u32,
    pub maximum: Option<u32>,
}
