// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! PIV and TWIC Security Object parsing.
//!
//! Host modules: `ffi`, `parse`.

use super::parse::abi;
pub use super::parse::{ContainerEncoding as Encoding, Error};
use super::{
    ffi,
    parse::{check, field, narrow, span, BAD_LAYOUT},
};

/// Parsed fields borrow the original bytes. Authenticate the CMS before trusting the map.
#[derive(Debug)]
pub struct SecurityObject<'a> {
    /// Mapping from card object identifiers to signed data groups.
    pub mapping: &'a [u8],
    /// CMS encoding carrying the signed digest list.
    pub cms: &'a [u8],
    /// Bit n-1 represents group n.
    pub groups: u16,
}

impl Encoding {
    /// Read the data-group map and opaque CMS.
    pub fn read(self, encoded: &[u8]) -> Result<SecurityObject<'_>, Error> {
        abi()?;
        let mut layout = [0usize; 5];
        // SAFETY: the input and disjoint output stay live for the synchronous call.
        let status = unsafe {
            ffi::TC_FFI_piv_security_read(
                span(encoded),
                self as u32,
                layout.as_mut_ptr(),
                layout.len(),
            )
        };
        check(status)?;
        let [start, len, cms, size, groups] = layout;
        let part = |offset, count| field(encoded, offset, count).ok_or(BAD_LAYOUT);
        Ok(SecurityObject {
            mapping: part(start, len)?,
            cms: part(cms, size)?,
            groups: narrow(groups)?,
        })
    }

    /// Return None when the parsed mapping omits this container.
    pub fn find_group(self, encoded: &[u8], container: u16) -> Result<Option<u8>, Error> {
        abi()?;
        let mut group = 0;
        // SAFETY: the input stays live and group is a separate writable value.
        let status = unsafe {
            ffi::TC_FFI_piv_security_group_find(
                span(encoded),
                self as u32,
                container.into(),
                &mut group,
            )
        };
        match status {
            ffi::TC_FFI_OK => u8::try_from(group).map(Some).map_err(|_| BAD_LAYOUT),
            ffi::TC_FFI_END => Ok(None),
            other => Err(Error(other)),
        }
    }
}
