// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! LDS data-group hashes.
//! Authenticate the CMS and identify each protocol input independently.
//!
//! Host modules: `ffi`, `parse`.

use super::parse::abi;
pub use super::parse::{Error, Verdict};
use super::{
    ffi,
    parse::{
        buffer, check as status_check, field, narrow, span, spans, verdict, ParseLimits, BAD_LAYOUT,
    },
};

/// Parsed fields borrow the input or the joined DER storage.
#[derive(Debug)]
pub struct SecurityObject<'a> {
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Encoded data group digest entries.
    pub hashes: &'a [u8],
    /// Version of the logical data structure, when present.
    pub lds_version: Option<&'a [u8]>,
    /// Unicode version declared by the logical data structure.
    pub unicode_version: Option<&'a [u8]>,
    /// One of the TC_FFI_SHA identifiers.
    pub algorithm: u32,
    /// Bit n-1 represents group n.
    pub groups: u16,
    /// Version number encoded in the LDS Security Object.
    pub version: u8,
}

/// Parse a DER LDSSecurityObject.
pub fn read<'a>(der: &'a [u8], limits: &mut ParseLimits) -> Result<SecurityObject<'a>, Error> {
    decode(der, None, limits)
}

/// Parse a complete CMS OCTET STRING. Pass empty storage for one chunk.
/// For multiple chunks the encoded input length always suffices.
pub fn read_content<'a>(
    octets: &'a [u8],
    joined: &'a mut [u8],
    limits: &mut ParseLimits,
) -> Result<SecurityObject<'a>, Error> {
    decode(octets, Some(joined), limits)
}

fn decode<'a>(
    input: &'a [u8],
    joined: Option<&'a mut [u8]>,
    limits: &mut ParseLimits,
) -> Result<SecurityObject<'a>, Error> {
    abi()?;
    let mut layout = [0; ffi::TC_FFI_LDS_LAYOUT as usize];
    let content = u32::from(joined.is_some());
    let scratch = joined.unwrap_or_default();
    // SAFETY: all four buffers are disjoint and live for this synchronous call.
    let status = unsafe {
        ffi::TC_FFI_lds_read(
            span(input),
            content,
            limits.native(),
            &mut limits.work,
            buffer(scratch),
            layout.as_mut_ptr(),
            layout.len(),
        )
    };
    status_check(status)?;
    let [copied, offset, size, hashes, length, lds, unicode, algorithm, groups, version] = layout;
    let error = BAD_LAYOUT;
    let storage = match copied {
        0 => input,
        1 => &*scratch,
        _ => return Err(error),
    };
    let encoded = field(storage, offset, size).ok_or(error)?;
    let versions = match version {
        0 => (None, None),
        1 => (
            Some(field(encoded, lds, 4).ok_or(error)?),
            Some(field(encoded, unicode, 6).ok_or(error)?),
        ),
        _ => return Err(error),
    };
    Ok(SecurityObject {
        encoded,
        hashes: field(encoded, hashes, length).ok_or(error)?,
        lds_version: versions.0,
        unicode_version: versions.1,
        algorithm: u32::try_from(algorithm).map_err(|_| error)?,
        groups: u16::try_from(groups).map_err(|_| error)?,
        version: narrow(version)?,
    })
}

impl<'a> SecurityObject<'a> {
    /// Look up a group by number in the original DER.
    pub fn hash(&self, group: u8, limits: &mut ParseLimits) -> Result<Option<&'a [u8]>, Error> {
        hash(self.encoded, group, limits)
    }

    /// Compare ordered bytes to the digest in the original DER.
    pub fn check(
        &self,
        group: u8,
        parts: &[&[u8]],
        limits: &mut ParseLimits,
    ) -> Result<Option<Verdict>, Error> {
        check(self.encoded, group, parts, limits)
    }
}

/// Find the recorded digest for a group. None means absent.
pub fn hash<'a>(
    der: &'a [u8],
    group: u8,
    limits: &mut ParseLimits,
) -> Result<Option<&'a [u8]>, Error> {
    abi()?;
    let mut range = [0; 2];
    // SAFETY: inputs remain borrowed and both output regions are separate.
    let status = unsafe {
        ffi::TC_FFI_lds_hash_find(
            span(der),
            group.into(),
            limits.native(),
            &mut limits.work,
            range.as_mut_ptr(),
            range.len(),
        )
    };
    match status {
        ffi::TC_FFI_OK => field(der, range[0], range[1]).map(Some).ok_or(BAD_LAYOUT),
        ffi::TC_FFI_END => Ok(None),
        other => Err(Error(other)),
    }
}

/// Compare the ordered parts to the group's digest. None means absent.
pub fn check(
    der: &[u8],
    group: u8,
    parts: &[&[u8]],
    limits: &mut ParseLimits,
) -> Result<Option<Verdict>, Error> {
    abi()?;
    if parts.len() > limits.max_elements.min(ffi::TC_FFI_LDS_MAX_PARTS as usize) {
        return Err(Error(ffi::TC_FFI_LIMIT));
    }
    let spans = spans(parts);
    let mut matched = 0;
    // SAFETY: all slices and descriptors stay live until return.
    let status = unsafe {
        ffi::TC_FFI_lds_hash_check(
            span(der),
            group.into(),
            spans.as_ptr(),
            spans.len(),
            limits.native(),
            &mut limits.work,
            &mut matched,
        )
    };
    match status {
        ffi::TC_FFI_OK => verdict(matched as usize).map(Some),
        ffi::TC_FFI_END => Ok(None),
        other => Err(Error(other)),
    }
}
