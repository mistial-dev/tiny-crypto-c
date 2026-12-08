// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow the data-group map and CMS value from a PIV or TWIC Security Object.

use super::{read_status, ContainerEncoding};
use crate::{borrowed_span, span, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

/// One container and its corresponding LDS data group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MappingEntry {
    /// LDS data group number, in the range 1 through 16.
    pub group: u8,
    /// The two-byte card container identifier.
    pub container_id: u16,
}

/// The validated mapping field of a Security Object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataGroupMap<'a> {
    encoded: &'a [u8],
    groups: u16,
}

impl<'a> DataGroupMap<'a> {
    /// The original encoded `BA` value.
    pub const fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// The mask of present groups. Bit zero represents group 1.
    pub const fn group_mask(&self) -> u16 {
        self.groups
    }

    /// Visit all entries in card order.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = MappingEntry> + 'a {
        let encoded = self.encoded;
        (0..self.groups.count_ones() as usize).map(move |index| {
            let mut entry = MaybeUninit::uninit();
            // Native validation admits one distinct group bit per record.
            // The immutable map therefore ends at the same index as the
            // native END result. Every index visited here must return OK.
            let result = unsafe {
                ffi::tc_piv_security_mapping_at(span(encoded), index, entry.as_mut_ptr())
            };
            assert_eq!(result, ffi::TC_result_TC_RESULT_OK);
            let entry = unsafe { entry.assume_init() };
            MappingEntry {
                group: entry.group,
                container_id: entry.container,
            }
        })
    }

    /// Find the data group mapped to a container identifier.
    pub fn group_for(&self, container_id: u16) -> Option<u8> {
        let object = ffi::TC_PIV_security_object {
            mapping: span(self.encoded),
            cms: span(&[]),
            groups: self.groups,
        };
        let mut group = 0;
        // The native parser validated the map. The backing bytes remain immutable.
        let result = unsafe { ffi::tc_piv_security_group_find(&object, container_id, &mut group) };
        (result == ffi::TC_result_TC_RESULT_OK).then_some(group as u8)
    }
}

/// The structurally valid fields of a Security Object.
///
/// Authenticate the CMS and reconcile its LDS group numbers before using the
/// map to check a card object's digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityObject<'a> {
    pub mapping: DataGroupMap<'a>,
    /// The encoded CMS value of the `BB` field.
    pub cms: &'a [u8],
}

impl<'a> SecurityObject<'a> {
    /// Check the tag sequence and map entries and borrow the original values.
    ///
    /// ```no_run
    /// use tiny_crypto_rust::{
    ///     piv::objects::{security::SecurityObject, ContainerEncoding},
    ///     Error,
    /// };
    ///
    /// fn inspect_group(response: &[u8], container_id: u16) -> Result<Option<u8>, Error> {
    ///     let object = SecurityObject::read(response, ContainerEncoding::Container)?;
    ///     Ok(object.mapping.group_for(container_id))
    /// }
    /// ```
    pub fn read(input: &'a [u8], encoding: ContainerEncoding) -> Result<Self, Error> {
        let encoding = match encoding {
            ContainerEncoding::Contents => ffi::TC_PIV_security_encoding_TC_PIV_SECURITY_CONTENTS,
            ContainerEncoding::Container => ffi::TC_PIV_security_encoding_TC_PIV_SECURITY_CONTAINER,
        };
        let mut raw = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and raw is a separate writable value.
        read_status(unsafe { ffi::TC_PIV_security_read(span(input), encoding, raw.as_mut_ptr()) })?;
        // SAFETY: the reader initializes raw on success.
        let raw = unsafe { raw.assume_init() };
        Ok(Self {
            mapping: DataGroupMap {
                encoded: borrowed_span(input, raw.mapping)?,
                groups: raw.groups,
            },
            cms: borrowed_span(input, raw.cms)?,
        })
    }
}
