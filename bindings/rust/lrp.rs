// SPDX-License-Identifier: GPL-2.0-or-later
//! NXP AN12304 operations through the installed host library.
use super::{
    cipher::Direction,
    ffi,
    parse::{check, span, Error},
};

/// Evaluate high-first packed nibbles into a 16-byte result.
pub fn eval(
    key: &[u8; 16],
    index: u32,
    input: &[u8],
    nibbles: usize,
    finalize: bool,
) -> Result<[u8; 16], Error> {
    let mut output = [0; 16];
    // SAFETY: borrowed input and writable output live through this call.
    check(unsafe {
        ffi::TC_FFI_lrp_eval(
            span(key),
            index,
            span(input),
            nibbles,
            finalize.into(),
            output.as_mut_ptr(),
            output.len(),
        )
    })?;
    Ok(output)
}

/// Transform complete blocks starting at the caller's counter.
pub fn crypt(
    key: &[u8; 16],
    index: u32,
    counter: u32,
    direction: Direction,
    data: &mut [u8],
) -> Result<(), Error> {
    // SAFETY: the exclusive writable payload and key are disjoint.
    check(unsafe {
        ffi::TC_FFI_lrp_crypt(
            span(key),
            index,
            counter,
            direction as u32,
            data.as_mut_ptr(),
            data.len(),
        )
    })
}

/// Compute a full 16-byte LRP-CMAC.
pub fn cmac(key: &[u8; 16], index: u32, data: &[u8]) -> Result<[u8; 16], Error> {
    let mut output = [0; 16];
    // SAFETY: borrowed input and writable output live through this call.
    check(unsafe {
        ffi::TC_FFI_lrp_cmac(
            span(key),
            index,
            span(data),
            output.as_mut_ptr(),
            output.len(),
        )
    })?;
    Ok(output)
}
