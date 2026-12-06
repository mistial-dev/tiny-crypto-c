// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_cms_prehashed_signer_path)]

use core::ptr::{null, null_mut};
use tiny_crypto_c_sys as sys;

#[test]
fn links_standalone_signer_path() {
    // Null inputs make the native entry point stop at its argument check.
    let result = unsafe {
        sys::TC_CMS_signer_path_build(null(), null(), null(), null(), null_mut(), null_mut())
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_ERROR);
}
