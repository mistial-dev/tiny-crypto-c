// SPDX-License-Identifier: GPL-2.0-or-later
//! Raw DER readers used by the certificate and CMS paths.

use crate::*;

// AlgorithmIdentifier for sha256WithRSAEncryption with NULL parameters.
const ALGORITHM: [u8; 15] = [
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];

fn span(data: &[u8]) -> TC_bytes {
    TC_bytes {
        data: data.as_ptr(),
        length: data.len(),
    }
}

fn empty() -> TC_bytes {
    TC_bytes {
        data: core::ptr::null(),
        length: 0,
    }
}

#[test]
fn algorithm_identifier_borrows_the_encoding() {
    let mut algorithm = TC_DER_algorithm {
        oid: empty(),
        parameters: empty(),
    };
    // SAFETY: The input outlives the views and the output is distinct.
    let status = unsafe { TC_DER_algorithm_identifier(span(&ALGORITHM), &mut algorithm) };
    assert_eq!(status, TC_result_TC_RESULT_OK);
    assert_eq!(algorithm.oid.data, ALGORITHM[4..].as_ptr());
    assert_eq!(algorithm.oid.length, 9);
    assert_eq!(algorithm.parameters.length, 2);
}

#[test]
fn truncated_algorithm_identifier_leaves_output() {
    let mut algorithm = TC_DER_algorithm {
        oid: empty(),
        parameters: empty(),
    };
    for length in 0..ALGORITHM.len() {
        // SAFETY: As above, over a prefix of the input.
        let status =
            unsafe { TC_DER_algorithm_identifier(span(&ALGORITHM[..length]), &mut algorithm) };
        assert_ne!(status, TC_result_TC_RESULT_OK);
        assert!(algorithm.oid.data.is_null());
    }
}
