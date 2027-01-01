// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! The host client against a library with another ABI version. The included
//! stubs abort, so reaching any call past the version query fails the test.

use std::sync::atomic::{AtomicUsize, Ordering};

#[path = "../../bindings/rust/host.rs"]
pub mod host;

use host::parse::{Error, ParseLimits};
use host::{aamva, apdu, der, ffi, hashing, identity, lds, piv_link, siv, twic_ccl, x509_checks};

static VERSION_QUERIES: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub extern "C" fn TC_FFI_abi_version() -> u32 {
    VERSION_QUERIES.fetch_add(1, Ordering::Relaxed);
    ffi::TC_FFI_ABI_VERSION - 1
}

// One aborting definition of every other function, generated from `ffi.rs`.
include!(env!("TC_FFI_STUBS"));

fn main() {
    let mismatch = Error(ffi::TC_FFI_ERROR);
    let mut limits = ParseLimits {
        max_input: 64,
        max_value: 64,
        max_elements: 8,
        max_depth: 4,
        work: 64,
    };
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| assert_eq!(der::boolean(&[1, 1, 0]), Err(mismatch)));
        }
    });
    assert_eq!(aamva::find_subfile(b"@", b"DL"), Err(mismatch));
    assert_eq!(apdu::classify_status(0x9000).err(), Some(mismatch));
    assert_eq!(identity::NexgenUuid::encode(1), Err(mismatch));
    assert_eq!(lds::check(&[0x30, 0], 1, &[], &mut limits), Err(mismatch));
    assert_eq!(twic_ccl::contains(b"", &[0; 25], 1), Err(mismatch));
    let mut names = x509_checks::NameWorkspace::new().unwrap();
    assert_eq!(
        names.equal(&[0x30, 0], &[0x30, 0], &mut limits),
        Err(mismatch)
    );
    let link = piv_link::Link::new(|_, _| None, piv_link::Options::new(1));
    assert_eq!(link.err(), Some(mismatch));
    // Queries without a status report that nothing is available.
    assert_eq!(hashing::Algorithm::Sha256.digest_size(), None);
    assert!(!siv::can_seal(32));
    assert_eq!(VERSION_QUERIES.load(Ordering::Relaxed), 1);
}
