// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::path::Path;

const SHA256: u32 = 3;
const P256: u32 = 256;
const OK: i32 = 0;
const LIMIT: i32 = 2;
const UNSUPPORTED: i32 = 3;
const INVALID: i32 = 4;

#[repr(C)]
struct Workspace {
    data: *mut c_void,
    capacity: usize,
}

unsafe extern "C" {
    fn TC_FFI_abi_version() -> u32;
    fn TC_FFI_workspace_layout_matches(size: usize, capacity_offset: usize) -> u32;
    fn TC_FFI_digest_size(algorithm: u32) -> usize;
    fn TC_FFI_digest(
        algorithm: u32,
        data: *const u8,
        size: usize,
        out: *mut u8,
        capacity: usize,
    ) -> i32;
    fn TC_FFI_ecdsa_workspace_size(curve: u32) -> usize;
    fn TC_FFI_ecdsa_workspace_alignment(curve: u32) -> usize;
    fn TC_FFI_ecdsa_verify(
        curve: u32,
        key: *const u8,
        key_size: usize,
        digest: *const u8,
        digest_size: usize,
        signature: *const u8,
        signature_size: usize,
        workspace: *const Workspace,
    ) -> i32;
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert!(value.len() % 2 == 0 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn check_digest(enabled: bool) {
    let input = b"abc";
    let mut output = [0xa5; 32];
    let digest = |out: &mut [u8]| unsafe {
        TC_FFI_digest(
            SHA256,
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    let size = unsafe { TC_FFI_digest_size(SHA256) };
    if !enabled {
        assert_eq!(size, 0);
        assert_eq!(digest(&mut output), UNSUPPORTED);
        assert_eq!(output, [0xa5; 32]);
        return;
    }

    assert_eq!(size, output.len());
    assert_eq!(digest(&mut output[..size - 1]), LIMIT);
    assert_eq!(output, [0xa5; 32]);
    assert_eq!(digest(&mut output), OK);
    assert_eq!(
        output.as_slice(),
        decode_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}

fn check_ecdsa(enabled: bool, key: &[u8], digest: &[u8], mut signature: Vec<u8>) {
    let size = unsafe { TC_FFI_ecdsa_workspace_size(P256) };
    let alignment = unsafe { TC_FFI_ecdsa_workspace_alignment(P256) };
    let verify = |signature: &[u8], storage: &mut [u8]| {
        let workspace = Workspace {
            data: storage.as_mut_ptr().cast(),
            capacity: storage.len(),
        };
        unsafe {
            TC_FFI_ecdsa_verify(
                P256,
                key.as_ptr(),
                key.len(),
                digest.as_ptr(),
                digest.len(),
                signature.as_ptr(),
                signature.len(),
                &workspace,
            )
        }
    };

    if !enabled {
        assert_eq!((size, alignment), (0, 0));
        let mut scratch = [0xa5];
        assert_eq!(verify(&signature, &mut scratch), UNSUPPORTED);
        assert_eq!(scratch, [0xa5]);
        return;
    }

    assert!(size > 0 && alignment.is_power_of_two());
    let mut scratch = vec![0; size.checked_add(alignment - 1).unwrap()];
    let offset = scratch.as_mut_ptr().align_offset(alignment);
    let storage = &mut scratch[offset..offset + size];
    assert_eq!(verify(&signature, storage), OK);
    // The RFC 6979 sample still has two in-range scalars after this change.
    *signature.last_mut().unwrap() ^= 1;
    assert_eq!(verify(&signature, storage), INVALID);
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    assert_eq!(
        args.len(),
        5,
        "expected library, mode, key, digest and signature"
    );
    let library = Path::new(&args[0]);
    assert!(library.is_absolute() && library.is_file());
    let enabled = match args[1].to_str() {
        Some("enabled") => true,
        Some("disabled") => false,
        _ => panic!("expected enabled or disabled"),
    };
    let key = decode_hex(args[2].to_str().unwrap());
    let digest = decode_hex(args[3].to_str().unwrap());
    let signature = decode_hex(args[4].to_str().unwrap());

    assert_eq!(unsafe { TC_FFI_abi_version() }, 1);
    let size = size_of::<Workspace>();
    let capacity_offset = offset_of!(Workspace, capacity);
    assert_eq!(
        unsafe { TC_FFI_workspace_layout_matches(size, capacity_offset) },
        1
    );
    assert_eq!(
        unsafe { TC_FFI_workspace_layout_matches(size + 1, capacity_offset) },
        0
    );
    check_digest(enabled);
    check_ecdsa(enabled, &key, &digest, signature);
}
