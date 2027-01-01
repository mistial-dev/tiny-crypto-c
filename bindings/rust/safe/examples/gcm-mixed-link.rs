// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use tiny_crypto_rust::aead::gcm::{Aes128, Aes256, Nonce, Tag, TagLength};

fn known_answers() -> bool {
    let iv = [0; 12];
    let Ok(nonce) = Nonce::new(&iv) else {
        return false;
    };
    let mut payload = [0; 16];
    let sealer = Aes128::new(&[0; 16]);
    let Ok(tag) = sealer.seal_in_place(nonce, &[], &mut payload, TagLength::FULL) else {
        return false;
    };
    let expected_tag = [
        0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd,
        0xdf,
    ];
    if tag.as_bytes() != expected_tag {
        return false;
    }

    let mut ciphertext = [
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d,
        0x18,
    ];
    let Ok(tag) = Tag::from_bytes(&[
        0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9,
        0x19,
    ]) else {
        return false;
    };
    Aes256::new(&[0; 32])
        .open_in_place(nonce, &[], &mut ciphertext, &tag, TagLength::FULL)
        .is_ok()
        && ciphertext == [0; 16]
}

#[cfg(not(target_os = "none"))]
fn main() {
    assert!(known_answers());
}

// Call from a board runtime or a debugger after setting up the stack.
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn tc_gcm_mixed_probe() -> u32 {
    u32::from(known_answers())
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
