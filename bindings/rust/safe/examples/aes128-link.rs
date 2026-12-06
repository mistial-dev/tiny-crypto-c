// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use tiny_crypto_rust::block::Aes128;

fn known_answer() -> bool {
    let key = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    let plaintext = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let expected = [
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5,
        0x5a,
    ];
    let Ok(schedule) = Aes128::new(&key) else {
        return false;
    };
    let mut block = plaintext;
    if schedule.encrypt_block(&mut block).is_err() || block != expected {
        return false;
    }
    #[cfg(tc_capability = "aes128-block-decrypt")]
    return schedule.decrypt_block(&mut block).is_ok() && block == plaintext;
    #[cfg(not(tc_capability = "aes128-block-decrypt"))]
    true
}

#[cfg(not(target_os = "none"))]
fn main() {
    assert!(known_answer());
}

// This entry point exercises the native archive in a bare-metal link. It is
// called by a debugger or a separate board runtime with a configured stack.
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn tc_aes128_probe() -> u32 {
    u32::from(known_answer())
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
