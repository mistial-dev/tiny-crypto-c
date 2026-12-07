// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]

#[path = "support/aes128_kat.rs"]
mod aes128_kat;

/// Run the AES-128 known-answer check from the board runtime.
#[no_mangle]
pub extern "C" fn tc_rust_pico_aes128() -> u32 {
    u32::from(aes128_kat::known_answer())
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
