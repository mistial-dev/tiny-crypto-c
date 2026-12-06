// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[path = "support/aes128_kat.rs"]
mod aes128_kat;

use aes128_kat::known_answer;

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
