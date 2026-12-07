// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use tiny_crypto_rust::kdf::kbkdf::{fixed_input_into, CounterWidth, HmacSha256};

fn known_answer() -> bool {
    let mut output = [0; 32];
    let mut fixed = [0; 32];
    let Ok(fixed) = fixed_input_into(b"session key", &[0; 16], output.len(), &mut fixed) else {
        return false;
    };
    let expected = [
        0x29, 0xd3, 0xdb, 0x82, 0x72, 0xc6, 0xaa, 0x62, 0x79, 0xac, 0x0f, 0xd7, 0x96, 0xd6, 0x1c,
        0x77, 0xf1, 0xda, 0xb4, 0xb3, 0x7d, 0x6d, 0x20, 0x6e, 0x1d, 0xbf, 0x27, 0x1f, 0xad, 0xd2,
        0x89, 0x6f,
    ];
    HmacSha256::counter_into(&[0x42; 32], CounterWidth::Bits32, &[], fixed, &mut output).is_ok()
        && output == expected
}

#[cfg(not(target_os = "none"))]
fn main() {
    assert!(known_answer());
}

// Call after the board runtime has set up the stack.
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn tc_kbkdf_counter_probe() -> u32 {
    u32::from(known_answer())
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
