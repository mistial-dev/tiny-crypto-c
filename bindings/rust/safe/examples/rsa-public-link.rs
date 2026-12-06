// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use tiny_crypto_rust::rsa::{rsa2048::PublicKey, WorkBudget};

fn known_answer() -> bool {
    // For this arithmetic test, (-2)^3 mod n = n-8.
    let modulus = [0xff; 256];
    let mut value = modulus;
    value[255] -= 2;
    let mut expected = modulus;
    expected[255] -= 8;
    let Ok(key) = PublicKey::from_components(&modulus, &[3]) else {
        return false;
    };
    let mut work = WorkBudget::new(key.raw_work());
    let mut output = [0; 256];
    let mut scratch = [0; PublicKey::raw_workspace_words()];
    key.apply_raw(&value, &mut output, &mut scratch, &mut work)
        .is_ok()
        && output == expected
        && work.remaining() == 0
}

#[cfg(not(target_os = "none"))]
fn main() {
    assert!(known_answer());
}

// Call after the board runtime has set up the stack.
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn tc_rsa_public_probe() -> u32 {
    u32::from(known_answer())
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
