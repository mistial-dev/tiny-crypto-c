// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use tiny_crypto_rust::rsa::{rsa2048::pkcs1v15::Sha256, WorkBudget};

fn known_answer() -> bool {
    let digest = [0x42; 32];
    let mut representative = [0; 256];
    let mut budget = WorkBudget::new(Sha256::encode_work());
    let prefix = b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20";
    Sha256::encode(&digest, &mut representative, &mut budget).is_ok()
        && representative[..2] == [0, 1]
        && representative[2..204].iter().all(|&byte| byte == 0xff)
        && representative[204] == 0
        && representative[205..224] == *prefix
        && representative[224..] == digest
        && budget.remaining() == 0
}

#[cfg(not(target_os = "none"))]
fn main() {
    assert!(known_answer());
}

// Call after the board runtime has set up the stack.
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn tc_rsa_v15_probe() -> u32 {
    u32::from(known_answer())
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
