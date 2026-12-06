// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use tiny_crypto_rust::rsa::{
    pss::{Pss, Sha256},
    WorkBudget,
};

fn known_answer() -> bool {
    type Encoder = Pss<256, Sha256, Sha256>;
    let digest = [0x42; 32];
    let salt = [0xa3; 32];
    let mut representative = [0; 256];
    let Ok(required) = Encoder::encode_work(salt.len()) else {
        return false;
    };
    let mut budget = WorkBudget::new(required);
    Encoder::encode(&digest, &salt, &mut representative, &mut budget).is_ok()
        && representative[..8] == [0x2b, 0x13, 0xa9, 0x7b, 0x16, 0x76, 0x28, 0x27]
        && representative[255] == 0xbc
        && budget.remaining() == 0
}

#[cfg(not(target_os = "none"))]
fn main() {
    assert!(known_answer());
}

#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn tc_rsa_pss_probe() -> u32 {
    u32::from(known_answer())
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
