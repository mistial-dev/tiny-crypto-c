// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use core::num::NonZeroUsize;
use tiny_crypto_rust::{
    rsa::{rsa2048::RawPrivateKey, WorkBudget},
    Entropy, EntropyError, Error,
};

struct ProbeBlinding;

impl Entropy for ProbeBlinding {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        bytes.fill(0);
        *bytes.last_mut().ok_or(EntropyError)? = 2;
        Ok(())
    }
}

fn known_answer() -> Result<bool, Error> {
    // Zero remains zero under any positive RSA exponent.
    let key = RawPrivateKey::from_components(&[0xff; 256], &[3], &[1])?;
    let attempts = NonZeroUsize::MIN;
    let mut budget = WorkBudget::new(key.raw_work(attempts)?);
    let mut output = [0xff; 256];
    let mut scratch = [0; RawPrivateKey::raw_workspace_words()];
    key.apply_raw(
        &[0; 256],
        &mut output,
        &mut scratch,
        &mut budget,
        attempts,
        &mut ProbeBlinding,
    )?;
    Ok(output == [0; 256] && budget.remaining() == 0)
}

#[cfg(not(target_os = "none"))]
fn main() {
    assert_eq!(known_answer(), Ok(true));
}

#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn tc_rsa_private_probe() -> u32 {
    u32::from(known_answer() == Ok(true))
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
