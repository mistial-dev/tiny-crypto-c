// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use tiny_crypto_rust::{
    rsa::{
        rsa2048::{pkcs1v15::Sha256, PreparedPublicKey, PublicKey},
        WorkBudget,
    },
    Error,
};

fn rejects_invalid_signature() -> Result<bool, Error> {
    let modulus = [0xff; 256];
    let key = PublicKey::from_components(&modulus, &[1, 0, 1])?;
    let mut cache = [0; PreparedPublicKey::cache_words()];
    let mut scratch = [0; Sha256::verify_workspace_words()];
    let mut work = WorkBudget::new(PreparedPublicKey::prepare_work());
    let prepared = PreparedPublicKey::prepare(&key, &mut cache, &mut scratch, &mut work)?;
    let mut work = WorkBudget::new(Sha256::verify_prepared_work(&prepared));
    let result = Sha256::verify_prepared(&prepared, &[0; 32], &[0; 256], &mut scratch, &mut work);
    Ok(result == Err(Error::Invalid) && work.remaining() == 0)
}

#[cfg(not(target_os = "none"))]
fn main() {
    assert_eq!(rejects_invalid_signature(), Ok(true));
}

#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn tc_rsa_v15_prepared_probe() -> u32 {
    u32::from(rejects_invalid_signature() == Ok(true))
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
