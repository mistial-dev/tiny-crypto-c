// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use tiny_crypto_rust::{
    drbg::{ctr::Aes128, Options, PredictionResistance::Automatic},
    Entropy, EntropyError,
};

// CAVP DRBGVS CTR AES-128 no df, no_reseed, COUNT = 0.
struct VectorEntropy;

impl Entropy for VectorEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        let seed = [
            0xce, 0x50, 0xf3, 0x3d, 0xa5, 0xd4, 0xc1, 0xd3, 0xd4, 0x0, 0x4e, 0xb3, 0x52, 0x44,
            0xb7, 0xf2, 0xcd, 0x7f, 0x2e, 0x50, 0x76, 0xfb, 0xf6, 0x78, 0xa, 0x7f, 0xf6, 0x34,
            0xb2, 0x49, 0xa5, 0xfc,
        ];
        if output.len() != seed.len() {
            return Err(EntropyError);
        }
        output.copy_from_slice(&seed);
        Ok(())
    }
}

fn known_answer() -> bool {
    let mut entropy = VectorEntropy;
    let Ok(mut generator) = Aes128::instantiate_without_df(&mut entropy, Options::default()) else {
        return false;
    };
    let expected = [
        0x65, 0x45, 0xc0, 0x52, 0x9d, 0x37, 0x24, 0x43, 0xb3, 0x92, 0xce, 0xb3, 0xae, 0x3a, 0x99,
        0xa3, 0xf, 0x96, 0x3e, 0xaf, 0x31, 0x32, 0x80, 0xf1, 0xd1, 0xa1, 0xe8, 0x7f, 0x9d, 0xb3,
        0x73, 0xd3, 0x61, 0xe7, 0x5d, 0x18, 0x1, 0x82, 0x66, 0x49, 0x9c, 0xcc, 0xd6, 0x4d, 0x9b,
        0xbb, 0x8d, 0xe0, 0x18, 0x5f, 0x21, 0x33, 0x83, 0x8, 0xf, 0xad, 0xde, 0xc4, 0x6b, 0xae,
        0x1f, 0x78, 0x4e, 0x5a,
    ];
    let mut output = [0; 64];
    generator.generate(&mut output, &[], Automatic).is_ok()
        && generator.generate(&mut output, &[], Automatic).is_ok()
        && output == expected
}

#[cfg(not(target_os = "none"))]
fn main() {
    assert!(known_answer());
}

// Call after the board runtime has set up the stack.
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn tc_ctr_drbg_probe() -> u32 {
    u32::from(known_answer())
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
