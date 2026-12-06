// SPDX-License-Identifier: GPL-2.0-or-later
//! Checksums for detecting transmission errors.

use crate::{span, status, Error};

macro_rules! checksum {
    ($name:ident, $bits:ty, $initial:expr, $xor:expr, $update:ident) => {
        pub struct $name($bits);

        impl $name {
            pub const fn new() -> Self {
                Self($initial)
            }

            pub fn update(&mut self, input: &[u8]) -> Result<(), Error> {
                // The checksum register and input borrow are disjoint.
                status(unsafe { tiny_crypto_c_sys::$update(&mut self.0, span(input)) })
            }

            pub const fn finalize(self) -> $bits {
                self.0 ^ $xor
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

#[cfg(tc_capability = "crc16")]
checksum!(CrcA, u16, 0x6363, 0, TC_CRC16_update);
#[cfg(tc_capability = "crc16")]
checksum!(CrcB, u16, 0xffff, 0xffff, TC_CRC16_update);
#[cfg(tc_capability = "crc32")]
checksum!(Crc32, u32, 0xffffffff, 0xffffffff, TC_CRC32_update);
#[cfg(tc_capability = "crc32")]
checksum!(DesfireCrc32, u32, 0xffffffff, 0, TC_CRC32_update);
