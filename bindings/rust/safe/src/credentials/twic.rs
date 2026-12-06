// SPDX-License-Identifier: GPL-2.0-or-later
//! TWIC card identifiers and Privacy Key containers.

#![cfg_attr(
    all(
        tc_capability = "aamva-subfile",
        tc_capability = "aamva-field",
        tc_capability = "twic-tpk-barcode"
    ),
    doc = r#"
```
use tiny_crypto_rust::{credentials::{aamva, twic::PrivacyKey}, Error};

fn privacy_key(payload: &[u8]) -> Result<Option<PrivacyKey>, Error> {
    let Some(subfile) = aamva::find_subfile(payload, b"ZT")? else { return Ok(None) };
    let Some(hex) = aamva::find_field(subfile, b"ZTA")? else { return Ok(None) };
    PrivacyKey::from_barcode(hex).map(Some)
}

let payload = b"@\n\x1e\rANSI 999999100001ZT00310063ZT\nZTA\
    DFC10118C010000102030405060708090A0B0C0D0E0FC10108C20100\r";
let key = privacy_key(payload).unwrap().unwrap();
assert_eq!(&key.as_bytes()[..2], &[0, 1]);
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "twic-tpk-barcode",
        not(tc_capability = "twic-tpk-card")
    ),
    doc = r#"
Select `twic-tpk-card` to decode the binary card container.

```compile_fail,E0599
let _read_card = tiny_crypto_rust::credentials::twic::PrivacyKey::from_card;
```
"#
)]

#[cfg(tc_twic_tpk)]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

use crate::{status, Error};

/// The decimal agency, system and credential number carried in a NEXGEN UUID.
#[cfg(tc_twic_uuid)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NexgenUuid(u64);

#[cfg(tc_twic_uuid)]
impl NexgenUuid {
    /// Decode one NEXGEN UUID and check its fixed namespace and number range.
    #[cfg(tc_capability = "twic-uuid-read")]
    pub fn decode(encoded: &[u8; 16]) -> Result<Self, Error> {
        let mut number = 0;
        // The reader borrows the encoding and writes an independent number.
        unsafe {
            status(ffi::TC_TWIC_uuid_read(crate::span(encoded), &mut number))?;
        }
        Ok(Self(number))
    }

    /// The full decimal concatenation of agency, system and credential.
    pub const fn number(self) -> u64 {
        self.0
    }

    /// Encode the concatenated decimal number in the TWIC NEXGEN namespace.
    #[cfg(tc_capability = "twic-uuid-write")]
    pub fn encode(number: u64) -> Result<[u8; 16], Error> {
        let mut output = [0; 16];
        // The writer has exactly 16 output bytes and checks the number's range.
        unsafe {
            status(ffi::TC_TWIC_uuid_write(number, crate::buffer(&mut output)))?;
        }
        Ok(output)
    }

    /// Compare the three identifier fields shared by a NEXGEN UUID and a FASC-N.
    #[cfg(tc_capability = "twic-uuid-match")]
    pub fn matches_fascn(encoded: &[u8; 16], fascn: &super::fascn::Fascn) -> Result<bool, Error> {
        let mut matched = 0;
        // The checker leaves both identifiers untouched and writes a boolean result.
        unsafe {
            status(ffi::TC_TWIC_uuid_match(
                crate::span(encoded),
                &fascn.native(),
                &mut matched,
            ))?;
        }
        Ok(matched != 0)
    }
}

/// A TWIC Privacy Key. Dropping it clears its owned key bytes.
#[cfg(tc_twic_tpk)]
pub struct PrivacyKey(ffi::TC_TWIC_tpk);

#[cfg(tc_twic_tpk)]
impl PrivacyKey {
    /// Read one complete DFC101 container returned by the card.
    #[cfg(tc_capability = "twic-tpk-card")]
    pub fn from_card(input: &[u8]) -> Result<Self, Error> {
        Self::read(input, ffi::TC_TWIC_tpk_encoding_TC_TWIC_TPK_CARD)
    }

    /// Read the hexadecimal ZTA field of a TWIC barcode.
    #[cfg(tc_capability = "twic-tpk-barcode")]
    pub fn from_barcode(field: &str) -> Result<Self, Error> {
        Self::read(
            field.as_bytes(),
            ffi::TC_TWIC_tpk_encoding_TC_TWIC_TPK_BARCODE_HEX,
        )
    }

    /// Read the three C0, C1 and C2 fields after removal of outer framing.
    #[cfg(tc_capability = "twic-tpk-contents")]
    pub fn from_contents(input: &[u8]) -> Result<Self, Error> {
        Self::read(input, ffi::TC_TWIC_tpk_encoding_TC_TWIC_TPK_CONTENTS)
    }

    /// Borrow the key bytes. The original input may also contain secret material.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0.key
    }

    fn read(input: &[u8], encoding: ffi::TC_TWIC_tpk_encoding) -> Result<Self, Error> {
        let mut output = MaybeUninit::uninit();
        // The native reader writes all key bytes on success and borrows input only for the call.
        unsafe {
            status(ffi::TC_TWIC_tpk_read(
                crate::span(input),
                encoding,
                output.as_mut_ptr(),
            ))?;
            Ok(Self(output.assume_init()))
        }
    }
}

#[cfg(tc_twic_tpk)]
impl Drop for PrivacyKey {
    fn drop(&mut self) {
        // The key bytes are still exclusively owned by this value.
        unsafe { ffi::TC_secure_zero(self.0.key.as_mut_ptr().cast(), self.0.key.len()) }
    }
}
