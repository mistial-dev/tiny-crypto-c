// SPDX-License-Identifier: GPL-2.0-or-later
//! DES and TDEA CMAC for compatibility with existing protocols.
//!
//! Footgun (`footgun-single-des`): one-key DES has a 56-bit key that exhaustive search recovers.
//! See docs/footguns-rust.md.
//!
//! Deprecated: TDEA is disallowed for new encryption and kept for legacy processing (NIST SP 800-131A Rev. 2 section 2).
//!
//! Select generation and verification independently for DES, two-key TDEA,
//! or three-key TDEA. Use a full tag unless the protocol fixes a shorter
//! length and limits failed verifications per key.

#![cfg_attr(
    all(
        tc_capability = "tdea2-cmac-generate-oneshot",
        tc_capability = "tdea2-cmac-generate-stream"
    ),
    doc = r#"
Authenticate a card message with the `tdea2-cmac-generate` feature.

```
use tiny_crypto_rust::mac::des_cmac::Tdea2Key;

# fn main() -> Result<(), tiny_crypto_rust::Error> {
// Replace this example key with the key provisioned for the application.
let key = Tdea2Key::new(&[
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
]);
let mut stream = key.authenticator()?;
stream.update(b"card")?;
stream.update(b" message")?;
assert_eq!(stream.finalize()?, key.authenticate(b"card message")?);
# Ok(())
# }
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "des-cmac-generate-oneshot",
        tc_capability = "tdea2-cmac-verify",
        not(tc_capability = "des-cmac-verify")
    ),
    doc = r#"
DES generation and two-key TDEA verification leave DES verification unavailable.

```compile_fail,E0599
use tiny_crypto_rust::mac::des_cmac::Des;

Des::new(&[0; 8]).verify(b"message", &[0; 8]).unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "des-cmac-generate-oneshot",
        not(tc_capability = "des-cmac-generate-stream")
    ),
    doc = r#"
The one-shot selector exposes `authenticate` on the DES key.

```compile_fail,E0599
use tiny_crypto_rust::mac::des_cmac::Des;

Des::new(&[0; 8]).authenticator().unwrap();
```
"#
)]

#[cfg(any(tc_des_cmac_generate_oneshot, tc_des_cmac_verify))]
use super::cmac_tag_length;
use super::cmac_width;
use crate::{status, Error};
use tiny_crypto_c_sys as sys;

/// Full CMAC authentication tag.
pub type Tag = [u8; 8];

/// Smallest tag length accepted by the regular truncated-tag API.
pub const MIN_TAG_BYTES: usize = sys::TC_MIN_TAG_LEN as usize;

crate::key_material::key_wrapper! {
    /// DES/TDEA-CMAC key material. The owned bytes are wiped on drop.
}

super::cmac_engine! {
    cfg: (tc_des_cmac_generate_oneshot, tc_des_cmac_generate_stream, tc_des_cmac_verify),
    tag_bytes: 8,
    context: sys::TC_DES_CMAC_ctx,
    functions: {
        generate: sys::TC_DES_CMAC,
        short_tag: sys::TC_DES_CMAC_short_tag,
        verify_tag: sys::TC_DES_CMAC_verify,
        verify_short_tag: sys::TC_DES_CMAC_verify_short_tag,
        init: sys::TC_DES_CMAC_init,
        set_iv: sys::TC_DES_CMAC_set_iv,
        update: sys::TC_DES_CMAC_update,
        finish: sys::TC_DES_CMAC_final,
        clear: sys::TC_DES_CMAC_ctx_clear,
    }
}

cmac_width!(
    Des,
    8,
    8,
    "des-cmac-generate-oneshot",
    "des-cmac-generate-stream",
    "des-cmac-verify"
);
cmac_width!(
    Tdea2Key,
    16,
    8,
    "tdea2-cmac-generate-oneshot",
    "tdea2-cmac-generate-stream",
    "tdea2-cmac-verify"
);
cmac_width!(
    Tdea3Key,
    24,
    8,
    "tdea3-cmac-generate-oneshot",
    "tdea3-cmac-generate-stream",
    "tdea3-cmac-verify"
);
