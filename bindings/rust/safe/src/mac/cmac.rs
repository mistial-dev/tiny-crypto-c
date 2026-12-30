// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-CMAC authentication as specified by SP 800-38B.
//!
//! Choose one-shot generation, streaming generation, and verification by AES key width.
//! Use a full tag unless the protocol specifies a truncated one.
//! Short tags require limits on failed verification attempts per key.

#![cfg_attr(
    all(
        tc_capability = "aes128-cmac-generate-oneshot",
        tc_capability = "aes128-cmac-generate-stream"
    ),
    doc = r#"
Generate a tag with the `aes128-cmac-generate` feature.

```
use tiny_crypto_rust::mac::cmac::Aes128;

# fn main() -> Result<(), tiny_crypto_rust::Error> {
let key = Aes128::new(&[0x2b; 16]); // Use an application-provisioned key.
let mut stream = key.authenticator()?;
stream.update(b"first chunk")?;
stream.update(b"second chunk")?;
let tag = stream.finalize()?;
assert_eq!(tag, key.authenticate(b"first chunksecond chunk")?);
# Ok(())
# }
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "aes128-cmac-generate-oneshot",
        tc_capability = "aes256-cmac-verify",
        not(tc_capability = "aes128-cmac-verify")
    ),
    doc = r#"
An AES-128 generation-only key has no verification method.

```compile_fail,E0599
use tiny_crypto_rust::mac::cmac::Aes128;

let key = Aes128::new(&[0; 16]);
key.verify(b"message", &[0; 16]).unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "aes128-cmac-generate-oneshot",
        not(tc_capability = "aes128-cmac-generate-stream")
    ),
    doc = r#"
```compile_fail,E0599
use tiny_crypto_rust::mac::cmac::Aes128;

let key = Aes128::new(&[0; 16]);
key.authenticator().unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "aes128-cmac-generate-stream",
        not(tc_capability = "aes128-cmac-generate-oneshot")
    ),
    doc = r#"
```compile_fail,E0599
use tiny_crypto_rust::mac::cmac::Aes128;

let key = Aes128::new(&[0; 16]);
key.authenticate(b"message").unwrap();
```
"#
)]

#[cfg(any(tc_aes_cmac_generate_oneshot, tc_aes_cmac_verify))]
use super::cmac_tag_length;
use super::cmac_width;
use crate::key_material::KeyMaterial;
use crate::{status, Error};
use tiny_crypto_c_sys as sys;

/// Full CMAC authentication tag.
pub type Tag = [u8; 16];

/// Smallest tag length accepted by the regular truncated-tag API.
pub const MIN_TAG_BYTES: usize = sys::TC_MIN_TAG_LEN as usize;

/// AES-CMAC key material. The owned bytes are wiped on drop.
pub struct Key<const N: usize>(KeyMaterial<N>);

crate::opaque_debug!([const N: usize] Key<N>, Key);

super::cmac_engine! {
    cfg: (tc_aes_cmac_generate_oneshot, tc_aes_cmac_generate_stream, tc_aes_cmac_verify),
    tag_bytes: 16,
    context: sys::TC_AES_CMAC_ctx,
    functions: {
        generate: sys::TC_AES_CMAC,
        short_tag: sys::TC_AES_CMAC_short_tag,
        verify_tag: sys::TC_AES_CMAC_verify,
        verify_short_tag: sys::TC_AES_CMAC_verify_short_tag,
        init: sys::TC_AES_CMAC_init,
        set_iv: sys::TC_AES_CMAC_set_iv,
        update: sys::TC_AES_CMAC_update,
        finish: sys::TC_AES_CMAC_final,
        clear: sys::TC_AES_CMAC_ctx_clear,
    }
}

cmac_width!(
    Aes128,
    16,
    16,
    "aes128-cmac-generate-oneshot",
    "aes128-cmac-generate-stream",
    "aes128-cmac-verify"
);
cmac_width!(
    Aes192,
    24,
    16,
    "aes192-cmac-generate-oneshot",
    "aes192-cmac-generate-stream",
    "aes192-cmac-verify"
);
cmac_width!(
    Aes256,
    32,
    16,
    "aes256-cmac-generate-oneshot",
    "aes256-cmac-generate-stream",
    "aes256-cmac-verify"
);
