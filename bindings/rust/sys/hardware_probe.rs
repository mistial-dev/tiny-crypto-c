// SPDX-License-Identifier: GPL-2.0-or-later
//! Every provider macro accepts its documented signature.

use crate::hardware::{CcmText, Declined};

fn block(_: &[u8], _: &mut [u8; 16]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn cbc_encrypt(_: &[u8], _: &mut [u8; 16], _: &mut [u8]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn cbc_mac(_: &[u8], _: &mut [u8; 16], _: &[u8]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn ccm_seal(_: &[u8], _: &[u8], _: &[u8], _: CcmText<'_>, _: &mut [u8]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn ccm_open(_: &[u8], _: &[u8], _: &[u8], _: &[u8], _: CcmText<'_>) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn sha256(_: &[u8], _: &mut [u8; 32]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn sha512(_: &[u8], _: &mut [u8; 64]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn hmac_sha256(_: &[u8], _: &[u8], _: &mut [u8; 32]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn hmac_sha512(_: &[u8], _: &[u8], _: &mut [u8; 64]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn ecdh(_: u32, _: &[u8], _: &[u8], _: &mut [u8]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}
fn ecdsa_verify(_: u32, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), Declined> {
    Err(Declined::Unsupported)
}

crate::define_aes_block_provider!(block);
crate::define_aes_decrypt_block_provider!(block);
crate::define_aes_cbc_encrypt_provider!(cbc_encrypt);
crate::define_aes_cbc_mac_provider!(cbc_mac);
crate::define_aes_ccm_provider!(ccm_seal, ccm_open);
crate::define_sha256_provider!(sha256);
crate::define_sha512_provider!(sha512);
crate::define_hmac_sha256_provider!(hmac_sha256);
crate::define_hmac_sha512_provider!(hmac_sha512);
crate::define_ecdh_provider!(ecdh);
crate::define_ecdsa_verify_provider!(ecdsa_verify);
