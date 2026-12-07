// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticated encryption with detached authentication tags.

#[cfg(any(tc_aes_ccm_seal, tc_aes_ccm_open))]
pub mod ccm;
#[cfg(any(tc_aes_eax_seal, tc_aes_eax_open))]
pub mod eax;
#[cfg(any(tc_aes_eax_prime_seal, tc_aes_eax_prime_open))]
pub mod eax_prime;
#[cfg(any(
    tc_aes_gcm_seal,
    tc_aes_gcm_seal_oneshot,
    tc_aes_gcm_seal_stream,
    tc_aes_gcm_open,
))]
pub mod gcm;
#[cfg(any(tc_aes_siv_seal, tc_aes_siv_open))]
pub mod siv;

struct KeyMaterial<const N: usize>([u8; N]);

impl<const N: usize> KeyMaterial<N> {
    fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> Drop for KeyMaterial<N> {
    fn drop(&mut self) {
        // This object owns its writable key bytes.
        unsafe { tiny_crypto_c_sys::TC_secure_zero(self.0.as_mut_ptr().cast(), N) }
    }
}
