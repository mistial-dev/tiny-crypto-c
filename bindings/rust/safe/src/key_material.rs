// SPDX-License-Identifier: GPL-2.0-or-later

/// Raw key bytes owned by a key wrapper and wiped on drop.
pub(crate) struct KeyMaterial<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> KeyMaterial<N> {
    pub(crate) fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> Drop for KeyMaterial<N> {
    fn drop(&mut self) {
        // SAFETY: This object owns its writable key bytes.
        unsafe { tiny_crypto_c_sys::TC_secure_zero(self.0.as_mut_ptr().cast(), N) }
    }
}
