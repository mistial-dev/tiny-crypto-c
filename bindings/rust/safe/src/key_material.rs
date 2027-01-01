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

/// Declare a module's `Key<N>` wrapper over wiped key bytes, with redacted
/// `Debug`.
macro_rules! key_wrapper {
    ($(#[$attribute:meta])*) => {
        $(#[$attribute])*
        pub struct Key<const N: usize>($crate::key_material::KeyMaterial<N>);

        crate::opaque_debug!([const N: usize] Key<N>, Key);
    };
}
pub(crate) use key_wrapper;

/// The `new` constructor of one key width, inside its `impl Key<_>` block.
macro_rules! key_constructor {
    ($bytes:literal) => {
        /// Copy the key bytes. The caller owns and clears its own copy.
        pub fn new(key: &[u8; $bytes]) -> Self {
            Self($crate::key_material::KeyMaterial(*key))
        }
    };
}
pub(crate) use key_constructor;
