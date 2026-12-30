// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_c_sys as sys;

pub(super) trait Hash {
    const ID: sys::TC_hash_algorithm;
}

macro_rules! hash {
    ($name:ident, $algorithm:ident, $doc:literal) => {
        #[doc = $doc]
        pub struct $name;

        crate::opaque_debug!([] $name, $name);

        impl Hash for $name {
            const ID: sys::TC_hash_algorithm = sys::$algorithm;
        }
    };
}

hash!(Sha1, TC_hash_algorithm_TC_HASH_SHA1, "SHA-1.");
hash!(Sha224, TC_hash_algorithm_TC_HASH_SHA224, "SHA-224.");
hash!(Sha256, TC_hash_algorithm_TC_HASH_SHA256, "SHA-256.");
hash!(Sha384, TC_hash_algorithm_TC_HASH_SHA384, "SHA-384.");
hash!(Sha512, TC_hash_algorithm_TC_HASH_SHA512, "SHA-512.");
