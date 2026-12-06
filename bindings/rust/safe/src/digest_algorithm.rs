// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_c_sys as ffi;

/// SHA algorithm identifiers carried in keys and signed data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    #[cfg(any(tc_lds, tc_x509_crl_prepare, tc_x509_resolved_digest_callback))]
    pub(crate) fn from_native(value: ffi::TC_hash_algorithm) -> Result<Self, crate::Error> {
        match value {
            ffi::TC_hash_algorithm_TC_HASH_SHA1 => Ok(Self::Sha1),
            ffi::TC_hash_algorithm_TC_HASH_SHA224 => Ok(Self::Sha224),
            ffi::TC_hash_algorithm_TC_HASH_SHA256 => Ok(Self::Sha256),
            ffi::TC_hash_algorithm_TC_HASH_SHA384 => Ok(Self::Sha384),
            ffi::TC_hash_algorithm_TC_HASH_SHA512 => Ok(Self::Sha512),
            _ => Err(crate::Error::Unsupported),
        }
    }

    #[cfg(any(
        tc_capability = "der-rsa-key-signature-check",
        tc_capability = "x509-signature-digest",
        tc_capability = "x509-signature-native-digest",
        tc_key_challenge
    ))]
    pub(crate) const fn native(self) -> ffi::TC_hash_algorithm {
        match self {
            Self::Sha1 => ffi::TC_hash_algorithm_TC_HASH_SHA1,
            Self::Sha224 => ffi::TC_hash_algorithm_TC_HASH_SHA224,
            Self::Sha256 => ffi::TC_hash_algorithm_TC_HASH_SHA256,
            Self::Sha384 => ffi::TC_hash_algorithm_TC_HASH_SHA384,
            Self::Sha512 => ffi::TC_hash_algorithm_TC_HASH_SHA512,
        }
    }
}
