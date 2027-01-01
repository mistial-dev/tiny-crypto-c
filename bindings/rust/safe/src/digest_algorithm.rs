// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_c_sys as ffi;

/// The one table of digests: each variant, its length and its native identifier.
macro_rules! digests {
    ($($(#[$doc:meta])* $name:ident = $bytes:literal, $native:ident;)+) => {
        /// SHA algorithm identifiers carried in keys and signed data.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[non_exhaustive]
        pub enum DigestAlgorithm {
            $($(#[$doc])* $name,)+
        }

        impl DigestAlgorithm {
            /// Full digest length in bytes, independent of the selected hash providers.
            pub const fn digest_len(self) -> usize {
                match self {
                    $(Self::$name => $bytes,)+
                }
            }

            #[cfg(any(
                all(tc_cms_signed_data, tc_cms_signers),
                tc_lds,
                tc_x509_crl_prepare,
                tc_x509_resolved_digest_callback
            ))]
            pub(crate) fn from_native(value: ffi::TC_hash_algorithm) -> Result<Self, crate::Error> {
                match value {
                    $(ffi::$native => Ok(Self::$name),)+
                    _ => Err(crate::Error::Unsupported),
                }
            }

            #[cfg(any(
                tc_cms_attributes,
                tc_cms_verify_content,
                tc_capability = "der-rsa-key-signature-check",
                tc_capability = "x509-signature-digest",
                tc_capability = "x509-signature-native-digest",
                all(
                    tc_capability = "scp11-gp-certificates-core",
                    any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core")
                ),
                tc_key_challenge
            ))]
            pub(crate) const fn native(self) -> ffi::TC_hash_algorithm {
                match self {
                    $(Self::$name => ffi::$native,)+
                }
            }
        }
    };
}

digests! {
    /// SHA-1 for legacy profiles.
    Sha1 = 20, TC_hash_algorithm_TC_HASH_SHA1;
    /// SHA-224 with a 28-byte digest.
    Sha224 = 28, TC_hash_algorithm_TC_HASH_SHA224;
    /// SHA-256 with a 32-byte digest.
    Sha256 = 32, TC_hash_algorithm_TC_HASH_SHA256;
    /// SHA-384 with a 48-byte digest.
    Sha384 = 48, TC_hash_algorithm_TC_HASH_SHA384;
    /// SHA-512 with a 64-byte digest.
    Sha512 = 64, TC_hash_algorithm_TC_HASH_SHA512;
}
