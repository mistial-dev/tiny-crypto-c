// SPDX-License-Identifier: GPL-2.0-or-later
pub use crate::der_algorithm::AlgorithmIdentifier;
use crate::{borrowed_span, Error};
#[cfg(tc_x509_public_key)]
use crate::{span, status};
#[cfg(tc_x509_public_key)]
use core::mem::MaybeUninit;
use core::num::NonZeroU32;
use tiny_crypto_c_sys as sys;

/// Public-key algorithm and any components decoded from its payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PublicKeyKind<'a> {
    Rsa {
        modulus: &'a [u8],
        exponent: &'a [u8],
        /// The key's AlgorithmIdentifier restricts signatures to RSASSA-PSS.
        pss_only: bool,
    },
    Ec {
        curve_oid: &'a [u8],
    },
    Dsa,
    Ed25519,
    Ed448,
    X25519,
    X448,
    Unknown,
}

/// Borrowed contents of a DER SubjectPublicKeyInfo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey<'a> {
    pub algorithm: AlgorithmIdentifier<'a>,
    pub kind: PublicKeyKind<'a>,
    /// The byte-aligned public key payload in the algorithm's format.
    pub encoded_key: &'a [u8],
    /// Key size when identified by the native decoder.
    pub bits: Option<NonZeroU32>,
}

/// Decode public-key metadata and check the selected algorithm's encoding.
///
/// This checks key structure. Cryptographic key validation and certificate
/// trust are separate operations.
#[cfg(tc_x509_public_key)]
pub fn read_public_key(der: &[u8]) -> Result<PublicKey<'_>, Error> {
    let mut output = MaybeUninit::uninit();
    status(unsafe { sys::TC_X509_subject_public_key(span(der), output.as_mut_ptr()) })?;
    PublicKey::from_native(der, unsafe { output.assume_init() })
}

impl<'a> PublicKey<'a> {
    pub(super) fn from_native(der: &'a [u8], key: sys::TC_X509_public_key) -> Result<Self, Error> {
        let kind = match key.type_ {
            sys::TC_key_type_TC_KEY_RSA | sys::TC_key_type_TC_KEY_RSA_PSS => PublicKeyKind::Rsa {
                modulus: borrowed_span(der, key.modulus)?,
                exponent: borrowed_span(der, key.exponent)?,
                pss_only: key.type_ == sys::TC_key_type_TC_KEY_RSA_PSS,
            },
            sys::TC_key_type_TC_KEY_EC => PublicKeyKind::Ec {
                curve_oid: borrowed_span(der, key.curve_oid)?,
            },
            sys::TC_key_type_TC_KEY_DSA => PublicKeyKind::Dsa,
            sys::TC_key_type_TC_KEY_ED25519 => PublicKeyKind::Ed25519,
            sys::TC_key_type_TC_KEY_ED448 => PublicKeyKind::Ed448,
            sys::TC_key_type_TC_KEY_X25519 => PublicKeyKind::X25519,
            sys::TC_key_type_TC_KEY_X448 => PublicKeyKind::X448,
            sys::TC_key_type_TC_KEY_UNKNOWN => PublicKeyKind::Unknown,
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            algorithm: AlgorithmIdentifier::from_native(der, key.algorithm)?,
            kind,
            encoded_key: borrowed_span(der, key.key)?,
            bits: NonZeroU32::new(key.bits),
        })
    }
}
