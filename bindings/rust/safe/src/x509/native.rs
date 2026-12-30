// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(tc_capability = "x509-signature-native-digest")]
use super::SignedDigest;
#[cfg(tc_capability = "x509-signature-native-message")]
use super::{MessagePart, SignedMessage};
use super::{PublicKey, SignatureBudget};
use crate::{span, status, Error};
use core::{mem::MaybeUninit, ptr};
use tiny_crypto_c_sys as sys;

const RSA_WORDS: usize = sys::tc_rust_x509_sizes_TC_RUST_X509_RSA_WORKSPACE_WORDS as usize;

/// Native verification scratch sized for the compiled EC, RSA, EdDSA and
/// ML-DSA operations.
///
/// Enable the signature algorithms, key sizes and hashes this verifier needs
/// in the build profile. Ed25519 and Ed448 come from the `ed25519` and `ed448`
/// features. Both are off by default. Their schemes sign the message, so
/// [`Self::verify_message`] serves them and [`Self::verify_digest`] returns
/// [`Error::Unsupported`]. ML-DSA comes from the `ml-dsa` feature or one of
/// `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`, and also signs the message. Its
/// scratch makes the verifier about 3.5 KB larger. CNSA 2.0 approves only
/// ML-DSA-87. The default reserves the native signature work
/// allowance per verification attempt. Reuse the verifier between calls.
pub struct NativeVerifier {
    rsa: [MaybeUninit<sys::TC_RSA_word>; RSA_WORDS],
    #[cfg(tc_ec_verify)]
    ec: crate::ec::VerificationWorkspace,
    #[cfg(any(tc_capability = "ed25519", tc_capability = "ed448"))]
    eddsa: MaybeUninit<sys::TC_EdDSA_workspace>,
    #[cfg(any(
        tc_capability = "ml-dsa-44",
        tc_capability = "ml-dsa-65",
        tc_capability = "ml-dsa-87"
    ))]
    mldsa: MaybeUninit<sys::TC_MLDSA_workspace>,
    signature_work: usize,
}

crate::opaque_debug!([] NativeVerifier, NativeVerifier);

impl NativeVerifier {
    /// Size of the verifier in bytes. It is large for a task stack, so place it
    /// in static storage with [Self::init_in] on small targets.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    /// Initialize a verifier where it will live, without building it on the
    /// stack first.
    pub fn init_in(storage: &mut MaybeUninit<Self>, signature_work: usize) -> &mut Self {
        let this = storage.as_mut_ptr();
        // SAFETY: The scratch arrays are MaybeUninit and need no value. The
        // two other fields are written before the value is assumed initialized.
        unsafe {
            ptr::addr_of_mut!((*this).signature_work).write(signature_work);
            #[cfg(tc_ec_verify)]
            ptr::addr_of_mut!((*this).ec).write(crate::ec::VerificationWorkspace::new());
            storage.assume_init_mut()
        }
    }

    /// Construct a verifier with a work reservation per public-key operation.
    pub const fn new(signature_work: usize) -> Self {
        Self {
            rsa: [const { MaybeUninit::uninit() }; RSA_WORDS],
            #[cfg(tc_ec_verify)]
            ec: crate::ec::VerificationWorkspace::new(),
            #[cfg(any(tc_capability = "ed25519", tc_capability = "ed448"))]
            eddsa: MaybeUninit::uninit(),
            #[cfg(any(
                tc_capability = "ml-dsa-44",
                tc_capability = "ml-dsa-65",
                tc_capability = "ml-dsa-87"
            ))]
            mldsa: MaybeUninit::uninit(),
            signature_work,
        }
    }

    fn with_provider<T>(&mut self, invoke: impl FnOnce(sys::TC_X509_signature_provider) -> T) -> T {
        let rsa = sys::TC_RSA_workspace {
            words: self.rsa.as_mut_ptr().cast(),
            capacity: RSA_WORDS,
        };
        #[cfg(tc_ec_verify)]
        let ec = self.ec.native_ptr();
        #[cfg(not(tc_ec_verify))]
        let ec = ptr::null_mut();
        #[cfg(any(tc_capability = "ed25519", tc_capability = "ed448"))]
        let eddsa = self.eddsa.as_mut_ptr();
        #[cfg(not(any(tc_capability = "ed25519", tc_capability = "ed448")))]
        let eddsa = ptr::null_mut();
        #[cfg(any(
            tc_capability = "ml-dsa-44",
            tc_capability = "ml-dsa-65",
            tc_capability = "ml-dsa-87"
        ))]
        let mldsa = self.mldsa.as_mut_ptr();
        #[cfg(not(any(
            tc_capability = "ml-dsa-44",
            tc_capability = "ml-dsa-65",
            tc_capability = "ml-dsa-87"
        )))]
        let mldsa = ptr::null_mut();
        let workspace = sys::TC_X509_native_workspace {
            ec,
            rsa: if RSA_WORDS == 0 { ptr::null() } else { &rsa },
            signature_work: self.signature_work,
            eddsa,
            mldsa,
        };
        // SAFETY: The provider borrows the descriptor, which outlives the call.
        invoke(unsafe { sys::TC_X509_native_provider(&workspace) })
    }

    /// Hash ordered message parts and verify their signature.
    #[cfg(tc_capability = "x509-signature-native-message")]
    pub fn verify_message(
        &mut self,
        message: &SignedMessage<'_>,
        issuer: &PublicKey<'_>,
        budget: &mut SignatureBudget,
    ) -> Result<(), Error> {
        self.with_provider(|provider| {
            let verify = provider.verify.ok_or(Error::Unsupported)?;
            // SAFETY: The provider context stays live while C reads the borrowed message parts.
            status(unsafe {
                verify(
                    provider.context,
                    MessagePart::native_parts(message.parts),
                    message.parts.len(),
                    &message.algorithm.native(),
                    span(message.signature),
                    &issuer.native(),
                    &mut budget.remaining,
                )
            })
        })
    }

    /// Verify a supplied digest with the requested signature parameters.
    #[cfg(tc_capability = "x509-signature-native-digest")]
    pub fn verify_digest(
        &mut self,
        digest: &SignedDigest<'_>,
        issuer: &PublicKey<'_>,
        budget: &mut SignatureBudget,
    ) -> Result<(), Error> {
        self.with_provider(|provider| {
            let verify = provider.verify_digest.ok_or(Error::Unsupported)?;
            // SAFETY: The digest and issuer stay borrowed through the synchronous provider call.
            status(unsafe {
                verify(
                    provider.context,
                    span(digest.digest),
                    &digest.algorithm.native(),
                    span(digest.signature),
                    &issuer.native(),
                    &mut budget.remaining,
                )
            })
        })
    }
}

impl Default for NativeVerifier {
    fn default() -> Self {
        Self::new(sys::TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK as usize)
    }
}
