// SPDX-License-Identifier: GPL-2.0-or-later
use super::{CardError, Certificate, Entropy, Error, Link, PublicKey, SignatureBudget};
use super::{SignedDigest, Transport, WorkBudget, Workspace};
use tiny_crypto_c_sys as sys;

/// Application on the authenticated TWIC NEXGEN card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NexgenRoute {
    /// Use the selected TWIC application.
    TwicApplication,
    /// Use the selected PIV application after checking TSA issuance and TWIC identifiers.
    PivAlternate,
}

/// RSA-2048 padding for the SHA-256 challenge digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NexgenPadding {
    /// EMSA-PKCS1-v1_5.
    #[cfg(tc_twic_nexgen_key_proof_v15)]
    Pkcs1v15,
    /// EMSA-PSS with MGF1-SHA-256 and a separate 32-byte random salt.
    #[cfg(tc_twic_nexgen_key_proof_pss)]
    Pss,
}

/// Proof request for TWIC NEXGEN Card Authentication (9E07).
pub struct NexgenRequest<'cert, 'der> {
    /// Validate trust, revocation, and the certificate's binding to the card before proof.
    pub certificate: &'cert Certificate<'der>,
    pub route: NexgenRoute,
    pub padding: NexgenPadding,
}

impl<T: Transport> Link<'_, T> {
    /// Prove TWIC NEXGEN Card Authentication using the selected application.
    /// The proof hashes 127 fresh random bytes with SHA-256 before sending the
    /// RSA-2048 challenge, as required by TWIC Part 3 v4 section 4.4.4.
    /// Supply a cryptographic entropy source and verify the digest, signature,
    /// algorithm, and certificate key together in the panic-free callback.
    /// A transport failure stops the link and clears the proof scratch.
    pub fn prove_twic_nexgen_key(
        &mut self,
        request: NexgenRequest<'_, '_>,
        entropy: &mut impl Entropy,
        workspace: &mut Workspace,
        work: &mut WorkBudget,
        verify: impl FnMut(&SignedDigest<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    ) -> Result<(), CardError> {
        let certificate = request.certificate.native();
        let request = sys::TC_TWIC_nexgen_proof_request {
            certificate: &certificate,
            route: match request.route {
                NexgenRoute::TwicApplication => {
                    sys::TC_TWIC_nexgen_proof_route_TC_TWIC_NEXGEN_PROOF_TWIC_APPLICATION
                }
                NexgenRoute::PivAlternate => {
                    sys::TC_TWIC_nexgen_proof_route_TC_TWIC_NEXGEN_PROOF_PIV_ALTERNATE
                }
            },
            rsa_padding: match request.padding {
                #[cfg(tc_twic_nexgen_key_proof_v15)]
                NexgenPadding::Pkcs1v15 => sys::TC_PIV_rsa_padding_TC_PIV_RSA_PKCS1_V15,
                #[cfg(tc_twic_nexgen_key_proof_pss)]
                NexgenPadding::Pss => sys::TC_PIV_rsa_padding_TC_PIV_RSA_PSS,
            },
        };
        self.run_proof(
            &certificate,
            entropy,
            workspace,
            work,
            verify,
            |link, random, call, wire, exchange, send| unsafe {
                sys::tc_twic_nexgen_key_proof_begin(
                    link, &request, random, call, wire, exchange, send,
                )
            },
        )
    }
}
