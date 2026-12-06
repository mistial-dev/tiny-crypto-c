// SPDX-License-Identifier: GPL-2.0-or-later
use super::trust_anchor::TrustAnchor;
use core::marker::PhantomData;
use tiny_crypto_c_sys as sys;

pub use crate::byte_part::BytePart as CertificateDer;

/// An immutable anchor descriptor that borrows its DER and policy bytes.
#[repr(transparent)]
pub struct AnchorRecord<'a>(sys::TC_X509_store_anchor, PhantomData<&'a [u8]>);

// The descriptor carries only immutable borrows for 'a.
unsafe impl Send for AnchorRecord<'_> {}
unsafe impl Sync for AnchorRecord<'_> {}

impl<'a> AnchorRecord<'a> {
    pub fn new(anchor: TrustAnchor<'a>) -> Self {
        Self(anchor.native(), PhantomData)
    }
}

/// Ordered records for path discovery. Candidates are untrusted certificates.
/// Each anchor represents a local trust decision.
#[derive(Clone, Copy)]
pub struct CandidateSource<'a> {
    pub candidates: &'a [CertificateDer<'a>],
    pub anchors: &'a [AnchorRecord<'a>],
}

impl CandidateSource<'_> {
    pub(crate) fn native(&self) -> sys::TC_X509_store_array {
        sys::TC_X509_store_array {
            candidates: CertificateDer::native_parts(self.candidates),
            candidate_count: self.candidates.len(),
            anchors: self.anchors.as_ptr().cast(),
            anchor_count: self.anchors.len(),
        }
    }
}
