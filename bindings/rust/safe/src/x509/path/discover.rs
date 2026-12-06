// SPDX-License-Identifier: GPL-2.0-or-later
use super::{read_native, valid_report, CertificateDer, PathOptions, PathWorkspace, ValidPath};
use crate::x509::{
    signature::with_signature_budget, trust_anchor::TrustAnchor, AlgorithmIdentifier, MessagePart,
    PublicKey, SignatureBudget, SignedMessage,
};
use crate::{span, Error};
use core::{ffi::c_void, marker::PhantomData, mem::MaybeUninit, slice};
use tiny_crypto_c_sys as sys;

/// An immutable anchor descriptor for a caller-owned path discovery source.
///
/// Build it once from a configured anchor. Its fields still borrow the
/// original DER and policy bytes.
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

/// Ordered records available to path discovery. Candidate certificates are
/// untrusted. Each anchor represents an explicit local trust decision.
pub struct CandidateSource<'a> {
    pub candidates: &'a [CertificateDer<'a>],
    pub anchors: &'a [AnchorRecord<'a>],
}

/// Scratch for one discovery operation, with room for `N` path certificates.
/// The selected path borrows this scratch until the result is released.
pub struct SearchWorkspace<const N: usize> {
    path: [MaybeUninit<sys::TC_bytes>; N],
    frames: [MaybeUninit<sys::TC_X509_search_frame>; N],
}

impl<const N: usize> SearchWorkspace<N> {
    pub const fn new() -> Self {
        Self {
            path: [const { MaybeUninit::uninit() }; N],
            frames: [const { MaybeUninit::uninit() }; N],
        }
    }
}

impl<const N: usize> Default for SearchWorkspace<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// One accepted path. Discovery borrows the input bytes and both workspaces.
pub struct DiscoveredPath<'a, 'scratch> {
    pub anchor_index: usize,
    pub validation: ValidPath<'a, 'scratch>,
    path: &'scratch [CertificateDer<'a>],
}

impl<'a> DiscoveredPath<'a, '_> {
    /// Certificates from anchor-issued to target. The anchor is excluded.
    pub fn certificates(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.path.iter().map(CertificateDer::as_bytes)
    }
}

/// Lend one native callback span until the callback returns. The native
/// validator borrows immutable encodings from the target and source.
unsafe fn lend(bytes: sys::TC_bytes, _call: &()) -> Result<&[u8], Error> {
    if bytes.data.is_null() || bytes.length > isize::MAX as usize {
        return Err(Error::NativeFailure);
    }
    Ok(unsafe { slice::from_raw_parts(bytes.data, bytes.length) })
}

unsafe extern "C" fn verify_candidate<F>(
    context: *mut c_void,
    message: *const sys::TC_bytes,
    count: usize,
    algorithm: *const sys::TC_DER_algorithm,
    signature: sys::TC_bytes,
    issuer: *const sys::TC_X509_public_key,
    work: *mut usize,
) -> sys::TC_X509_signature_result
where
    F: FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
{
    // The provider, descriptors and work counter are valid for the call.
    let verifier = unsafe { &mut *context.cast::<F>() };
    with_signature_budget(unsafe { &mut *work }, |budget| {
        if count != 1 {
            return Err(Error::NativeFailure);
        }
        let call = ();
        let bytes = |part| unsafe { lend(part, &call) };
        let parts = [MessagePart::new(bytes(unsafe { message.read() })?)];
        let signed = SignedMessage {
            parts: &parts,
            algorithm: AlgorithmIdentifier::from_native_spans(unsafe { algorithm.read() }, bytes)?,
            signature: bytes(signature)?,
        };
        let issuer = unsafe { issuer.read() };
        let issuer = PublicKey::from_native_spans(
            issuer,
            |algorithm| AlgorithmIdentifier::from_native_spans(algorithm, bytes),
            bytes,
        )?;
        verifier(&signed, &issuer, budget)
    })
}

/// Find and validate a path for `target` using only the supplied records.
///
/// The verifier can be called on more than one branch. Check each signature
/// under the supplied issuer key and return `Error::Invalid` for a mismatch.
/// The library budgets candidate reads, name comparisons and verification
/// across all branches. A successful result borrows both workspaces and the
/// source bytes. Check revocation separately.
///
/// The verifier receives temporary views of each signature and issuer key.
///
/// ```compile_fail,E0521
/// use tiny_crypto_rust::x509::path::{
///     discover, CandidateSource, PathOptions, PathWorkspace, SearchWorkspace,
/// };
///
/// fn retain<'a>(
///     target: &'a [u8],
///     source: CandidateSource<'a>,
///     options: &PathOptions<'a>,
///     validation: &mut PathWorkspace<'_>,
///     search: &mut SearchWorkspace<2>,
/// ) {
///     let mut saved: Option<&'a [u8]> = None;
///     let _ = discover(target, source, options, validation, search, |_, key, _| {
///         saved = Some(key.encoded_key);
///         Ok(())
///     });
///     assert!(saved.is_some());
/// }
/// ```
pub fn discover<'a, 'scratch, const N: usize, F>(
    target: &'a [u8],
    source: CandidateSource<'a>,
    options: &PathOptions<'a>,
    validation: &'scratch mut PathWorkspace<'_>,
    search: &'scratch mut SearchWorkspace<N>,
    mut verify: F,
) -> Result<DiscoveredPath<'a, 'scratch>, Error>
where
    F: FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
{
    let array = sys::TC_X509_store_array {
        candidates: CertificateDer::native_parts(source.candidates),
        candidate_count: source.candidates.len(),
        anchors: source.anchors.as_ptr().cast(),
        anchor_count: source.anchors.len(),
    };
    // The source retains the stack descriptor only until this call returns.
    let native_source = read_native(|out| unsafe { sys::TC_X509_store_array_source(&array, out) })?;
    let native_options = options.native(sys::TC_X509_signature_provider {
        verify: Some(verify_candidate::<F>),
        verify_digest: None,
        context: (&mut verify as *mut F).cast(),
    });
    let native_search = sys::TC_X509_search_workspace {
        path: search.path.as_mut_ptr().cast(),
        frames: search.frames.as_mut_ptr().cast(),
        capacity: N,
    };
    let report: sys::TC_X509_search_report = read_native(|out| unsafe {
        sys::TC_X509_path_build(
            span(target),
            &native_source,
            &native_options,
            &validation.native,
            &native_search,
            out,
        )
    })?;
    // The populated path starts at the end of the effective search capacity,
    // which can be smaller than the arena. Verify the returned suffix range.
    let start = N
        .min(options.max_certificates)
        .checked_sub(report.count)
        .filter(|_| report.count != 0 && report.anchor_index < source.anchors.len())
        .ok_or(Error::NativeFailure)?;
    let expected = native_search.path.wrapping_add(start);
    if report.path != expected {
        return Err(Error::NativeFailure);
    }
    // Each initialized TC_bytes is a transparent CertificateDer borrowing
    // the target or a source candidate. The result holds the scratch borrow.
    let path = unsafe { slice::from_raw_parts(expected.cast(), report.count) };
    Ok(DiscoveredPath {
        anchor_index: report.anchor_index,
        validation: valid_report(target, report.validation, validation)?,
        path,
    })
}
