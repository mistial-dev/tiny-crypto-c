// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate a CMS signer and build its certificate path.

use super::VerificationPolicy;
use crate::{
    span, status,
    x509::{
        message_digest_provider,
        path::{discover::decode_discovered_path, PathOptions, PathWorkspace},
        PublicKey, SignatureBudget, SignatureInput,
    },
    Error,
};
use core::{mem::MaybeUninit, ptr};
use tiny_crypto_c_sys as sys;

pub use crate::x509::{
    path::{DiscoveredPath, SearchWorkspace},
    source::{AnchorRecord, CandidateSource, CertificateDer},
    SignerPathSignature,
};

#[cfg(tc_cms_prehashed_signer_path)]
/// The input for one prehashed CMS signer.
#[derive(Clone, Copy)]
pub struct SignerPathRequest<'input> {
    pub signer_info: &'input [u8],
    /// Contents of the eContentType OBJECT IDENTIFIER.
    pub content_type_oid: &'input [u8],
    /// Digest of the original content using the signer's digest algorithm.
    pub digest: &'input [u8],
    /// The optional encoded `[0]` CertificateSet, including its header.
    pub certificates: Option<&'input [u8]>,
    /// Restrict the signer match to this certificate. The other candidates may
    /// still supply its issuers.
    pub signer_certificate: Option<&'input [u8]>,
}

#[cfg(tc_cms_signed_data_path)]
pub use crate::x509::MessagePart;

/// A complete SignedData ContentInfo and the signer to validate.
#[cfg(tc_cms_signed_data_path)]
#[derive(Clone, Copy)]
pub struct SignedDataPathRequest<'input> {
    pub encoded: &'input [u8],
    pub signer_index: usize,
    /// Required contents of the eContentType OBJECT IDENTIFIER.
    pub expected_content_type_oid: &'input [u8],
    /// Detached content segments in order. An empty slice is required for
    /// attached content and represents an empty message for detached content.
    pub detached_content: &'input [MessagePart<'input>],
    /// Require this DER signer certificate. Other candidates may supply issuers.
    pub signer_certificate: Option<&'input [u8]>,
}

/// Signer path limits and compatibility policy.
pub struct SignerPathOptions<'input> {
    pub path: PathOptions<'input>,
    pub verification: VerificationPolicy,
    /// Total embedded and external records examined, including non-X.509 choices.
    pub max_candidates: usize,
    /// Total encoded bytes of the embedded collection and external candidates.
    pub max_candidate_bytes: usize,
}

/// Index slots for X.509 candidates and scratch for the signed attributes digest.
pub struct SignerWorkspace<const CANDIDATES: usize> {
    candidates: [MaybeUninit<sys::TC_bytes>; CANDIDATES],
    digest: [u8; sys::TC_CMS_SIGNED_DIGEST_BYTES as usize],
}

impl<const CANDIDATES: usize> SignerWorkspace<CANDIDATES> {
    pub const fn new() -> Self {
        Self {
            candidates: [const { MaybeUninit::uninit() }; CANDIDATES],
            digest: [0; sys::TC_CMS_SIGNED_DIGEST_BYTES as usize],
        }
    }
}

impl<const CANDIDATES: usize> Default for SignerWorkspace<CANDIDATES> {
    fn default() -> Self {
        Self::new()
    }
}

/// Caller-owned path and signer storage.
pub struct Workspace<'scratch, 'arena, const PATH: usize, const CANDIDATES: usize> {
    pub validation: &'scratch mut PathWorkspace<'arena>,
    pub search: &'scratch mut SearchWorkspace<PATH>,
    pub signer: &'scratch mut SignerWorkspace<CANDIDATES>,
    /// An empty buffer suffices for contiguous signatures.
    pub signature: &'scratch mut [u8],
}

#[cfg(tc_cms_prehashed_signer_path)]
/// Find the signer, authenticate its signature, and build a path to a configured anchor.
///
/// Supply the enclosing eContentType and check SignedData's digestAlgorithms
/// before computing the digest. This operation takes one SignerInfo and the
/// digest as inputs. Embedded certificates precede external candidates.
/// Only the supplied anchors confer trust. Check revocation separately.
///
/// The verifier receives temporary CMS digest or certificate message views.
/// Check the signature algorithm and key, and return `Error::Invalid` on a
/// failed signature. Its budget covers every candidate and path attempt.
pub fn validate_prehashed<'input, 'scratch, const PATH: usize, const CANDIDATES: usize>(
    request: SignerPathRequest<'input>,
    source: CandidateSource<'input>,
    options: &SignerPathOptions<'input>,
    workspace: Workspace<'scratch, '_, PATH, CANDIDATES>,
    verify: impl FnMut(
        SignerPathSignature<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) -> Result<DiscoveredPath<'input, 'scratch>, Error> {
    if request.signer_info.is_empty()
        || request.content_type_oid.is_empty()
        || request.digest.is_empty()
        || request.signer_certificate.is_some_and(<[u8]>::is_empty)
    {
        return Err(Error::Argument);
    }
    find_path(
        Request::Prehashed(request),
        source,
        options,
        workspace,
        verify,
    )
}

/// Check the SignedData envelope and content, authenticate its selected signer,
/// and build a path to a supplied trust anchor. Check revocation separately.
///
/// The verifier receives temporary CMS digest and certificate message views.
#[cfg(tc_cms_signed_data_path)]
pub fn validate_signed_data<'input, 'scratch, const PATH: usize, const CANDIDATES: usize>(
    request: SignedDataPathRequest<'input>,
    source: CandidateSource<'input>,
    options: &SignerPathOptions<'input>,
    workspace: Workspace<'scratch, '_, PATH, CANDIDATES>,
    verify: impl FnMut(
        SignerPathSignature<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) -> Result<DiscoveredPath<'input, 'scratch>, Error> {
    if request.encoded.is_empty()
        || request.expected_content_type_oid.is_empty()
        || request.signer_certificate.is_some_and(<[u8]>::is_empty)
    {
        return Err(Error::Argument);
    }
    find_path(
        Request::SignedData(request),
        source,
        options,
        workspace,
        verify,
    )
}

enum Request<'input> {
    #[cfg(tc_cms_prehashed_signer_path)]
    Prehashed(SignerPathRequest<'input>),
    #[cfg(tc_cms_signed_data_path)]
    SignedData(SignedDataPathRequest<'input>),
}

impl Request<'_> {
    fn build_path(
        self,
        source: &sys::TC_X509_store_source,
        options: &sys::TC_CMS_path_options,
        workspace: &sys::TC_CMS_path_workspace,
        work: &mut usize,
        report: &mut MaybeUninit<sys::TC_X509_search_report>,
    ) -> Result<(), Error> {
        match self {
            #[cfg(tc_cms_prehashed_signer_path)]
            Self::Prehashed(request) => {
                let mut signer = MaybeUninit::uninit();
                let frames = sys::TC_TLV_frames {
                    data: workspace.validation.frames.data,
                    capacity: workspace.validation.frames.capacity,
                };
                status(unsafe {
                    sys::tc_cms_signer_info_read_checked(
                        span(request.signer_info),
                        &options.verification,
                        &options.path.parsing,
                        frames,
                        work,
                        signer.as_mut_ptr(),
                    )
                })?;
                let signer = unsafe { signer.assume_init() };
                let native = sys::TC_CMS_signer_path_request {
                    signer: &signer,
                    content_type: span(request.content_type_oid),
                    digest: span(request.digest),
                    certificates: optional_span(request.certificates),
                    signer_certificate: optional_span(request.signer_certificate),
                };
                status(unsafe {
                    sys::TC_CMS_signer_path_build(
                        &native,
                        source,
                        options,
                        workspace,
                        work,
                        report.as_mut_ptr(),
                    )
                })
            }
            #[cfg(tc_cms_signed_data_path)]
            Self::SignedData(request) => {
                let native = sys::TC_CMS_validation_request {
                    encoded: span(request.encoded),
                    signer_index: request.signer_index,
                    expected_type: span(request.expected_content_type_oid),
                    detached_content: MessagePart::native_parts(request.detached_content),
                    detached_count: request.detached_content.len(),
                    signer_certificate: optional_span(request.signer_certificate),
                };
                status(unsafe {
                    sys::TC_CMS_signed_data_path_build(
                        &native,
                        source,
                        options,
                        workspace,
                        work,
                        report.as_mut_ptr(),
                    )
                })
            }
        }
    }
}

fn optional_span(bytes: Option<&[u8]>) -> sys::TC_bytes {
    bytes.filter(|bytes| !bytes.is_empty()).map_or(
        sys::TC_bytes {
            data: ptr::null(),
            length: 0,
        },
        span,
    )
}

fn find_path<'input, 'scratch, const PATH: usize, const CANDIDATES: usize>(
    request: Request<'input>,
    source: CandidateSource<'input>,
    options: &SignerPathOptions<'input>,
    workspace: Workspace<'scratch, '_, PATH, CANDIDATES>,
    mut verify: impl FnMut(
        SignerPathSignature<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) -> Result<DiscoveredPath<'input, 'scratch>, Error> {
    let policy = options.verification.native()?;
    let array = source.native();
    let mut native_source = MaybeUninit::uninit();
    status(unsafe { sys::tc_x509_store_array_source(&array, native_source.as_mut_ptr()) })?;
    // The source borrows a stack descriptor for this synchronous search.
    let native_source = unsafe { native_source.assume_init() };
    let mut verify =
        |input: SignatureInput<'_>, key: &PublicKey<'_>, budget: &mut SignatureBudget| {
            let input = match input {
                SignatureInput::Message(message) => SignerPathSignature::Certificate(message),
                SignatureInput::Digest(digest) => SignerPathSignature::Cms(digest),
            };
            verify(input, key, budget)
        };
    let native_options = sys::TC_CMS_path_options {
        path: options.path.native(message_digest_provider(&mut verify)),
        max_candidates: options.max_candidates,
        max_candidate_bytes: options.max_candidate_bytes,
        verification: policy,
    };
    let mut work = options.path.max_work;
    let native_workspace = sys::TC_CMS_path_workspace {
        // Copy the descriptor's borrowed pointers. The arena stays exclusively borrowed.
        validation: unsafe { ptr::read(&workspace.validation.native) },
        search: workspace.search.native(),
        certificates: workspace.signer.candidates.as_mut_ptr().cast(),
        certificate_capacity: CANDIDATES,
        signature: workspace.signature.as_mut_ptr(),
        signature_capacity: workspace.signature.len(),
        signed_digest: workspace.signer.digest.as_mut_ptr(),
        signed_digest_capacity: workspace.signer.digest.len(),
    };
    let mut report = MaybeUninit::uninit();
    request.build_path(
        &native_source,
        &native_options,
        &native_workspace,
        &mut work,
        &mut report,
    )?;
    // The native report borrows certificate bytes from request or source and
    // path and policy descriptors from the two caller-owned workspaces.
    let mut path = unsafe {
        decode_discovered_path(
            report.assume_init(),
            options.path.max_certificates,
            source.anchors.len(),
            workspace.validation,
            workspace.search,
        )
    }?;
    path.validation.work_used = options
        .path
        .max_work
        .checked_sub(work)
        .ok_or(Error::NativeFailure)?;
    Ok(path)
}
