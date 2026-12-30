// SPDX-License-Identifier: GPL-2.0-or-later
//! Validate an explicitly ordered certificate chain against one configured anchor.
//!
//! Validation takes the anchor-issued certificate first and the target last.
//! Discovery searches caller-owned candidates for that order. Check revocation
//! separately.

use super::cursor::read_native;
#[cfg(tc_capability = "x509-path-validate")]
use super::{
    signature::with_signature_budget, trust_anchor::TrustAnchor, AlgorithmIdentifier, MessagePart,
    SignatureBudget, SignedMessage,
};
#[cfg(tc_x509_path)]
use super::{PublicKey, UtcTime};
#[cfg(tc_capability = "x509-path-validate")]
use crate::borrowed_span;
#[cfg(tc_x509_path)]
use crate::byte_part::BytePart;
use crate::Error;
#[cfg(tc_x509_path)]
use crate::{span, tlv::Limits};
use core::mem::{size_of, MaybeUninit};
#[cfg(tc_x509_path)]
use core::slice;
use tiny_crypto_c_sys as sys;

#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-path-discover-source",
    tc_cms_signer_path
))]
pub(crate) mod discover;
#[cfg(tc_capability = "x509-path-discover-source")]
pub(crate) mod source;
#[cfg(tc_capability = "x509-path-discover")]
pub use super::source::{AnchorRecord, CandidateSource};
#[cfg(tc_capability = "x509-path-discover")]
pub use discover::discover;
#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-path-discover-source",
    tc_cms_signer_path
))]
pub use discover::{DiscoveredPath, SearchWorkspace};
#[cfg(tc_capability = "x509-path-discover-source")]
pub use source::{
    discover_from_source, CertificateSource, SourceBudget, SourceError, SourcePathError,
};

#[cfg(any(tc_x509_path, tc_capability = "x509-ocsp-verify"))]
pub use crate::byte_part::BytePart as CertificateDer;
#[cfg(tc_x509_path)]
pub use crate::byte_part::BytePart as PolicyOid;

/// Aligned storage for a path validation arena.
#[repr(transparent)]
pub struct PathStorage(MaybeUninit<sys::TC_X509_path_storage>);

crate::opaque_debug!([] PathStorage, PathStorage);

impl PathStorage {
    /// Create an empty arena unit for path validation.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }

    /// Minimum byte alignment required by the native path workspace.
    /// A slice of `PathStorage` already meets this requirement.
    pub fn alignment() -> usize {
        // SAFETY: The query returns the native workspace alignment without reading caller data.
        unsafe { sys::TC_X509_path_workspace_alignment() }
    }
}

impl Default for PathStorage {
    fn default() -> Self {
        Self::new()
    }
}

/// Capacity of the bounded arrays used during validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathCapacity {
    /// Capacity for nested processing frames.
    pub frames: usize,
    /// Capacity for extension identifiers used to detect duplicates.
    pub extension_oids: usize,
    /// Capacity for Unicode scalars used in name comparison.
    pub name_scalars: usize,
    /// Capacity for attributes used in name comparison.
    pub name_attributes: usize,
    /// Number of policy tree nodes available.
    pub policy_nodes: usize,
    /// Capacity for links between policy tree nodes.
    pub policy_edges: usize,
    /// Capacity for expected policy identifiers.
    pub policy_expected: usize,
    /// Capacity for issuer-to-subject policy mappings.
    pub policy_mappings: usize,
    /// Capacity for accepted policy identifiers.
    pub policies: usize,
    /// Maximum number of certificate records the workspace holds.
    pub certificates: usize,
}

impl PathCapacity {
    fn native(self) -> sys::TC_X509_path_capacity {
        sys::TC_X509_path_capacity {
            frames: self.frames,
            oids: self.extension_oids,
            name_scalars: self.name_scalars,
            name_attributes: self.name_attributes,
            policy_nodes: self.policy_nodes,
            policy_edges: self.policy_edges,
            policy_expected: self.policy_expected,
            policy_mappings: self.policy_mappings,
            policies: self.policies,
            path: self.certificates,
        }
    }

    /// Number of storage elements needed for these capacities.
    pub fn storage_len(self) -> Result<usize, Error> {
        // SAFETY: The temporary capacity descriptor is readable and the size output is separate.
        let bytes: usize =
            read_native(|out| unsafe { sys::TC_X509_path_workspace_size(&self.native(), out) })?;
        Ok(bytes.div_ceil(size_of::<PathStorage>()))
    }
}

/// Scratch borrowed from one caller-owned aligned arena.
pub struct PathWorkspace<'arena> {
    pub(crate) native: sys::TC_X509_path_workspace,
    _arena: core::marker::PhantomData<&'arena mut [PathStorage]>,
}

crate::opaque_debug!(['arena] PathWorkspace<'arena>, PathWorkspace);

// SAFETY: The workspace pointers refer only to the arena it borrows exclusively.
unsafe impl Send for PathWorkspace<'_> {}

impl<'arena> PathWorkspace<'arena> {
    /// Partition the caller's arena according to `capacity`. Returns an error if the arena is too
    /// small.
    pub fn new(capacity: PathCapacity, arena: &'arena mut [PathStorage]) -> Result<Self, Error> {
        // SAFETY: The caller lends aligned arena storage exclusively for the workspace lifetime.
        let native = read_native(|out| unsafe {
            sys::TC_X509_path_workspace_init(
                &capacity.native(),
                sys::TC_buffer {
                    data: arena.as_mut_ptr().cast(),
                    capacity: core::mem::size_of_val(arena),
                },
                out,
            )
        })?;
        Ok(Self {
            native,
            _arena: core::marker::PhantomData,
        })
    }
}

/// Whether the chain must yield an explicit valid certificate policy.
#[cfg(tc_x509_path)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PolicyRequirement {
    /// The path may end with an empty valid policy tree.
    #[default]
    AllowEmpty,
    /// The path must establish an explicit policy from the initial policy set.
    Explicit,
}

/// Expected role of an SCP11 X.509 peer.
#[cfg(all(
    tc_capability = "scp11-x509-certificates-core",
    any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core")
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scp11PeerRole {
    /// Authenticate the off-card peer.
    OffCardEntity,
    /// Authenticate the card security domain.
    SecurityDomain,
}

/// Exceptions to the default certificate checks. Each one accepts paths that the
/// defaults reject, so set only what a deployment's certificates need and record
/// why. The same value applies to CRL signer and OCSP responder paths.
///
/// Combine exceptions with `|`. The default is [PathExceptions::NONE].
#[cfg(any(tc_x509_path, tc_capability = "x509-ocsp-verify"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PathExceptions(u32);

#[cfg(any(tc_x509_path, tc_capability = "x509-ocsp-verify"))]
impl PathExceptions {
    /// Apply every default check.
    pub const NONE: Self = Self(0);
    /// Accept certificates that break the RFC 5280 section 4 profile:
    ///
    /// - a zero, negative or over 20 octet serial number
    /// - no authorityKeyIdentifier keyIdentifier outside self-signed certificates
    /// - no subjectKeyIdentifier in a CA certificate, or no keyUsage in an issuer
    /// - non-critical basicConstraints (CA), nameConstraints, policyConstraints or
    ///   inhibitAnyPolicy
    /// - a critical extension that the profile requires to be non-critical
    /// - a keyUsage that the certificate's own key cannot perform
    /// - a subjectAltName dNSName outside the preferred name syntax (section
    ///   4.2.1.6), where a whole left-most "*" label is allowed
    /// - a dNSName name constraint with a leading period (section 4.2.1.10), which
    ///   then matches proper subdomains only
    ///
    /// An excluded `.example.com` constraint leaves `example.com` itself
    /// allowed. Signatures, validity, names, policies and cA are still checked.
    pub const ALLOW_PROFILE_VIOLATIONS: Self = Self(sys::TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS);
    /// Ignore the validity period of an anchor certificate. A retired root then
    /// stays trusted until its record is removed.
    pub const ALLOW_EXPIRED_ANCHOR: Self = Self(sys::TC_X509_PATH_ALLOW_EXPIRED_ANCHOR);
    /// Accept an anchor certificate whose basicConstraints says cA FALSE. Its key
    /// was issued for another purpose, and whoever holds it can issue certificates
    /// this path accepts.
    pub const ALLOW_NON_CA_ANCHOR: Self = Self(sys::TC_X509_PATH_ALLOW_NON_CA_ANCHOR);
    /// Accept signatures over SHA-1. Chosen-prefix collisions let an attacker
    /// prepare two certificates that share one signature.
    pub const ALLOW_SHA1: Self = Self(sys::TC_X509_PATH_ALLOW_SHA1);
    /// Accept keys below 112-bit strength: RSA under 2048 bits and curves under
    /// 224 bits. The build must also support the size.
    pub const ALLOW_WEAK_KEYS: Self = Self(sys::TC_X509_PATH_ALLOW_WEAK_KEYS);
    /// Accept nameConstraints, policyConstraints and inhibitAnyPolicy extensions
    /// marked non-critical (RFC 5280 sections 4.2.1.10, 4.2.1.11 and 4.2.1.14
    /// require them to be critical). The constraints still apply. The PIV, PIV-I,
    /// CIV and TWIC card validators set this themselves.
    pub const ALLOW_NONCRITICAL_CONSTRAINTS: Self =
        Self(sys::TC_X509_PATH_ALLOW_NONCRITICAL_CONSTRAINTS);

    /// The native `TC_X509_PATH_ALLOW_*` bits.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

#[cfg(any(tc_x509_path, tc_capability = "x509-ocsp-verify"))]
impl core::ops::BitOr for PathExceptions {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Limits and application requirements for one path validation.
#[cfg(tc_x509_path)]
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct PathOptions<'a> {
    /// Time at which to evaluate the supplied evidence.
    pub at: UtcTime,
    /// Clock difference allowed by the time checks, in seconds.
    pub clock_skew_seconds: u32,
    /// Limits for processing encoded inputs.
    pub parsing: Limits,
    /// Upper bound on the number of certificates processed.
    pub max_certificates: usize,
    /// Maximum input size in bytes.
    pub max_input: usize,
    /// Upper bound on work charged to this operation.
    pub max_work: usize,
    /// DER OID contents. An empty list allows any policy.
    pub initial_policies: &'a [PolicyOid<'a>],
    /// Policy acceptance criterion for the resulting path.
    pub policy_requirement: PolicyRequirement,
    /// Required target KeyUsage bits in the native `TC_KEY_USAGE_*` numbering.
    pub required_key_usage: Option<u16>,
    /// A required ExtendedKeyUsage purpose, as DER OID contents.
    pub required_eku: Option<&'a [u8]>,
    /// Require an explicit purpose match even when anyExtendedKeyUsage is present.
    pub inhibit_any_eku: bool,
    /// Apply the purpose match only to the target certificate.
    pub eku_target_only: bool,
    /// Certificate checks this path may skip. CRL signer policies carry their own.
    pub exceptions: PathExceptions,
    /// The caller checks revocation of this path next, so a critical
    /// cRLDistributionPoints (RFC 5280 section 4.2.1.13) is accepted after its
    /// points are parsed. A path accepted with this set has not been checked
    /// for revocation. Set it only when every revocation result but good
    /// rejects the path. Validation through a [trust
    /// context](crate::x509::trust::Context) sets it itself.
    pub revocation_follows: bool,
    /// Most intermediates the path may hold, or `None` for no limit. The target
    /// and self-issued intermediates are left out, so `Some(0)` means the anchor
    /// issued the target (RFC 5280 section 6.1.4(l)). A deeper path is invalid,
    /// while `max_certificates` still bounds every certificate with a limit error.
    pub max_depth: Option<usize>,
    /// Require a TLS server path that follows the CA/Browser Forum TLS Baseline
    /// Requirements 2.3.2, with the target as the server certificate. The anchor
    /// must come from the root certificate, since a name and key returns
    /// [crate::Error::Unsupported]. So does a build without the
    /// `x509-baseline-requirements` feature. Exceptions leave these rules in
    /// force. Public suffixes, internal names, reserved addresses, revocation and
    /// host name matching are not covered.
    pub baseline_requirements: bool,
    /// Check the SCP11 role policy and key usage throughout this path.
    #[cfg(all(
        tc_capability = "scp11-x509-certificates-core",
        any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core")
    ))]
    pub scp11_peer: Option<Scp11PeerRole>,
}

#[cfg(tc_x509_path)]
crate::opaque_debug!(['a] PathOptions<'a>, PathOptions);

#[cfg(tc_x509_path)]
impl PathOptions<'_> {
    /// Bound the path length, encoded bytes and validation work at the given evaluation time.
    pub const fn new(
        at: UtcTime,
        parsing: Limits,
        max_certificates: usize,
        max_input: usize,
        max_work: usize,
    ) -> Self {
        Self {
            at,
            parsing,
            max_certificates,
            max_input,
            max_work,
            clock_skew_seconds: 0,
            initial_policies: &[],
            policy_requirement: PolicyRequirement::AllowEmpty,
            required_key_usage: None,
            required_eku: None,
            inhibit_any_eku: false,
            eku_target_only: false,
            exceptions: PathExceptions::NONE,
            revocation_follows: false,
            max_depth: None,
            baseline_requirements: false,
            #[cfg(all(
                tc_capability = "scp11-x509-certificates-core",
                any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core")
            ))]
            scp11_peer: None,
        }
    }

    pub(crate) fn native(
        &self,
        signatures: sys::TC_X509_signature_provider,
    ) -> sys::TC_X509_path_options {
        let flags = (u32::from(self.policy_requirement == PolicyRequirement::Explicit)
            * sys::TC_X509_PATH_REQUIRE_EXPLICIT_POLICY)
            | (u32::from(self.required_key_usage.is_some()) * sys::TC_X509_PATH_REQUIRE_KEY_USAGE)
            | (u32::from(self.required_eku.is_some())
                * sys::TC_X509_PATH_REQUIRE_EXTENDED_KEY_USAGE)
            | (u32::from(self.inhibit_any_eku) * sys::TC_X509_PATH_INHIBIT_ANY_PURPOSE)
            | (u32::from(self.eku_target_only) * sys::TC_X509_PATH_PURPOSE_TARGET_ONLY)
            | (u32::from(self.baseline_requirements) * sys::TC_X509_PATH_BASELINE_REQUIREMENTS)
            | self.exceptions.bits();
        #[cfg(all(
            tc_capability = "scp11-x509-certificates-core",
            any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core")
        ))]
        let flags = flags
            | match self.scp11_peer {
                Some(Scp11PeerRole::OffCardEntity) => sys::TC_X509_PATH_SCP11_OCE,
                Some(Scp11PeerRole::SecurityDomain) => sys::TC_X509_PATH_SCP11_SD,
                None => 0,
            };
        sys::TC_X509_path_options {
            at: self.at.native(),
            clock_skew_seconds: self.clock_skew_seconds,
            parsing: self.parsing.into(),
            max_certificates: self.max_certificates,
            max_input: self.max_input,
            max_work: self.max_work,
            signatures,
            initial_policies: BytePart::native_parts(self.initial_policies),
            initial_policy_count: self.initial_policies.len(),
            anchor_names: sys::TC_X509_name_constraints {
                permitted: span(&[]),
                excluded: span(&[]),
            },
            purpose: span(self.required_eku.unwrap_or_default()),
            key_usage: self.required_key_usage.unwrap_or_default(),
            flags,
            max_depth: self.max_depth.unwrap_or(0),
            has_max_depth: self.max_depth.is_some().into(),
            revocation_follows: u8::from(self.revocation_follows),
        }
    }
}

/// The target key, work charged by validation, and the resulting valid policies.
#[cfg(tc_x509_path)]
pub struct ValidPath<'a, 'scratch> {
    /// Authenticated public key from the target certificate.
    pub public_key: PublicKey<'a>,
    /// Units consumed while validating this path.
    pub work_used: usize,
    policies: &'scratch [sys::TC_bytes],
}

#[cfg(tc_x509_path)]
crate::opaque_debug!(['a, 'scratch] ValidPath<'a, 'scratch>, ValidPath);

#[cfg(tc_x509_path)]
impl<'a> ValidPath<'a, '_> {
    /// Iterate the contents of the accepted policy OIDs.
    pub fn policies(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.policies.iter().map(|policy| {
            // SAFETY: The validator returns OID contents borrowed from the chain,
            // initial policies, anchor, or its static anyPolicy OID.
            unsafe { slice::from_raw_parts(policy.data, policy.length) }
        })
    }
}

#[cfg(tc_capability = "x509-path-validate")]
struct Provider<'a, F> {
    chain: &'a [CertificateDer<'a>],
    anchor_key: PublicKey<'a>,
    index: usize,
    verify: F,
}

#[cfg(tc_capability = "x509-path-validate")]
unsafe extern "C" fn verify_certificate<F>(
    context: *mut core::ffi::c_void,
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
    // SAFETY: The native validator calls the provider once per certificate, in order,
    // borrowing its TBS encoding and the previous certificate's public key.
    let provider = unsafe { &mut *context.cast::<Provider<'_, F>>() };
    // SAFETY: The verifier borrows the path work counter exclusively until it returns.
    with_signature_budget(unsafe { &mut *work }, |budget| {
        if count != 1 {
            return Err(Error::NativeFailure);
        }
        let input = provider
            .chain
            .get(provider.index)
            .ok_or(Error::NativeFailure)?
            .as_bytes();
        // SAFETY: The one-part count check makes the first message descriptor readable.
        let signed_bytes = borrowed_span(input, unsafe { message.read() })?;
        let parts = [MessagePart::new(signed_bytes)];
        let signed = SignedMessage {
            parts: &parts,
            // SAFETY: The callback supplies the parsed algorithm of the current certificate.
            algorithm: AlgorithmIdentifier::from_native(input, unsafe { algorithm.read() })?,
            signature: borrowed_span(input, signature)?,
        };
        let issuer = match provider.index.checked_sub(1) {
            Some(previous) => {
                // SAFETY: The issuer descriptor is live and its spans are checked against the prior DER.
                PublicKey::from_native(provider.chain[previous].as_bytes(), unsafe {
                    issuer.read()
                })?
            }
            None => provider.anchor_key,
        };
        (provider.verify)(&signed, &issuer, budget)?;
        provider.index += 1;
        Ok(())
    })
}

/// Validate the chain using the supplied verifier for its certificate signatures.
///
/// Use [`TrustAnchor::new`] for an issuer name and key alone. When the anchor
/// carries path controls, pass it intact so validation also enforces them.
///
/// The verifier must check the signature under the provided issuer key and
/// algorithm before returning success. An accepted path borrows the chain,
/// policies and workspace until the result is dropped.
#[cfg(tc_capability = "x509-path-validate")]
pub fn validate<'a, 'scratch, F>(
    chain: &'a [CertificateDer<'a>],
    anchor: TrustAnchor<'a>,
    options: &PathOptions<'a>,
    workspace: &'scratch mut PathWorkspace<'_>,
    verify: F,
) -> Result<ValidPath<'a, 'scratch>, Error>
where
    F: FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
{
    let mut provider = Provider {
        chain,
        anchor_key: anchor.public_key,
        index: 0,
        verify,
    };
    let native_options = options.native(sys::TC_X509_signature_provider {
        verify: Some(verify_certificate::<F>),
        verify_digest: None,
        context: (&mut provider as *mut Provider<'_, F>).cast(),
    });
    // SAFETY: The chain, anchor and verifier outlive the call and the workspace is exclusive.
    let report: sys::TC_X509_path_report = read_native(|out| unsafe {
        sys::TC_X509_path_validate_with_anchor(
            BytePart::native_parts(chain),
            chain.len(),
            &anchor.native(),
            &native_options,
            &workspace.native,
            out,
        )
    })?;
    let target = chain.last().ok_or(Error::NativeFailure)?.as_bytes();
    valid_report(target, report, workspace)
}

#[cfg(tc_x509_path)]
fn valid_report<'a, 'scratch>(
    target: &'a [u8],
    report: sys::TC_X509_path_report,
    workspace: &'scratch PathWorkspace<'_>,
) -> Result<ValidPath<'a, 'scratch>, Error> {
    let policies = if report.policy_count == 0 {
        &[]
    } else {
        if report.policies != workspace.native.policies
            || report.policy_count > workspace.native.policy_capacity
        {
            return Err(Error::NativeFailure);
        }
        // SAFETY: Successful validation initializes exactly policy_count entries.
        unsafe { slice::from_raw_parts(report.policies, report.policy_count) }
    };
    Ok(ValidPath {
        public_key: PublicKey::from_native(target, report.public_key)?,
        work_used: report.work_used,
        policies,
    })
}
