// SPDX-License-Identifier: GPL-2.0-or-later
//! Inspect retained PIV and TWIC checks and apply explicit requirements.
//! Only a trusted producer establishes the provenance of a report.
//!
//! ```
//! use core::num::NonZeroU8;
//! use tiny_crypto_rust::{
//!     piv::card_report::{Kind, Report, Requirement},
//!     Verdict,
//! };
//!
//! fn checked_path(report: &Report<'_>, key: NonZeroU8) -> Verdict {
//!     report.accepts(&[
//!         Requirement::new(Kind::CertificatePath).for_key(key),
//!         Requirement::new(Kind::Revocation).for_key(key),
//!     ])
//! }
//! ```

use crate::Error;
use core::num::{NonZeroU16, NonZeroU8};
use tiny_crypto_c_sys as sys;

macro_rules! report_field {
    ($(#[$doc:meta])* $name:ident, $repr:ident, $($(#[$note:meta])* $variant:ident = $constant:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr($repr)]
        $(#[$doc])*
        pub enum $name {
            $($(#[$note])* $variant = sys::$constant as $repr),+
        }

        impl $name {
            fn decode(value: $repr) -> Option<Self> {
                match value {
                    $(n if n == Self::$variant as $repr => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

report_field!(
    /// Verification step associated with a report entry.
    Kind,
    u8,
    /// Require the object selected by the active profile.
    MandatoryObject = TC_PIV_check_kind_TC_PIV_CHECK_MANDATORY_OBJECT,
    /// Check the certificate path against the configured trust anchors.
    CertificatePath = TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_PATH,
    /// Check certificate status using revocation evidence.
    Revocation = TC_PIV_check_kind_TC_PIV_CHECK_REVOCATION,
    /// Compare the card and certificate identifiers.
    CertificateIdentifiers = TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_IDENTIFIERS,
    /// Cardholder Unique Identifier object.
    Chuid = TC_PIV_check_kind_TC_PIV_CHECK_CHUID,
    /// Check the Security Object signer and signature.
    SecuritySignature = TC_PIV_check_kind_TC_PIV_CHECK_SECURITY_SIGNATURE,
    /// Match object bytes to the signed digest list.
    SecurityDigest = TC_PIV_check_kind_TC_PIV_CHECK_SECURITY_DIGEST,
    /// Biometric data and its accompanying signature.
    Biometric = TC_PIV_check_kind_TC_PIV_CHECK_BIOMETRIC,
    /// Compare the printed expiration date with the authenticated date.
    PrintedExpiration = TC_PIV_check_kind_TC_PIV_CHECK_PRINTED_EXPIRATION,
    /// Check the advertised application and access settings for consistency.
    DiscoveryConsistency = TC_PIV_check_kind_TC_PIV_CHECK_DISCOVERY_CONSISTENCY,
    /// Certificate for authenticating the secure messaging signer.
    SecureMessagingSigner = TC_PIV_check_kind_TC_PIV_CHECK_SM_SIGNER,
    /// Verify the card-verifiable certificate used for secure messaging.
    SecureMessagingCvc = TC_PIV_check_kind_TC_PIV_CHECK_SM_CVC,
    /// Check possession of the private key in the selected slot.
    KeyProof = TC_PIV_check_kind_TC_PIV_CHECK_KEY_PROOF,
    /// Compare multiple copies of the same object.
    CopyMatch = TC_PIV_check_kind_TC_PIV_CHECK_COPY_MATCH,
);

report_field!(
    /// Whether the requested check passed, failed or lacked evidence.
    Outcome,
    u8,
    /// The check succeeded.
    Passed = TC_PIV_check_outcome_TC_PIV_CHECK_PASSED,
    /// The supplied evidence failed this check.
    Failed = TC_PIV_check_outcome_TC_PIV_CHECK_FAILED,
    /// The check could not establish a result.
    NotCheckable = TC_PIV_check_outcome_TC_PIV_CHECK_NOT_CHECKABLE,
);

report_field!(
    /// Explanation for the recorded outcome.
    Reason,
    u8,
    /// No additional reason was reported.
    None = TC_PIV_check_reason_TC_PIV_REASON_NONE,
    /// The requested object was absent.
    Absent = TC_PIV_check_reason_TC_PIV_REASON_ABSENT,
    /// The response contained an empty object.
    Empty = TC_PIV_check_reason_TC_PIV_REASON_EMPTY,
    /// Access to the object requires additional authorization.
    Restricted = TC_PIV_check_reason_TC_PIV_REASON_RESTRICTED,
    /// The card denied access.
    Denied = TC_PIV_check_reason_TC_PIV_REASON_DENIED,
    /// Required evidence was unavailable.
    NoEvidence = TC_PIV_check_reason_TC_PIV_REASON_NO_EVIDENCE,
    /// The source or algorithm cannot support this request.
    Unsupported = TC_PIV_check_reason_TC_PIV_REASON_UNSUPPORTED,
    /// A prerequisite check did not succeed.
    Dependency = TC_PIV_check_reason_TC_PIV_REASON_DEPENDENCY,
    /// The caller did not request this check.
    NotRequested = TC_PIV_check_reason_TC_PIV_REASON_NOT_REQUESTED,
    /// A configured resource bound was reached.
    Limit = TC_PIV_check_reason_TC_PIV_REASON_LIMIT,
    /// The card returned a status preventing completion.
    CardStatus = TC_PIV_check_reason_TC_PIV_REASON_CARD_STATUS,
    /// The object exceeded the configured size bound.
    Oversized = TC_PIV_check_reason_TC_PIV_REASON_OVERSIZED,
    /// The OCSP responder does not know the certificate.
    RevocationUnknown = TC_PIV_check_reason_TC_PIV_REASON_REVOCATION_UNKNOWN,
);

report_field!(
    /// Underlying validation status for this result.
    Status,
    i32,
    /// The verification succeeded.
    Valid = TC_result_TC_RESULT_OK,
    /// The supplied data failed verification.
    Invalid = TC_result_TC_RESULT_INVALID,
    /// Evidence records this certificate as revoked.
    Revoked = TC_result_TC_RESULT_REVOKED,
    /// The OCSP responder does not know the certificate.
    RevocationUnknown = TC_result_TC_RESULT_REVOCATION_UNKNOWN,
    /// Required evidence was unavailable.
    Unavailable = TC_result_TC_RESULT_UNAVAILABLE,
    /// The source or algorithm cannot support this request.
    Unsupported = TC_result_TC_RESULT_UNSUPPORTED,
    /// A configured resource bound was reached.
    Limit = TC_result_TC_RESULT_LIMIT,
);

/// One scalar result, independent of the report's backing storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Check {
    /// Category of the requested check.
    pub kind: Kind,
    /// Disposition of this individual check.
    pub outcome: Outcome,
    /// Reason this check passed, failed or could not run.
    pub reason: Reason,
    /// Underlying validation status for the reported outcome.
    pub status: Status,
    /// Data object identifier, when the check targets a specific container.
    pub container: Option<NonZeroU16>,
    /// Card key reference associated with this item.
    pub key_reference: Option<NonZeroU8>,
    /// Card response status, when an exchange occurred.
    pub card_status: Option<NonZeroU16>,
}

impl Check {
    fn decode(raw: &sys::TC_PIV_check) -> Option<Self> {
        Some(Self {
            kind: Kind::decode(raw.kind)?,
            outcome: Outcome::decode(raw.outcome)?,
            reason: Reason::decode(raw.reason)?,
            status: Status::decode(raw.status)?,
            container: NonZeroU16::new(raw.container),
            key_reference: NonZeroU8::new(raw.key_reference),
            card_status: NonZeroU16::new(raw.card_status),
        })
    }
}

/// Match a check kind, optionally narrowed to a key and container ID.
#[repr(transparent)]
pub struct Requirement(sys::TC_PIV_check_requirement);

crate::opaque_debug!([] Requirement, Requirement);

impl Requirement {
    /// Match every key and container of this kind.
    pub const fn new(kind: Kind) -> Self {
        Self(sys::TC_PIV_check_requirement {
            kind: kind as u8,
            key_reference: 0,
            container: 0,
        })
    }

    #[must_use]
    /// Restrict this requirement to the given key reference.
    pub fn for_key(&self, key: NonZeroU8) -> Self {
        let mut result = self.clone();
        result.0.key_reference = key.get();
        result
    }

    #[must_use]
    /// Restrict this requirement to the specified object container.
    pub fn for_container(&self, id: NonZeroU16) -> Self {
        let mut result = self.clone();
        result.0.container = id.get();
        result
    }
}

impl Clone for Requirement {
    fn clone(&self) -> Self {
        Self(sys::TC_PIV_check_requirement {
            kind: self.0.kind,
            key_reference: self.0.key_reference,
            container: self.0.container,
        })
    }
}

/// An immutable view of a completed native card report.
pub struct Report<'a>(&'a sys::TC_PIV_card_report);

crate::opaque_debug!(['a] Report<'a>, Report);

impl<'a> Report<'a> {
    /// Borrow a report produced by a trusted native card check.
    /// Checks the count and scalar codes without following any retained pointers.
    #[cfg_attr(not(any(test, tc_capability = "piv-card-check")), allow(dead_code))]
    pub(crate) fn from_native(native: &'a sys::TC_PIV_card_report) -> Result<Self, Error> {
        let entries = native.checks.get(..native.count).ok_or(Error::Invalid)?;
        if entries.iter().any(|raw| Check::decode(raw).is_none()) {
            return Err(Error::Invalid);
        }
        Ok(Self(native))
    }

    /// Each entry in the order in which it was checked.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Check> + '_ {
        self.0.checks[..self.0.count]
            .iter()
            .map(|raw| Check::decode(raw).expect("entry validated on construction"))
    }

    /// Return the first matching entry. Use [Self::accepts] for a decision.
    pub fn find(&self, requirement: &Requirement) -> Option<Check> {
        // SAFETY: A non-null result points into the borrowed report.
        unsafe { sys::TC_PIV_card_report_find(self.0, &requirement.0).as_ref() }
            .and_then(Check::decode)
    }

    /// Require a nonempty list, at least one match per requirement and
    /// a passing outcome on every match, including duplicates.
    pub fn accepts(&self, required: &[Requirement]) -> crate::Verdict {
        // SAFETY: The transparent requirement array stays borrowed for the call.
        let accepted = unsafe {
            sys::TC_PIV_card_report_accepts(self.0, required.as_ptr().cast(), required.len())
        };
        crate::Verdict::from_bool(accepted == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> sys::TC_PIV_card_report {
        // SAFETY: The native report holds integers and pointers, so all zeros is a
        // value of it. Its views stay empty.
        let mut native: sys::TC_PIV_card_report = unsafe { core::mem::zeroed() };
        native.count = 3;
        native.checks[0] = sys::TC_PIV_check {
            kind: sys::TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_PATH as u8,
            outcome: sys::TC_PIV_check_outcome_TC_PIV_CHECK_PASSED as u8,
            status: sys::TC_result_TC_RESULT_OK,
            reason: sys::TC_PIV_check_reason_TC_PIV_REASON_NONE as u8,
            container: 0x0500,
            key_reference: 0x9e,
            card_status: 0,
        };
        native.checks[1] = sys::TC_PIV_check {
            kind: sys::TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_PATH as u8,
            outcome: sys::TC_PIV_check_outcome_TC_PIV_CHECK_FAILED as u8,
            status: sys::TC_result_TC_RESULT_REVOKED,
            reason: sys::TC_PIV_check_reason_TC_PIV_REASON_NONE as u8,
            container: 0x0101,
            key_reference: 0x9a,
            card_status: 0,
        };
        native.checks[2] = sys::TC_PIV_check {
            kind: sys::TC_PIV_check_kind_TC_PIV_CHECK_KEY_PROOF as u8,
            outcome: sys::TC_PIV_check_outcome_TC_PIV_CHECK_NOT_CHECKABLE as u8,
            status: sys::TC_result_TC_RESULT_UNAVAILABLE,
            reason: sys::TC_PIV_check_reason_TC_PIV_REASON_DENIED as u8,
            container: 0x0500,
            key_reference: 0x9e,
            card_status: 0x6982,
        };
        native
    }

    #[test]
    fn find_returns_the_first_match_while_acceptance_requires_every_match() {
        let native = report();
        let report = Report::from_native(&native).unwrap();
        let path = Requirement::new(Kind::CertificatePath);
        let authentication = path.for_key(NonZeroU8::new(0x9e).unwrap());
        let proof = Requirement::new(Kind::KeyProof);
        let missing = Requirement::new(Kind::Chuid);
        assert_eq!(report.iter().len(), 3);
        assert_eq!(report.find(&path).unwrap().outcome, Outcome::Passed);
        let revoked = report
            .find(&path.for_container(NonZeroU16::new(0x0101).unwrap()))
            .unwrap();
        assert_eq!(revoked.status, Status::Revoked);
        assert_eq!(revoked.outcome, Outcome::Failed);
        assert_eq!(revoked.key_reference, NonZeroU8::new(0x9a));
        let denied = report.find(&proof).unwrap();
        assert_eq!(denied.outcome, Outcome::NotCheckable);
        assert_eq!(denied.reason, Reason::Denied);
        assert_eq!(denied.card_status, NonZeroU16::new(0x6982));
        assert_eq!(report.find(&missing), None);
        assert!(report
            .accepts(core::slice::from_ref(&authentication))
            .passed());
        assert!(!report.accepts(&[path]).passed());
        assert!(!report.accepts(&[authentication.clone(), proof]).passed());
        assert!(!report.accepts(&[authentication, missing]).passed());
        assert!(!report.accepts(&[]).passed());
    }

    #[test]
    fn reject_invalid_native_counts_and_unknown_entry_values() {
        let mut native = report();
        native.count = native.checks.len() + 1;
        assert!(matches!(Report::from_native(&native), Err(Error::Invalid)));
        native.count = 1;
        native.checks[0].outcome = u8::MAX;
        assert!(matches!(Report::from_native(&native), Err(Error::Invalid)));
    }
}
