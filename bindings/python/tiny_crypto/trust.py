# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Trust records, compatibility choices and validation reports."""
import ctypes as ffi
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum, IntFlag
from typing import NamedTuple, Optional

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import Status, TinyCryptoError, _Span, _Trust, _ValidationReport, _bytes, _unsigned
from ._core import (
    ParseLimits, VALIDATION_MAX_ANCHORS, VALIDATION_MAX_CANDIDATES, VALIDATION_MAX_CRLS,
    VALIDATION_MAX_PARTS, _native_error, _utc_fields, _validation_inputs, _validation_spans,
)
from .x509 import CrlMatch


class Revocation(IntEnum):
    """Require status evidence or check it when available. Inspect revocation_checked on success."""

    REQUIRED = 0
    """Require applicable revocation evidence for validation. A certificate with noRevAvail
    (RFC 9608) has none, so it passes with revocation_checked false."""
    WHEN_AVAILABLE = 1
    """Check evidence when supplied and inspect revocation_checked in the report."""
    REQUIRED_FOR_ALL = 2
    """As REQUIRED, and a certificate with noRevAvail needs evidence too."""


class ValidationCompatibility(IntFlag):
    """Opt in to individual compatibility rules for a single validation call.

    STRICT is zero. Combine flags with |. CRL_THIS_UPDATE orders unnumbered
    CRLs by timestamp. CMS_BER_ENVELOPE and CMS_BER_ATTRIBUTES apply separately
    to framing and signed attributes. CMS_ABSENT_RSA_PARAMETERS permits absent
    rsaEncryption parameters. Only CRL_THIS_UPDATE applies outside CMS.
    """

    STRICT = 0
    """Require standard encodings and CRL numbering."""
    CRL_THIS_UPDATE = 1
    """Permit ordering unnumbered CRLs by their thisUpdate times."""
    CMS_BER_ENVELOPE = 2
    """Accept BER framing for the outer CMS message."""
    CMS_BER_ATTRIBUTES = 4
    """Allow definite-length signed attributes in their received order."""
    CMS_ABSENT_RSA_PARAMETERS = 8
    """Allow omission of the rsaEncryption NULL parameters in CMS."""

    @classmethod
    def _missing_(cls, value):
        # IntFlag normally maps -1 to every exception.
        if isinstance(value, int) and value < 0:
            raise ValueError("negative compatibility mask")
        return super()._missing_(value)


class PathExceptions(IntFlag):
    """Exceptions to the default certificate checks.

    Each one accepts paths that the defaults reject, so set only what a
    deployment's certificates need and record why. NONE is zero. Combine flags
    with |. Trust.exceptions, PathPolicy.exceptions and the exceptions argument
    of verify_ocsp apply to CRL signer and OCSP responder paths too.
    """

    NONE = 0
    """Apply every default check."""
    ALLOW_PROFILE_VIOLATIONS = _Native.X509_PATH_ALLOW_PROFILE_VIOLATIONS
    """Accept certificates that break the RFC 5280 section 4 profile:

    - a zero, negative or over 20 octet serial number
    - no authorityKeyIdentifier keyIdentifier outside self-signed certificates
    - no subjectKeyIdentifier in a CA certificate, or no keyUsage in an issuer
    - non-critical basicConstraints (CA), nameConstraints, policyConstraints or
      inhibitAnyPolicy
    - a critical extension that the profile requires to be non-critical
    - a keyUsage that the certificate's own key cannot perform
    - a subjectAltName dNSName outside the preferred name syntax (section
      4.2.1.6), where a whole left-most "*" label is allowed
    - a dNSName name constraint with a leading period (section 4.2.1.10), which
      then matches proper subdomains only

    An excluded ``.example.com`` constraint leaves ``example.com`` itself
    allowed. Signatures, validity, names, policies and cA are still checked.
    """
    ALLOW_EXPIRED_ANCHOR = _Native.X509_PATH_ALLOW_EXPIRED_ANCHOR
    """Ignore the validity period of an anchor certificate. A retired root then
    stays trusted until its record is removed."""
    ALLOW_NON_CA_ANCHOR = _Native.X509_PATH_ALLOW_NON_CA_ANCHOR
    """Accept an anchor certificate whose basicConstraints says cA FALSE. Its key
    was issued for another purpose, and whoever holds it can issue certificates
    this path accepts."""
    ALLOW_SHA1 = _Native.X509_PATH_ALLOW_SHA1
    """Accept signatures over SHA-1. Chosen-prefix collisions let an attacker
    prepare two certificates that share one signature."""
    ALLOW_WEAK_KEYS = _Native.X509_PATH_ALLOW_WEAK_KEYS
    """Accept keys below 112-bit strength: RSA under 2048 bits and curves under
    224 bits. The build must also support the size."""
    ALLOW_NONCRITICAL_CONSTRAINTS = _Native.X509_PATH_ALLOW_NONCRITICAL_CONSTRAINTS
    """Accept nameConstraints, policyConstraints and inhibitAnyPolicy extensions
    marked non-critical (RFC 5280 sections 4.2.1.10, 4.2.1.11 and 4.2.1.14
    require them to be critical). The constraints still apply. The PIV, PIV-I,
    CIV and TWIC card validators set this themselves."""

    @classmethod
    def _missing_(cls, value):
        # IntFlag normally maps -1 to every exception.
        if isinstance(value, int) and value < 0:
            raise ValueError("negative exception mask")
        return super()._missing_(value)


class PathFlags(IntFlag):
    """Requirements a certificate path must meet, beyond the default checks.

    Combine with |. Exceptions that relax a check are PathExceptions.
    """

    NONE = 0
    REQUIRE_EXPLICIT_POLICY = _Host.X509_PATH_REQUIRE_EXPLICIT_POLICY
    """Require an acceptable certificate policy on the path (RFC 5280 section 6.1.1 (g))."""
    INHIBIT_MAPPING = _Host.X509_PATH_INHIBIT_MAPPING
    """Refuse policy mapping (RFC 5280 section 6.1.1 (e))."""
    INHIBIT_ANY_POLICY = _Host.X509_PATH_INHIBIT_ANY_POLICY
    """Ignore anyPolicy (RFC 5280 section 6.1.1 (f))."""
    REQUIRE_KEY_USAGE = _Host.X509_PATH_REQUIRE_KEY_USAGE
    """Require keyUsage in the target."""
    REQUIRE_EXTENDED_KEY_USAGE = _Host.X509_PATH_REQUIRE_EXTENDED_KEY_USAGE
    """Require extendedKeyUsage in the target."""
    INHIBIT_ANY_PURPOSE = _Host.X509_PATH_INHIBIT_ANY_PURPOSE
    """Require the named purpose when extendedKeyUsage is present."""
    PURPOSE_TARGET_ONLY = _Host.X509_PATH_PURPOSE_TARGET_ONLY
    """Apply the purpose to the target alone."""
    SCP11_OCE = _Host.X509_PATH_SCP11_OCE
    """Apply the SCP11 off-card entity rules."""
    SCP11_SD = _Host.X509_PATH_SCP11_SD
    """Apply the SCP11 security domain rules."""
    REVOCATION_FOLLOWS = _Host.X509_PATH_REVOCATION_FOLLOWS
    """The caller checks revocation of the same path next and rejects every result but good."""


_POLICY_FLAGS = (PathFlags.REQUIRE_EXPLICIT_POLICY | PathFlags.INHIBIT_MAPPING
                 | PathFlags.INHIBIT_ANY_POLICY)


def _flags(value, allowed=~0):
    if not isinstance(value, PathFlags):
        raise TypeError("expected PathFlags")
    if int(value) & ~allowed:
        raise ValueError("unsupported path flags")
    return int(value)


def _max_depth(value):
    """Check an optional depth limit and return it."""
    return None if value is None else _unsigned(value, ffi.c_size_t(-1).value)


def _path_exceptions(value):
    if not isinstance(value, PathExceptions):
        raise TypeError("expected PathExceptions flags")
    if int(value) & ~_Native.X509_PATH_EXCEPTIONS:
        raise ValueError("unsupported path exception flags")
    return int(value)


_CMS_COMPATIBILITY = (ValidationCompatibility.CRL_THIS_UPDATE
                      | ValidationCompatibility.CMS_BER_ENVELOPE
                      | ValidationCompatibility.CMS_BER_ATTRIBUTES
                      | ValidationCompatibility.CMS_ABSENT_RSA_PARAMETERS)


class ValidationError(TinyCryptoError, ValueError):
    """Validation failed. Inspect status to distinguish rejection from missing evidence.

    Compare the numeric result with Status.REVOKED, Status.UNAVAILABLE or
    Status.REVOCATION_UNKNOWN, an OCSP responder that does not know the certificate.
    A lack of evidence cannot establish that a certificate is unrevoked.
    """

    def __init__(self, status: int):
        self.status = status
        super().__init__(f"credential validation failed with status {status}")


@dataclass(frozen=True)
class TrustRecords:
    """Immutable DER inputs for a trust publication.

    Use anchors for locally trusted roots, candidates for untrusted issuers
    and CRL signers, and crls for revocation evidence. Construction copies each
    sequence into a tuple. Empty sequences are allowed when staging a store.
    """

    anchors: Sequence[bytes] = ()
    """DER roots explicitly selected by the local trust policy."""
    candidates: Sequence[bytes] = ()
    """Untrusted DER path-building candidates, including potential CRL signers."""
    crls: Sequence[bytes] = ()
    """DER revocation lists to check against the selected issuers."""

    def __post_init__(self) -> None:
        for name, limit in (("anchors", VALIDATION_MAX_ANCHORS),
                            ("candidates", VALIDATION_MAX_CANDIDATES),
                            ("crls", VALIDATION_MAX_CRLS)):
            values = _validation_inputs(getattr(self, name), limit)
            for value in values:
                _bytes(value)
            object.__setattr__(self, name, values)

    def _records(self):
        roots = _validation_spans(self.anchors)
        issuers = _validation_spans(self.candidates)
        crls = _validation_spans(self.crls)
        return _Trust(roots, len(roots), issuers, len(issuers), crls, len(crls))


@dataclass(frozen=True)
class Trust(TrustRecords):
    """Configure certificate validation with at least one locally trusted anchor.

    Supply DER certificates and CRLs as bytes. Place supporting certificates,
    including CRL signers, in candidates. An empty anchor list raises ValueError.
    """

    anchors: Sequence[bytes] = field()
    exceptions: PathExceptions = PathExceptions.NONE
    """Certificate checks to skip in every path, CRL signers and OCSP responders
    included. A trust store keeps records only, so set this on the Trust it
    returns, for example with dataclasses.replace."""
    max_depth: Optional[int] = None
    """Most intermediates the target path may hold, or None for no limit. The
    target and self-issued intermediates are left out, so 0 means the anchor
    issued the target (RFC 5280 section 6.1.4(l)). CRL signer paths are
    unlimited. A trust store keeps records only, so set this like exceptions."""
    initial_policies: Sequence[bytes] = ()
    """Initial policy set of the target path (RFC 5280 section 6.1.1 (c)): DER OID
    contents without tag and length, copied into a tuple. Empty selects the
    default, which is anyPolicy except for CIV content signers: they and their
    paths need CertiPath id-civContentSigning, so name another CIV issuer's
    content-signing policies here. anyPolicy (55 1d 20 00) accepts every signer
    policy. PIV and PIV-I signers are rejected under a set without a
    content-signing policy of their profile. CRL signer paths keep anyPolicy.
    More than 128 entries raise OverflowError when the Trust is built. An empty
    or malformed OID raises ValueError on validation, as does a set passed to
    check_path_revocation. A trust store keeps records only, so set this like
    exceptions."""
    baseline_requirements: bool = False
    """Require a TLS server path that follows the CA/Browser Forum TLS Baseline
    Requirements 2.3.2 in validate_certificate, with the target as the server
    certificate. CRL signer paths stay outside the profile. Every other
    operation raises ValueError for it, and a build without the profile raises
    NotImplementedError. A trust store keeps records only, so set this like
    exceptions."""
    policy_flags: PathFlags = PathFlags.NONE
    """REQUIRE_EXPLICIT_POLICY, INHIBIT_MAPPING and INHIBIT_ANY_POLICY for the
    target path. Set REQUIRE_EXPLICIT_POLICY to make initial_policies binding on
    every chain. Path build and check take PathPolicy.flags. A trust store keeps
    records only, so set this like exceptions."""
    anchor_lists: bool = False
    """Read each anchor as a DER TrustAnchorList (RFC 5914), keeping its name,
    path length, policy, name and usage controls. OCSP verification rejects it.
    A trust store keeps records only, so set this like exceptions."""

    def __post_init__(self) -> None:
        super().__post_init__()
        _flags(self.policy_flags, int(_POLICY_FLAGS))
        if not isinstance(self.anchor_lists, bool):
            raise TypeError("expected bool anchor_lists")
        policies = _validation_inputs(self.initial_policies, VALIDATION_MAX_PARTS)
        for policy in policies:
            _bytes(policy)
        object.__setattr__(self, "initial_policies", policies)
        if not self.anchors:
            raise ValueError("at least one trust anchor is required")
        _path_exceptions(self.exceptions)
        _max_depth(self.max_depth)
        _baseline_flag(self.baseline_requirements)

    def _native(self, at, revocation, purpose, key_usage, compatibility):
        fields = _utc_fields(at)
        if not isinstance(revocation, Revocation):
            raise TypeError("expected a Revocation policy")

        records = self._records()
        records.purpose = _Span.borrow(purpose)
        records.key_usage = _unsigned(key_usage, _Native.KEY_USAGE_ALL)
        (records.year, records.month, records.day,
         records.hour, records.minute, records.second) = fields
        records.revocation, records.compatibility = revocation, compatibility
        records.path_flags = (_path_exceptions(self.exceptions)
                              | _baseline_flag(self.baseline_requirements)
                              | _flags(self.policy_flags, int(_POLICY_FLAGS))
                              | (_Host.TRUST_ANCHOR_LISTS if self.anchor_lists else 0))
        if self.max_depth is not None:
            records.max_depth, records.has_max_depth = _max_depth(self.max_depth), 1
        policies = _validation_spans(self.initial_policies)
        records.initial_policies, records.initial_policy_count = policies, len(policies)
        return records


class DeltaPolicy(IntEnum):
    """Control whether a complete CRL stands alone or must be combined with a delta CRL."""

    COMPLETE_ONLY = _Native.X509_CRL_COMPLETE_ONLY
    IF_AVAILABLE = _Native.X509_CRL_DELTA_IF_AVAILABLE
    REQUIRED = _Native.X509_CRL_DELTA_REQUIRED


class RevocationReport(NamedTuple):
    """A determined status for a previously validated path.

    not_available_index is set when no member is revoked and noRevAvail
    exempted the member at that index from the revocation check.
    """

    revoked: bool
    certificate_index: Optional[int]
    reasons: int
    match: Optional[CrlMatch]
    remaining: int
    not_available_index: Optional[int] = None


class PathCapacity(NamedTuple):
    """Maximum working set for a single certificate path."""

    frames: int = 32
    oids: int = 128
    name_scalars: int = 1024
    name_attributes: int = 128
    policy_nodes: int = 256
    policy_edges: int = 512
    policy_expected: int = 512
    policy_mappings: int = 128
    policies: int = 128
    path: int = 16


@dataclass(frozen=True)
class PathPolicy:
    """Require the given usage and purpose. Zero skew means exact validation time."""

    at: datetime
    """Timezone-aware validation time with no fractional seconds."""
    limits: ParseLimits
    purpose: bytes = b""
    """Required extended key usage OID contents, excluding tag and length."""
    key_usage: int = 0
    flags: PathFlags = PathFlags.NONE
    """Add REVOCATION_FOLLOWS only when check_path_revocation then checks the same
    path and every result but GOOD rejects it. It accepts a critical
    cRLDistributionPoints extension."""
    skew_seconds: int = 0
    """Allowed clock difference in seconds. Zero uses the exact time."""
    initial_policies: Sequence[bytes] = ()
    exceptions: PathExceptions = PathExceptions.NONE
    """Certificate checks this path may skip."""
    max_depth: Optional[int] = None
    """Most intermediates the path may hold, or None for no limit. The target and
    self-issued intermediates are left out, so 0 means the anchor issued the
    target (RFC 5280 section 6.1.4(l))."""
    baseline_requirements: bool = False
    """Require a TLS server path that follows the CA/Browser Forum TLS Baseline
    Requirements 2.3.2, with the target as the server certificate. validate_bare
    then raises NotImplementedError, since the root certificate is needed.
    exceptions leaves these rules in force. Public suffixes, internal names,
    reserved addresses, revocation and host name matching are not covered."""

    def __post_init__(self) -> None:
        _max_depth(self.max_depth)
        _flags(self.flags)


def _baseline_flag(selected):
    if not isinstance(selected, bool):
        raise TypeError("baseline_requirements must be a bool")
    return _Native.X509_PATH_BASELINE_REQUIREMENTS if selected else 0


def _path_flags(policy):
    return _flags(policy.flags) | _baseline_flag(policy.baseline_requirements)


class CmsReport(NamedTuple):
    """CMS validation result. Check revocation_checked when policy allows missing evidence."""

    revocation_checked: bool
    remaining: int


class CertificateReport(NamedTuple):
    """Trust anchor index, revocation coverage and work left after path validation."""

    anchor_index: int
    revocation_checked: bool
    remaining: int

    @classmethod
    def _from_native(cls, report: _ValidationReport) -> "CertificateReport":
        return cls(report.anchor_index, bool(report.revocation_checked), report.remaining)


class CardProfile(IntEnum):
    """Select PIV, TWIC, PIV-I or CIV object and authentication rules for this card."""

    PIV = _Host.CARD_PIV
    TWIC_LEGACY = _Host.CARD_TWIC_LEGACY
    TWIC_NEXGEN = _Host.CARD_TWIC_NEXGEN
    PIVI = _Host.CARD_PIVI
    CIV = _Host.CARD_CIV


def _check_validation(status):
    if status in (Status.ARGUMENT, Status.LIMIT):
        raise _native_error(status, "validation")
    if status:
        raise ValidationError(status)


class CardKey(IntEnum):
    """PIV certificate slot to validate. Use 9A for PIV Authentication and 9E for Card
    Authentication.
    """

    PIV_AUTHENTICATION = 0x9a
    CARD_AUTHENTICATION = 0x9e


class CardCertificateReport(NamedTuple):
    """Authenticated identifiers borrow the original DER certificate."""
    validation: CertificateReport
    fascn: Optional[memoryview]
    fascn_oid: Optional[memoryview]
    uuid_urn: Optional[memoryview]
    cardholder_uuid_urn: Optional[memoryview]
