# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Certificate, CMS and revocation validation."""
import ctypes as ffi
import sys
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime
from enum import IntEnum
from threading import Lock
from typing import NamedTuple, Optional, Union, NoReturn, SupportsIndex

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import (
    _Self,
    Status, _CardCertificateRequest, _CmsRequest, _Span, _ValidationReport, _Workspace,
    _aligned_workspace, _buffer_view, _output_bytes, _strict_enums, _temporary_output, _unsigned,
)
from ._core import (
    _VALIDATION_WORK, Digest, ParseLimits, VALIDATION_MAX_CANDIDATES, VALIDATION_MAX_PARTS, _CryptoBase,
    _borrowed_fields, _check_encoding, _digest_id, _native_error, _parse_limits, _validation_inputs,
    _validation_spans, _verified, _utc,
)
from .cms import CmsAttributeOids, CmsInput, CmsOtherAttributes, CmsPath, _cms_signing_certificate_rule
from .der import DerAlgorithmIdentifier
from .trust import (
    CardCertificateReport, CardKey, CardProfile, CertificateReport, CmsReport, DeltaPolicy,
    PathCapacity, PathExceptions, PathFlags, PathPolicy, Revocation, RevocationReport, Trust,
    ValidationCompatibility, _CMS_COMPATIBILITY, _check_validation, _path_flags,
)
from .x509 import CrlMatch, X509OcspResponse, X509OcspResponseCode, _revocation_layout


class PathReport(NamedTuple):
    """Selected path in anchor-to-target order. Check revocation separately."""

    anchor_index: int
    intermediate_indices: tuple[int, ...]
    """Indices into the provided candidates, ordered from the anchor toward the target."""
    policies: tuple[bytes, ...]
    work_used: int


class OcspStatus(IntEnum):
    """Certificate status an authenticated responder asserted."""

    GOOD = _Native.X509_REVOCATION_GOOD
    REVOKED = _Native.X509_REVOCATION_REVOKED
    UNKNOWN = _Native.X509_REVOCATION_UNKNOWN
    """The responder does not know the certificate (RFC 6960 section 2.2)."""


class OcspNonceMode(IntEnum):
    """How a response without the expected nonce is treated."""

    REQUIRED = _Native.X509_OCSP_NONCE_REQUIRED
    OPTIONAL = _Native.X509_OCSP_NONCE_OPTIONAL
    """Accept a missing nonce and reject a wrong one (RFC 9919 section 5). An older
    response without a nonce can be replayed until the time checks reject it."""


class VerifiedOcsp(NamedTuple):
    """Authenticated status. Accept a certificate only for OcspStatus.GOOD, and check
    responder revocation for delegates without nocheck.
    """

    status: OcspStatus
    produced_at: datetime
    this_update: datetime
    next_update: Optional[datetime]
    revoked_at: Optional[datetime]
    reason: Optional[int]
    responder: Optional[bytes]
    responder_nocheck: bool
    """Inspect this flag before deciding whether to check a delegate's revocation."""
    remaining: int


@_strict_enums
class PathWorkspace:
    """Reuse scratch across independent path checks. Results own their policy OIDs."""

    def __init__(self, crypto: "_CryptoBase", capacity: PathCapacity = PathCapacity()) -> None:
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace path storage")
        if not isinstance(capacity, PathCapacity):
            raise TypeError("expected PathCapacity")
        counts = (ffi.c_size_t * 10)(*(_unsigned(v, sys.maxsize) for v in capacity))
        self._ops = crypto._ops
        self._lock = Lock()
        size = ffi.c_size_t()
        status = self._ops["x509_path_workspace_size"](counts, len(counts), ffi.byref(size))
        if status:
            raise _native_error(status, "X.509 path size")
        alignment = self._ops["x509_path_workspace_alignment"]()
        self._storage, self._workspace = _aligned_workspace(size.value, alignment)
        status = self._ops["x509_path_workspace_init"](ffi.byref(self._workspace), counts, len(counts))
        if status:
            raise _native_error(status, "X.509 path workspace")
        self._policies = counts[8]
        self._closed = False

    def close(self) -> None:
        """Wipe the scratch storage. Reports returned earlier stay valid."""
        with self._lock:
            ffi.memset(self._storage, 0, ffi.sizeof(self._storage))
            self._closed = True

    def __enter__(self: _Self) -> _Self:
        return self

    def __exit__(self, *unused: object) -> None:
        self.close()

    def _require_open(self):
        if self._closed:
            raise RuntimeError("path workspace is closed")

    def __reduce_ex__(self, protocol: SupportsIndex) -> NoReturn:
        raise TypeError("native workspaces cannot be copied or serialized")

    @property
    def size(self) -> int:
        """Allocated native scratch bytes."""
        return self._workspace.capacity

    def build(self, target: bytes, anchors: Sequence[bytes], candidates: Sequence[bytes],
              policy: PathPolicy) -> PathReport:
        """Discover and verify a path from an explicit set of root certificates."""
        return self._check(True, target, Trust(anchors, candidates), b"", policy)

    def validate(self, target: bytes, anchor: bytes, intermediates: Sequence[bytes],
                 policy: PathPolicy) -> PathReport:
        """Apply the root certificate's controls. Put the root-issued intermediate first."""
        return self._check(False, target, Trust([anchor], intermediates), b"", policy)

    def validate_bare(self, target: bytes, name: bytes, spki: bytes, intermediates: Sequence[bytes],
                      policy: PathPolicy) -> PathReport:
        """Validate against a trusted DER Name and key with no certificate-derived controls."""
        if not spki:
            raise ValueError("expected DER SubjectPublicKeyInfo")
        return self._check(False, target, Trust([name], intermediates), spki, policy)

    def ocsp_request(self, certificate: bytes, issuer: bytes, limits: ParseLimits, *,
                     algorithm: Digest = Digest.SHA256, nonce: bytes = b"") -> bytes:
        """Encode a request for one DER certificate under its validated issuer."""
        bounds, work = _parse_limits(limits)
        args = (ffi.byref(self._workspace), _digest_id(algorithm), _Span.borrow(certificate),
                _Span.borrow(issuer), _Span.borrow(nonce), bounds, ffi.byref(work))
        length = ffi.c_size_t()
        encode = self._ops["x509_ocsp_request_encode"]
        with self._lock:
            self._require_open()
            status = encode(*args, _Workspace(), ffi.byref(length))
            if status != Status.LIMIT or not length.value:
                _check_encoding(status, "OCSP request")
                raise RuntimeError("unexpected OCSP sizing result")
            with _temporary_output(length.value) as output:
                _check_encoding(encode(*args, _buffer_view(output), ffi.byref(length)), "OCSP request")
                return _output_bytes(output, length.value)

    def verify_ocsp(self, response: bytes, certificate: bytes, issuer: bytes, at: datetime,
                    limits: ParseLimits, *, max_responses: int, max_certificates: int = 0,
                    candidates: Sequence[bytes] = (), nonce: bytes = b"",
                    skew_seconds: int = 0, max_age_seconds: int = 0,
                    exceptions: PathExceptions = PathExceptions.NONE,
                    nonce_mode: OcspNonceMode = OcspNonceMode.REQUIRED) -> VerifiedOcsp:
        """Verify identity, signature and freshness using the issuer from the validated path.

        exceptions applies to the response signature and the delegated
        responder's path. nonce_mode applies when nonce is not empty.
        """
        if not isinstance(nonce_mode, OcspNonceMode):
            raise TypeError("expected OcspNonceMode")
        trust = Trust([issuer], candidates, exceptions=exceptions)._native(at, Revocation.REQUIRED, b"", 0,
                                                    ValidationCompatibility.STRICT)
        bounds, work = _parse_limits(limits)
        row = (ffi.c_size_t * 30)()
        delegate = _Span()
        args = (ffi.byref(self._workspace), _Span.borrow(response), _Span.borrow(certificate),
                ffi.byref(trust), _Span.borrow(nonce), nonce_mode, _unsigned(skew_seconds, 0xffffffff),
                _unsigned(max_age_seconds, 0xffffffff), _unsigned(max_responses, sys.maxsize),
                _unsigned(max_certificates, sys.maxsize), bounds, ffi.byref(work), row, len(row), ffi.byref(delegate))
        with self._lock:
            self._require_open()
            _check_validation(self._ops["x509_ocsp_response_verify"](*args))
            signer = ffi.string_at(delegate.data, delegate.length) if delegate.length else None
        try:
            status = OcspStatus(row[0])
        except ValueError:
            raise RuntimeError("invalid OCSP status") from None
        revoked = status is OcspStatus.REVOKED
        return VerifiedOcsp(status, _utc(row[1:7]),
                            _utc(row[7:13]),
                            _utc(row[13:19]) if row[25] else None,
                            _utc(row[19:25]) if revoked else None,
                            row[26] if row[27] else None, signer, bool(row[28]), row[29])

    def _check(self, build, target, records, spki, policy):
        if not isinstance(policy, PathPolicy):
            raise TypeError("expected PathPolicy")
        trust = replace(records, exceptions=policy.exceptions, policy_flags=PathFlags.NONE,
                        max_depth=policy.max_depth)._native(
            policy.at, Revocation.REQUIRED, policy.purpose, policy.key_usage,
            ValidationCompatibility.STRICT)
        limits, work = _parse_limits(policy.limits)
        oids = _validation_inputs(policy.initial_policies, VALIDATION_MAX_PARTS)
        initial = _validation_spans(oids)
        output = (ffi.c_size_t * (4 + len(records.candidates)))()
        accepted = (_Span * self._policies)()
        args = (ffi.byref(self._workspace), build, _Span.borrow(target), ffi.byref(trust),
                _Span.borrow(spki), initial, len(initial), _path_flags(policy),
                _unsigned(policy.skew_seconds, 0xffffffff), limits, ffi.byref(work), output, len(output),
                accepted, len(accepted))
        with self._lock:
            self._require_open()
            _check_validation(self._ops["x509_path_check"](*args))
            if output[2] > len(accepted) or output[3] > len(records.candidates):
                raise RuntimeError("invalid path report")
            policies = tuple(ffi.string_at(oid.data, oid.length) for oid in accepted[:output[2]])
            return PathReport(output[1], tuple(output[4:4 + output[3]]), policies, output[0])


@_strict_enums
class _PathMethods(_CryptoBase):
    """Crypto methods for certificate, CMS and revocation validation."""

    def _prepare_validation(self, operation, trust, at, revocation, purpose, key_usage, work, compatibility):
        if not isinstance(trust, Trust):
            raise TypeError("expected Trust")
        if not isinstance(compatibility, ValidationCompatibility):
            raise TypeError("expected ValidationCompatibility flags")
        allowed = (_CMS_COMPATIBILITY if operation in ("cms_validate", "cms_path_build",
                                                       "piv_credential_validate", "piv_card_check")
                   else ValidationCompatibility.CRL_THIS_UPDATE)
        if int(compatibility) & ~int(allowed):
            raise ValueError("unsupported compatibility flags for this operation")
        inputs = trust._native(at, revocation, purpose, key_usage, compatibility)
        # Native calls charge this counter. Each public call starts its own.
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        size = self._ops["validation_size"]()
        if not size:
            raise NotImplementedError("certificate validation unavailable in this build")
        storage, workspace = _aligned_workspace(size, self._ops["validation_alignment"]())
        return inputs, budget, storage, workspace

    def _validate(self, operation, args, trust, at, revocation, purpose, key_usage, work, compatibility):
        inputs, budget, _storage, workspace = self._prepare_validation(
            operation, trust, at, revocation, purpose, key_usage, work, compatibility)
        report = _ValidationReport()
        status = self._ops[operation](*args, ffi.byref(inputs), budget, ffi.byref(workspace), ffi.byref(report))
        _check_validation(status)
        return report

    def x509_ocsp_request_write(
        self, algorithm: Digest, issuer_name_hash: Union[bytes, memoryview],
        issuer_key_hash: Union[bytes, memoryview], serial: Union[bytes, memoryview], *,
        nonce: Union[bytes, memoryview] = b"",
    ) -> bytes:
        """Write one unsigned OCSP request. Preserve any leading DER serial sign byte.

        Supply the same digest algorithm for both hashes. Omit the nonce or provide
        32 to 128 fresh random bytes.
        """
        write = self._ops["x509_ocsp_request_write"]
        args = (_digest_id(algorithm), _Span.borrow(issuer_name_hash), _Span.borrow(issuer_key_hash),
                _Span.borrow(serial), _Span.borrow(nonce))
        length = ffi.c_size_t()
        status = write(*args, _Workspace(), ffi.byref(length))
        if status != Status.LIMIT:
            _check_encoding(status, "OCSP request")
            raise RuntimeError("unexpected OCSP request sizing result")
        with _temporary_output(length.value) as output:
            _check_encoding(write(*args, _buffer_view(output), ffi.byref(length)), "OCSP request")
            return _output_bytes(output, length.value)

    def x509_ocsp_response(self, encoded: Union[bytes, memoryview], limits: ParseLimits, *,
                           max_responses: int) -> X509OcspResponse:
        """Decode one complete OCSP response.

        Check code before reading optional fields. Even a SUCCESSFUL status
        requires verification of the signer, certificate ID and response times
        before the reply can establish certificate status.
        """
        if not _unsigned(max_responses, ffi.c_size_t(-1).value):
            raise ValueError("expected a positive response count limit")
        row, remaining = _revocation_layout(self._ops["x509_ocsp_response_read"], encoded, limits,
                                            _Host.X509_OCSP_RESPONSE_ENTRIES, max_responses)
        code = X509OcspResponseCode(row[22])
        if code != X509OcspResponseCode.SUCCESSFUL:
            return X509OcspResponse(code, remaining)
        signed, signature, oid, parameters, responder, responses, certificates, extensions = (
            _borrowed_fields(encoded, row[:16]))
        return X509OcspResponse(code, remaining, signed, signature, DerAlgorithmIdentifier(oid, parameters),
                                responder, responses, certificates, extensions,
                                _utc(row[16:22]), bool(row[23]), row[24])

    def path_workspace(self, capacity: PathCapacity = PathCapacity()) -> PathWorkspace:
        """Allocate reusable scratch for certificate path discovery and ordered validation."""
        return PathWorkspace(self, capacity)

    def check_path_revocation(
        self, chain: Sequence[bytes], anchor_index: int, trust: Trust, at: datetime, *,
        responses: Sequence[bytes] = (), max_responses: int = 0, max_certificates: int = 0,
        delta: DeltaPolicy = DeltaPolicy.COMPLETE_ONLY, skew_seconds: int = 0,
        max_age_seconds: int = 0, signer_purpose: bytes = b"", signer_key_usage: int = 0,
        work: int = _VALIDATION_WORK,
        compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
        require_no_rev_avail_evidence: bool = False,
    ) -> RevocationReport:
        """Resolve revocation on a validated path, root-issued member first, anchor excluded.

        CRL numbers rank the CRLs of one signing key. A listing in the newest CRL
        of any key that shares the issuer name, in any applicable scope, reports
        the member as revoked, with the earliest revocation when several apply.
        A member with noRevAvail (RFC 9608) is skipped and reported in
        not_available_index, unless require_no_rev_avail_evidence is true.

        A member that its OCSP responder reports unknown, with no covering CRL,
        raises ValidationError with Status.REVOCATION_UNKNOWN. A revoked member
        outranks it. trust.max_depth and trust.initial_policies must be unset,
        else ValueError.
        """
        if not isinstance(delta, DeltaPolicy):
            raise TypeError("expected DeltaPolicy")
        members = _validation_spans(_validation_inputs(chain, VALIDATION_MAX_PARTS))
        evidence = _validation_spans(_validation_inputs(responses, VALIDATION_MAX_PARTS))
        records, budget, _storage, workspace = self._prepare_validation(
            "x509_path_check_revocation", trust, at,
            Revocation.REQUIRED_FOR_ALL if require_no_rev_avail_evidence
            else Revocation.REQUIRED, signer_purpose,
            signer_key_usage, work, compatibility)
        row = (ffi.c_size_t * 19)()
        status = self._ops["x509_path_check_revocation"](
            members, len(members), _unsigned(anchor_index, sys.maxsize), ffi.byref(records),
            evidence, len(evidence), _unsigned(max_responses, sys.maxsize),
            _unsigned(max_certificates, sys.maxsize), delta, _unsigned(skew_seconds, 0xffffffff),
            _unsigned(max_age_seconds, 0xffffffff), budget, ffi.byref(workspace), row, len(row))
        _check_validation(status)
        if row[0] == _Native.X509_REVOCATION_GOOD and not row[18]:
            return RevocationReport(False, None, row[2], None, row[17])
        if (row[0] == _Native.X509_REVOCATION_NOT_AVAILABLE and not row[18]
                and row[1] < len(members)):
            return RevocationReport(False, None, row[2], None, row[17], row[1])
        if row[0] != _Native.X509_REVOCATION_REVOKED or not row[18] or row[1] >= len(members):
            raise RuntimeError("invalid revocation report")
        match = CrlMatch(row[3], _utc(row[5:11]),
                         _utc(row[11:17]) if row[4] else None)
        return RevocationReport(True, row[1], row[2], match, row[17])

    def validate_certificate(self, encoded: bytes, trust: Trust, at: datetime, *,
                             revocation: Revocation = Revocation.REQUIRED,
                             purpose: bytes = b"", key_usage: int = 0,
                             compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                             work: int = _VALIDATION_WORK) -> CertificateReport:
        """Validate the target DER certificate against trust at an explicit time.

        Pass a timezone-aware datetime with whole-second precision. Supply purpose
        as the required extended key usage OID contents, without its tag or length.
        The default policy requires revocation evidence. When using WHEN_AVAILABLE,
        inspect the returned CertificateReport.revocation_checked.

        Raises:
            ValidationError: Native validation rejected the path or its evidence.
            OverflowError: Validation exceeded the supplied work limit.
        """
        report = self._validate("x509_validate", (_Span.borrow(encoded),), trust, at,
                                revocation, purpose, key_usage, work, compatibility)
        return CertificateReport._from_native(report)

    def validate_card_certificate(self, encoded: bytes, trust: Trust, at: datetime, *,
                                  profile: CardProfile, key_reference: CardKey,
                                  card_guid: bytes = b"", twic_reader_policy: bool = False,
                                  ocsp: bytes = b"", max_responses: int = 0,
                                  max_certificates: int = 0,
                                  revocation: Revocation = Revocation.REQUIRED,
                                  purpose: bytes = b"", key_usage: int = 0,
                                  compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                                  work: int = _VALIDATION_WORK) -> CardCertificateReport:
        """Validate a 9E or 9A certificate and its card identifiers.

        For 9A, pass the GUID from the authenticated CHUID as card_guid.
        To supply a leaf OCSP response, also bound the responses and delegated
        responder certificates with max_responses and max_certificates.
        Issuer revocation still uses CRLs. Native rejection raises ValidationError.
        """
        if not isinstance(profile, CardProfile) or not isinstance(key_reference, CardKey):
            raise TypeError("expected a CardProfile and CardKey")
        if not isinstance(twic_reader_policy, bool):
            raise TypeError("expected a boolean TWIC reader policy")
        maximum = ffi.c_size_t(-1).value
        request = _CardCertificateRequest(
            _Span.borrow(card_guid), _Span.borrow(ocsp), _unsigned(max_responses, maximum),
            _unsigned(max_certificates, maximum), profile, key_reference, twic_reader_policy)
        row = (ffi.c_size_t * 8)()
        args = (_Span.borrow(encoded), ffi.byref(request), row, len(row))
        report = self._validate("piv_card_certificate_validate", args, trust, at, revocation,
                                purpose, key_usage, work, compatibility)
        path = CertificateReport._from_native(report)
        return CardCertificateReport(path, *_borrowed_fields(encoded, row))

    @staticmethod
    def _cms_request(expected_type, signer, detached, signer_index, attribute_oids, other,
                     allow_any_signer_key_usage, allow_unchecked_signing_certificate):
        if not isinstance(attribute_oids, CmsAttributeOids) or not isinstance(other, CmsOtherAttributes):
            raise TypeError("invalid CMS verification policy")
        if not isinstance(allow_any_signer_key_usage, bool):
            raise TypeError("expected a boolean signer keyUsage opt-out")
        key_usage_rule = (_Host.CMS_SIGNER_KEY_USAGE_ANY if allow_any_signer_key_usage
                          else _Host.CMS_SIGNER_KEY_USAGE_SIGNING)
        certificate_rule = _cms_signing_certificate_rule(allow_unchecked_signing_certificate)
        parts = _validation_spans(_validation_inputs(detached, VALIDATION_MAX_PARTS))
        return _CmsRequest(_Span.borrow(expected_type), _Span.borrow(signer), parts, len(parts),
                           _unsigned(signer_index, ffi.c_size_t(-1).value), attribute_oids, other,
                           key_usage_rule, certificate_rule)

    def cms_signer_verify(self, encoded: bytes, content_type: bytes, spki: bytes, data: bytes,
                          kind: CmsInput, limits: ParseLimits, *,
                          compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                          attribute_oids: CmsAttributeOids = CmsAttributeOids.CMS,
                          other: CmsOtherAttributes = CmsOtherAttributes.SKIP_LISTED,
                          signer_certificate: bytes = b"",
                          allow_unchecked_signing_certificate: bool = False) -> bool:
        """Verify one SignerInfo under a supplied key. Check signer trust separately.

        signer_certificate is the DER certificate holding spki. A
        signingCertificate or signingCertificateV2 attribute must match it, and
        without it such a signer raises NotImplementedError.
        allow_unchecked_signing_certificate=True skips that comparison, so
        another certificate for the same key is accepted. A
        cmsAlgorithmProtection attribute is always compared.
        """
        if (not isinstance(kind, CmsInput) or not isinstance(compatibility, ValidationCompatibility)
                or not isinstance(attribute_oids, CmsAttributeOids) or not isinstance(other, CmsOtherAttributes)):
            raise TypeError("invalid CMS input or policy")
        bounds, work = _parse_limits(limits)
        flags = _unsigned(int(compatibility), 0xffffffff)
        status = self._ops["cms_signer_verify"](
            _Span.borrow(encoded), _Span.borrow(content_type), _Span.borrow(spki), _Span.borrow(data),
            kind, flags, attribute_oids, other,
            _cms_signing_certificate_rule(allow_unchecked_signing_certificate),
            _Span.borrow(signer_certificate), bounds, ffi.byref(work))
        return _verified(status, "CMS signer verification")

    def build_cms_path(self, encoded: bytes, expected_type: bytes, trust: Trust, at: datetime, *,
                       signer: bytes = b"", signer_index: int = 0, detached: Sequence[bytes] = (),
                       digest: bytes = b"", certificates: bytes = b"", purpose: bytes = b"",
                       key_usage: int = 0, work: int = _VALIDATION_WORK,
                       compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                       attribute_oids: CmsAttributeOids = CmsAttributeOids.CMS,
                       other: CmsOtherAttributes = CmsOtherAttributes.SKIP_LISTED,
                       allow_any_signer_key_usage: bool = False,
                       allow_unchecked_signing_certificate: bool = False) -> CmsPath:
        """Build the path before revocation checks. Pass ContentInfo, or SignerInfo with its digest.

        A signer certificate with keyUsage needs digitalSignature or
        nonRepudiation (RFC 8550 section 4.4.2). allow_any_signer_key_usage=True
        removes that rule, so an encryption or CA certificate can sign. Use it
        only with a usage rule of your own.

        A signingCertificate or signingCertificateV2 attribute must match the
        signer certificate. allow_unchecked_signing_certificate=True skips
        that comparison, so another certificate for the same key is accepted.
        """
        request = self._cms_request(expected_type, signer, detached, signer_index, attribute_oids, other,
                                    allow_any_signer_key_usage, allow_unchecked_signing_certificate)
        sources, budget, _storage, workspace = self._prepare_validation(
            "cms_path_build", trust, at, Revocation.REQUIRED, purpose, key_usage, work, compatibility)
        message = _Span.borrow(encoded)
        embedded = _Span.borrow(certificates)
        path = (_Span * VALIDATION_MAX_CANDIDATES)()
        report = _ValidationReport()
        _check_validation(self._ops["cms_path_build"](
            message, ffi.byref(request), _Span.borrow(digest), embedded, ffi.byref(sources),
            budget, ffi.byref(workspace), ffi.byref(report), path, len(path)))
        members = tuple(ffi.string_at(item.data, item.length) for item in path if item.length)
        return CmsPath(members, report.anchor_index, report.remaining)

    def validate_cms(self, encoded: bytes, expected_type: bytes, trust: Trust, at: datetime, *,
                     signer: bytes = b"", signer_index: int = 0, detached: Sequence[bytes] = (),
                     revocation: Revocation = Revocation.REQUIRED,
                     purpose: bytes = b"", key_usage: int = 0, work: int = _VALIDATION_WORK,
                     compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                     attribute_oids: CmsAttributeOids = CmsAttributeOids.CMS,
                     other: CmsOtherAttributes = CmsOtherAttributes.SKIP_LISTED,
                     allow_any_signer_key_usage: bool = False,
                     allow_unchecked_signing_certificate: bool = False) -> CmsReport:
        """Verify a CMS signer, its certificate path and the expected content type.

        Pass only OID value bytes for expected_type. Supply detached content as
        an ordered sequence of byte strings. Give at as a timezone-aware datetime
        with whole-second precision. The default requires DER and revocation evidence.

        A rejected validation raises ValidationError. If revocation is optional,
        check the returned CmsReport.revocation_checked before relying on it.

        A signer certificate with keyUsage needs digitalSignature or
        nonRepudiation (RFC 8550 section 4.4.2). allow_any_signer_key_usage=True
        removes that rule, so an encryption or CA certificate can sign. Use it
        only with a usage rule of your own.

        A signingCertificate or signingCertificateV2 attribute must match the
        signer certificate. allow_unchecked_signing_certificate=True skips
        that comparison, so another certificate for the same key is accepted.
        """
        request = self._cms_request(expected_type, signer, detached, signer_index, attribute_oids, other,
                                    allow_any_signer_key_usage, allow_unchecked_signing_certificate)
        report = self._validate("cms_validate", (_Span.borrow(encoded), ffi.byref(request)),
                                trust, at, revocation, purpose, key_usage, work, compatibility)
        return CmsReport(bool(report.revocation_checked), report.remaining)
