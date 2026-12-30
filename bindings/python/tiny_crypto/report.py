# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""PIV and TWIC inventory and card check reports."""
import ctypes as ffi
import os
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum, IntFlag
from typing import Any, TYPE_CHECKING, NamedTuple, Optional

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import (
    Status, _CallbackGuard, _Span, _Trust, _Workspace, _aligned_workspace, _buffer_view, _output_bytes,
    _strict_enums, _temporary_output, _unsigned, EntropySource,
)
from ._abi import _CVC_LAYOUT
from ._core import (
    _VALIDATION_WORK, Curve, ParseLimits, _borrowed_fields, _check, _entropy_source, _parse_limits,
    _validation_inputs, _validation_spans,
)
from .cms import PivCmsKind, _cms_signing_certificate_rule
from .cvc import PivCvc, PivCvcReport, _cvc_chain
from .identity import ChuidProfile
from .path import _PathMethods
from .piv import (
    PivApplication, PivCardReport, PivCbeffFormat, PivCheck, PivCheckKind, PivCheckOutcome,
    PivCheckReason, PivRequirementCheck, PivResponse, _twic_reader_flag,
)
from .proof import PivKeyPolicy
from .trust import (
    CardProfile, CertificateReport, Revocation, Trust, ValidationCompatibility, _check_validation,
)
from .x509 import CrlTarget

if TYPE_CHECKING:
    from .crypto import Crypto


def _piv_requirements(required):
    rules = _validation_inputs(required, _Host.PIV_REQUIREMENTS_MAX)
    if not all(isinstance(r, PivRequirementCheck) and isinstance(r.kind, PivCheckKind) for r in rules):
        raise TypeError("expected PivRequirementCheck records")
    policy = (ffi.c_uint16 * (3 * len(rules)))(
        *(_unsigned(int(v) if isinstance(v, PivCheckKind) else v, 65535) for r in rules for v in r))
    width = _Host.PIV_CHECK_FIELDS
    start = 3 + len(rules)
    row = (ffi.c_size_t * (start + width * _Host.PIV_REQUIREMENTS_MAX))()
    return policy, len(rules), row


class _CardEvidence(ffi.Structure):
    _fields_ = [("content_trust", ffi.POINTER(_Trust)), ("content_validation", ffi.POINTER(_Workspace)),
                ("plain_responses", ffi.POINTER(ffi.c_uint16)), ("plain_data", ffi.POINTER(_Span)),
                ("plain_count", ffi.c_size_t), ("ocsp_responses", ffi.POINTER(_Span)),
                ("ocsp_max_responses", ffi.c_size_t), ("ocsp_max_certificates", ffi.c_size_t)]


def _piv_report(row, count):
    start = 3 + count
    width = _Host.PIV_CHECK_FIELDS
    if row[2] > _Host.PIV_REQUIREMENTS_MAX:
        raise RuntimeError("invalid check count")
    checks = tuple(PivCheck(PivCheckKind(row[i]), row[i + 1], row[i + 2],
                           PivCheckOutcome(row[i + 3]), PivCheckReason(row[i + 4]),
                           Status(row[i + 5]), row[i + 6])
                   for i in range(start, start + row[2] * width, width))
    matches = tuple(None if i == ffi.c_size_t(-1).value else checks[i] for i in row[3:start])
    return PivCardReport(bool(row[0]), row[1], checks, matches)


@dataclass(frozen=True)
class PivCardEvidence:
    """Further evidence for a card check. Every member is optional."""

    content_trust: Optional["Trust"] = None
    """Trust for the CHUID, Security Object, biometric and secure messaging
    signers. None uses the card trust."""
    plain_responses: Sequence["PivResponse"] = ()
    """Objects read before secure messaging, checked by the COPY_MATCH requirement."""
    piv_authentication_ocsp: bytes = b""
    """DER OCSPResponse for the PIV Authentication certificate, or empty."""
    digital_signature_ocsp: bytes = b""
    key_management_ocsp: bytes = b""
    card_authentication_ocsp: bytes = b""
    ocsp_max_responses: int = 8
    """Most single responses inspected in each OCSP response."""
    ocsp_max_certificates: int = 4
    """Most certificates read from each OCSP response."""


def _piv_response_records(responses):
    records = _validation_inputs(responses, _Host.PIV_INVENTORY_MAX)
    if not all(isinstance(record, PivResponse) for record in records):
        raise TypeError("expected PivResponse records")
    pairs = (ffi.c_uint16 * (2 * len(records)))(
        *(_unsigned(v, 65535) for r in records for v in (r.container, r.status)))
    return pairs, _validation_spans(tuple(record.data for record in records))


class PivObjectState(IntEnum):
    """Read outcome for one container. Distinguish an empty object from a denied or absent object."""

    PRESENT = _Native.PIV_OBJECT_PRESENT
    EMPTY = _Native.PIV_OBJECT_EMPTY
    """The card returned an object with no payload."""
    ABSENT = _Native.PIV_OBJECT_ABSENT
    """The requested object was missing."""
    RESTRICTED = _Native.PIV_OBJECT_RESTRICTED
    DENIED = _Native.PIV_OBJECT_DENIED
    OVERSIZED = _Native.PIV_OBJECT_OVERSIZED
    """The object exceeded the inventory's configured capacity."""
    SKIPPED = _Native.PIV_OBJECT_SKIPPED


class PivProofKeys(IntFlag):
    """Combine flags with | to request proofs for multiple card keys."""

    DIGITAL_SIGNATURE = _Native.PIV_CARD_PROVE_DIGITAL_SIGNATURE
    PIV_AUTHENTICATION = _Native.PIV_CARD_PROVE_PIV_AUTHENTICATION
    CARD_AUTHENTICATION = _Native.PIV_CARD_PROVE_CARD_AUTHENTICATION


class PivInventoryEntry(NamedTuple):
    """Borrowed bytes expire when the inventory context closes."""

    container: int
    state: PivObjectState
    """Check this before attempting to read the borrowed buffers."""
    status: int
    secured: bool
    encoded: Optional[memoryview]
    """View of the object in the temporary inventory pool."""
    value: Optional[memoryview]


class PivInventory(NamedTuple):
    """Entries, remaining work and pool bytes used. Borrowed views expire on leaving the
    inventory block.
    """

    entries: tuple[PivInventoryEntry, ...]
    remaining: int
    used: int
    """Number of bytes occupied in the inventory pool."""

    def find(self, container: int) -> Optional[PivInventoryEntry]:
        """Return the first entry for this container ID, or None if the catalog has no entry.

        Check the entry's state before reading value. Copy any bytes needed later
        before leaving the inventory context.
        """
        return next((entry for entry in self.entries if entry.container == container), None)


@_strict_enums
class _PivInventoryMixin:
    _crypto: "Crypto"
    _guard: _CallbackGuard
    _call: Callable[..., Any]

    @contextmanager
    def inventory(self, *, pool_bytes: int = _Native.PIV_INVENTORY_POOL_BYTES,
                  max_object_bytes: int = 0, include_pairing_code: bool = False,
                  work: int = _VALIDATION_WORK) -> Iterator[PivInventory]:
        """Read the selected application and wipe the pool when the context closes."""
        if type(include_pairing_code) is not bool:
            raise TypeError("expected a boolean pairing-code selection")
        maximum = ffi.c_size_t(-1).value
        flags = _Native.PIV_INVENTORY_PAIRING_CODE if include_pairing_code else 0
        width = _Host.PIV_OBJECT_FIELDS
        row = (ffi.c_size_t * (3 + width * _Host.PIV_INVENTORY_MAX))()
        with _temporary_output(_unsigned(pool_bytes, maximum)) as output:
            self._call("piv_inventory_read", flags, _unsigned(max_object_bytes, maximum),
                       ffi.byref(ffi.c_size_t(_unsigned(work, maximum))), _buffer_view(output),
                       row, len(row))
            if row[0] > _Host.PIV_INVENTORY_MAX or row[2] > pool_bytes:
                raise RuntimeError("invalid inventory size")
            pool = memoryview(output).cast("B")[:row[2]].toreadonly()
            entries = tuple(PivInventoryEntry(
                row[i], PivObjectState(row[i + 1]), row[i + 2], bool(row[i + 3]),
                *_borrowed_fields(pool, row[i + 4:i + width]))
                for i in range(3, 3 + width * row[0], width))
            yield PivInventory(entries, row[1], row[2])

    def prove_keys(
        self, keys: PivProofKeys, policy: PivKeyPolicy, required: Sequence[PivRequirementCheck],
        trust: Trust, *, piv_legacy: bool = False, pool_bytes: int = _Native.PIV_INVENTORY_POOL_BYTES,
        revocation: Revocation = Revocation.REQUIRED, work: int = _VALIDATION_WORK,
        proof_work: int = 0xffffffff, entropy: EntropySource = os.urandom,
        compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
        allow_unchecked_signing_certificate: bool = False,
        evidence: Optional[PivCardEvidence] = None,
    ) -> PivCardReport:
        """Read, validate and prove the selected keys on this link. Inspect accepted.

        allow_unchecked_signing_certificate=True skips the signing-certificate
        comparison, so another certificate for the same key is then accepted.
        evidence supplies content signer trust, plaintext copies and OCSP responses.
        """
        if not isinstance(keys, PivProofKeys) or not isinstance(policy, PivKeyPolicy):
            raise TypeError("expected PivProofKeys and PivKeyPolicy")
        if type(piv_legacy) is not bool:
            raise TypeError("expected a boolean legacy selection")
        certificate_rule = _cms_signing_certificate_rule(allow_unchecked_signing_certificate)
        rules, count, row = _piv_requirements(required)
        crypto = self._crypto
        inputs, budget, _state, workspace = crypto._prepare_validation(
            "piv_card_check", trust, policy.at, revocation, b"", 0, work, compatibility)
        size = crypto._ops["piv_inventory_size"]()
        if not size:
            raise NotImplementedError("PIV inventory unavailable")
        extra = _unsigned(pool_bytes, ffi.c_size_t(-1).value - size)
        _buffer, scratch = _aligned_workspace(size + extra, crypto._ops["piv_inventory_alignment"]())
        source = _entropy_source(entropy, self._guard)
        operation, extra = "piv_inventory_prove", ()
        if evidence is not None:
            native, _keep = crypto._prepare_card_evidence(evidence, policy.at, revocation, work,
                                                          compatibility)
            operation, extra = "piv_inventory_prove_evidence", (ffi.byref(native),)
        self._call(operation, policy._fields(), _unsigned(int(keys), 0xffffffff),
                   ffi.byref(source), ffi.byref(ffi.c_uint32(_unsigned(proof_work, 0xffffffff))), piv_legacy, rules, count,
                   certificate_rule, ffi.byref(inputs), budget, ffi.byref(workspace), scratch, row, len(row),
                   *extra)
        return _piv_report(row, count)


@_strict_enums
class _ReportMethods(_PathMethods):
    """Crypto methods for pIV and TWIC inventory and card check reports."""

    def _prepare_card_evidence(self, evidence, at, revocation, work, compatibility):
        """Return the native evidence record and the objects it borrows."""
        if not isinstance(evidence, PivCardEvidence):
            raise TypeError("expected PivCardEvidence")
        pairs, data = _piv_response_records(evidence.plain_responses)
        # Card certificate slot order: 9A, 9C, 9D, 9E.
        slots = (evidence.piv_authentication_ocsp, evidence.digital_signature_ocsp,
                 evidence.key_management_ocsp, evidence.card_authentication_ocsp)
        ocsp = _validation_spans(slots)
        maximum = ffi.c_size_t(-1).value
        native = _CardEvidence(
            plain_responses=pairs, plain_data=data, plain_count=len(data),
            ocsp_max_responses=_unsigned(evidence.ocsp_max_responses, maximum),
            ocsp_max_certificates=_unsigned(evidence.ocsp_max_certificates, maximum))
        if any(slots):
            native.ocsp_responses = ocsp
        keep = [pairs, data, ocsp]
        if evidence.content_trust is not None:
            inputs, _budget, storage, workspace = self._prepare_validation(
                "piv_card_check", evidence.content_trust, at, revocation, b"", 0, work, compatibility)
            native.content_trust = ffi.pointer(inputs)
            native.content_validation = ffi.pointer(workspace)
            keep += [inputs, storage, workspace]
        return native, keep

    def _piv_inventory(self, application, profile, responses):
        if not isinstance(application, PivApplication) or not isinstance(profile, CardProfile):
            raise TypeError("expected PivApplication and CardProfile")
        pairs, data = _piv_response_records(responses)
        size = self._ops["piv_inventory_size"]()
        if not size:
            raise NotImplementedError("PIV inventory unavailable in this build")
        storage, scratch = _aligned_workspace(size, self._ops["piv_inventory_alignment"]())
        return pairs, data, storage, scratch

    def piv_card_crl_targets(self, application: PivApplication, profile: CardProfile,
                             responses: Sequence[PivResponse], limits: ParseLimits, *,
                             include_retired: bool = False, capacity: int = 65536) -> tuple[CrlTarget, ...]:
        """Collect issuer and serial pairs for CRL preparation before validating trust."""
        if type(include_retired) is not bool:
            raise TypeError("expected a boolean retired-certificate selection")
        pairs, data, _storage, scratch = self._piv_inventory(application, profile, responses)
        bounds, work = _parse_limits(limits)
        row = (ffi.c_size_t * (2 + 4 * _Host.PIV_TARGETS_MAX))()
        with _temporary_output(capacity) as buf:
            _check(self._ops["piv_card_crl_targets"](
                application, profile, include_retired, pairs, data, len(data), bounds,
                ffi.byref(work), scratch, _buffer_view(buf), row, len(row)), "PIV CRL targets")
            if row[0] > _Host.PIV_TARGETS_MAX:
                raise RuntimeError("invalid target count")
            fields = _borrowed_fields(_output_bytes(buf, capacity), row[:2 + 4 * row[0]], 2)
            return tuple(CrlTarget(bytes(next(fields)), bytes(next(fields))) for _ in range(row[0]))

    def check_piv_card(
        self, application: PivApplication, profile: CardProfile, responses: Sequence[PivResponse],
        required: Sequence[PivRequirementCheck], trust: Trust, at: datetime, *,
        contactless: bool = False, piv_legacy: bool = False,
        revocation: Revocation = Revocation.REQUIRED, work: int = _VALIDATION_WORK,
        compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
        allow_unchecked_signing_certificate: bool = False,
        evidence: Optional[PivCardEvidence] = None,
    ) -> PivCardReport:
        """Check a captured inventory against explicit card requirements.

        Select application and profile separately. Pass each GET DATA response
        with its status word separate from the payload. Inspect the report's
        accepted flag before relying on the card. Its first_matches tuple follows
        the order of required and can contain None for unmatched requirements.
        allow_unchecked_signing_certificate=True skips the signing-certificate
        comparison, so another certificate for the same key is then accepted.
        evidence supplies content signer trust, plaintext copies and OCSP responses.
        """
        if type(contactless) is not bool or type(piv_legacy) is not bool:
            raise TypeError("expected boolean interface and legacy selections")
        certificate_rule = _cms_signing_certificate_rule(allow_unchecked_signing_certificate)
        policy, count, row = _piv_requirements(required)
        pairs, data, _storage, scratch = self._piv_inventory(application, profile, responses)
        inputs, budget, _state, workspace = self._prepare_validation(
            "piv_card_check", trust, at, revocation, b"", 0, work, compatibility)
        operation: str = "piv_card_check"
        extra: tuple = ()
        if evidence is not None:
            native, _keep = self._prepare_card_evidence(evidence, at, revocation, work, compatibility)
            operation, extra = "piv_card_check_evidence", (ffi.byref(native),)
        _check_validation(self._ops[operation](
            application, profile, contactless, piv_legacy, pairs, data, len(data), policy, count,
            certificate_rule, ffi.byref(inputs), budget, ffi.byref(workspace), scratch, row, len(row),
            *extra))
        return _piv_report(row, count)

    def piv_card_chuid_profile(self, application: PivApplication, profile: CardProfile, *,
                               piv_legacy: bool = False) -> ChuidProfile:
        """Select a signed CHUID schema for the card and selected application."""
        if not isinstance(application, PivApplication) or not isinstance(profile, CardProfile):
            raise TypeError("expected PivApplication and CardProfile")
        if type(piv_legacy) is not bool:
            raise TypeError("expected a boolean legacy selection")
        selected = ffi.c_uint32()
        _check(self._ops["piv_card_chuid_profile"](
            application, profile, piv_legacy, ffi.byref(selected)), "CHUID profile")
        return ChuidProfile(selected.value)

    def validate_piv_credential(
        self, card: bytes, chuid: bytes, trust: Trust, at: datetime, *,
        profile: CardProfile, schema: ChuidProfile, twic_reader_policy: bool = False,
        biometric: Optional[bytes] = None, biometric_format: PivCbeffFormat = PivCbeffFormat.UNKNOWN,
        signature_kind: PivCmsKind = PivCmsKind.BIOMETRIC, require_current: bool = True,
        security: Optional[bytes] = None, objects: Optional[Sequence[tuple[int, bytes]]] = None,
        single_digest: bool = False, unsigned_chuid: bool = False,
        revocation: Revocation = Revocation.REQUIRED, work: int = _VALIDATION_WORK,
        compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
        allow_unchecked_signing_certificate: bool = False,
    ) -> CertificateReport:
        """Validate the 9E certificate and signed CHUID before dependent objects.

        Supply complete CHUID and security containers. Pass the BC value for a
        biometric. Each inventory pair holds a container ID and its hash input.
        Omitting objects authenticates only the map. single_digest selects one
        entry. unsigned_chuid checks TWIC container 3002 after the whole inventory.
        allow_unchecked_signing_certificate=True skips the signing-certificate
        comparison of the CHUID, biometric and security object signers, so
        another certificate for the same key is then accepted.
        """
        for value, expected in ((profile, CardProfile), (schema, ChuidProfile),
                                (biometric_format, PivCbeffFormat), (signature_kind, PivCmsKind),
                                (require_current, bool), (single_digest, bool), (unsigned_chuid, bool)):
            if not isinstance(value, expected):
                raise TypeError(f"expected {expected.__name__}")
        if biometric == b"" or security == b"":
            raise ValueError("empty credential object")
        entries = () if objects is None else _validation_inputs(objects, _Native.LDS_MAX_GROUPS)
        if objects is not None and not entries:
            raise ValueError("empty inventory")
        ids = (ffi.c_uint16 * len(entries))(*(_unsigned(key, 65535) for key, _ in entries))
        values = _validation_spans(tuple(value for _, value in entries))
        args = (_Span.borrow(card), profile, _Span.borrow(chuid), schema,
                _twic_reader_flag(twic_reader_policy), _Span.borrow(b"" if biometric is None else biometric),
                biometric_format, signature_kind, require_current,
                _Span.borrow(b"" if security is None else security), ids, values, len(entries),
                single_digest, unsigned_chuid,
                _cms_signing_certificate_rule(allow_unchecked_signing_certificate))
        report = self._validate("piv_credential_validate", args, trust, at, revocation,
                                b"", 0, work, compatibility)
        return CertificateReport._from_native(report)

    def validate_piv_content_signer(self, signer: bytes, trust: Trust, at: datetime, *,
                                    profile: CardProfile, revocation: Revocation = Revocation.REQUIRED,
                                    purpose: bytes = b"", key_usage: int = 0,
                                    compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                                    work: int = _VALIDATION_WORK) -> CertificateReport:
        """Check the content-signing certificate and its path for this card profile."""
        if not isinstance(profile, CardProfile):
            raise TypeError("expected a CardProfile")
        report = self._validate("piv_content_signer_validate", (_Span.borrow(signer), profile), trust, at,
                                revocation, purpose, key_usage, work, compatibility)
        return CertificateReport._from_native(report)

    def validate_piv_cvc(self, card: bytes, signer: bytes, curve: Curve, trust: Trust, at: datetime, *,
                         profile: CardProfile, intermediate: bytes = b"", expected_uuid: bytes = b"",
                         revocation: Revocation = Revocation.REQUIRED,
                         purpose: bytes = b"", key_usage: int = 0,
                         compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                         work: int = _VALIDATION_WORK) -> PivCvcReport:
        """Validate the signer and card chain. Supply a 16-byte expected_uuid to bind the card."""
        if not isinstance(profile, CardProfile):
            raise TypeError("expected a CardProfile")
        args = _cvc_chain(card, signer, curve, intermediate, expected_uuid)
        inputs, budget, _storage, workspace = self._prepare_validation(
            "piv_cvc_validate", trust, at, revocation, purpose, key_usage, work, compatibility)
        row = _CVC_LAYOUT()
        status = self._ops["piv_cvc_validate"](*args, profile, ffi.byref(inputs), ffi.byref(budget),
                                               ffi.byref(workspace), row, len(row))
        _check_validation(status)
        return PivCvcReport(PivCvc._from_layout(card, row), budget.value)
