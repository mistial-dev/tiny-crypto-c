# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""PIV and TWIC data objects, identifiers and application records."""
import ctypes as ffi
import operator
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import IntEnum, IntFlag
from itertools import islice
from typing import NamedTuple, Optional, Union, Any

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import _strict_enums, Status, _Span, _buffer_view, _output_bytes, _temporary_output, _unsigned
from ._core import (
    ParseLimits, _CryptoBase, _borrowed_fields, _check, _check_encoding, _destination, _parse_limits,
    _uint32, _utc_time, _utc,
)
from .hashing import GzipBudget
from .identity import _piv_wrapped
from .trust import CardKey, CardProfile
from .x509 import CertificateKeyUsage, _read_decision
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .crypto import Crypto


class PivApplication(IntEnum):
    """Application selected on the current link. NONE means no application is selected."""

    NONE = _Native.PIV_APPLICATION_NONE
    PIV = _Native.PIV_APPLICATION_PIV
    TWIC = _Native.PIV_APPLICATION_TWIC


class PivCheckKind(IntEnum):
    """Check performed on a card or object."""

    MANDATORY_OBJECT = _Native.PIV_CHECK_MANDATORY_OBJECT
    CERTIFICATE_PATH = _Native.PIV_CHECK_CERTIFICATE_PATH
    REVOCATION = _Native.PIV_CHECK_REVOCATION
    """Determine certificate status from the configured evidence."""
    CERTIFICATE_IDENTIFIERS = _Native.PIV_CHECK_CERTIFICATE_IDENTIFIERS
    CHUID = _Native.PIV_CHECK_CHUID
    SECURITY_SIGNATURE = _Native.PIV_CHECK_SECURITY_SIGNATURE
    SECURITY_DIGEST = _Native.PIV_CHECK_SECURITY_DIGEST
    BIOMETRIC = _Native.PIV_CHECK_BIOMETRIC
    PRINTED_EXPIRATION = _Native.PIV_CHECK_PRINTED_EXPIRATION
    DISCOVERY_CONSISTENCY = _Native.PIV_CHECK_DISCOVERY_CONSISTENCY
    SM_SIGNER = _Native.PIV_CHECK_SM_SIGNER
    SM_CVC = _Native.PIV_CHECK_SM_CVC
    KEY_PROOF = _Native.PIV_CHECK_KEY_PROOF
    COPY_MATCH = _Native.PIV_CHECK_COPY_MATCH


class PivCheckOutcome(IntEnum):
    """Result of one check. Only Passed satisfies a requirement."""

    PASSED = _Native.PIV_CHECK_PASSED
    FAILED = _Native.PIV_CHECK_FAILED
    NOT_CHECKABLE = _Native.PIV_CHECK_NOT_CHECKABLE


class PivCheckReason(IntEnum):
    """Reason a check was unavailable or failed."""

    NONE = _Native.PIV_REASON_NONE
    ABSENT = _Native.PIV_REASON_ABSENT
    EMPTY = _Native.PIV_REASON_EMPTY
    RESTRICTED = _Native.PIV_REASON_RESTRICTED
    DENIED = _Native.PIV_REASON_DENIED
    NO_EVIDENCE = _Native.PIV_REASON_NO_EVIDENCE
    UNSUPPORTED = _Native.PIV_REASON_UNSUPPORTED
    DEPENDENCY = _Native.PIV_REASON_DEPENDENCY
    NOT_REQUESTED = _Native.PIV_REASON_NOT_REQUESTED
    LIMIT = _Native.PIV_REASON_LIMIT
    CARD_STATUS = _Native.PIV_REASON_CARD_STATUS
    OVERSIZED = _Native.PIV_REASON_OVERSIZED
    REVOCATION_UNKNOWN = _Native.PIV_REASON_REVOCATION_UNKNOWN


class PivResponse(NamedTuple):
    """A captured GET DATA result. Omit the trailing status from data."""

    container: int
    data: bytes
    """Captured GET DATA response bytes with SW1 and SW2 removed."""
    status: int = 0x9000
    """Combined status word from the same response."""


class PivRequirementCheck(NamedTuple):
    """A zero key or container selects every matching entry."""

    kind: PivCheckKind
    key_reference: int = 0
    container: int = 0


class PivCheck(NamedTuple):
    """Result for one requirement. Use PivCardReport.accepted for the overall decision."""

    kind: PivCheckKind
    key_reference: int
    container: int
    outcome: PivCheckOutcome
    reason: PivCheckReason
    status: Status
    """Native operation status, separate from the card's status word."""
    card_status: int
    """Status word reported by the card for this check."""


class PivCardReport(NamedTuple):
    """First matches follow requirement order. Only accepted is the policy decision."""

    accepted: bool
    """Overall result of applying the requested policy to this inventory."""
    remaining: int
    checks: tuple[PivCheck, ...]
    first_matches: tuple[Optional[PivCheck], ...]
    """One result per requested requirement, or None where no entry matched."""


class PivCommand(IntEnum):
    """Command context for interpreting the card's status word."""

    SELECT = _Native.PIV_COMMAND_SELECT
    GET_DATA = _Native.PIV_COMMAND_GET_DATA
    VERIFY = _Native.PIV_COMMAND_VERIFY
    GENERAL_AUTHENTICATE = _Native.PIV_COMMAND_GENERAL_AUTHENTICATE


class PivStatus(IntEnum):
    """Decoded card status. OTHER preserves the distinction from a known success or failure."""

    SUCCESS = _Native.PIV_SW_SUCCESS
    END_OF_OBJECT = _Native.PIV_SW_END_OF_OBJECT
    VERIFY_FAILED = _Native.PIV_SW_VERIFY_FAILED
    SM_UNSUPPORTED = _Native.PIV_SW_SM_UNSUPPORTED
    SECURITY_STATUS = _Native.PIV_SW_SECURITY_STATUS
    BLOCKED = _Native.PIV_SW_BLOCKED
    SM_MISSING = _Native.PIV_SW_SM_MISSING
    SM_INCORRECT = _Native.PIV_SW_SM_INCORRECT
    WRONG_DATA = _Native.PIV_SW_WRONG_DATA
    NOT_SUPPORTED = _Native.PIV_SW_NOT_SUPPORTED
    NOT_FOUND = _Native.PIV_SW_NOT_FOUND
    NO_MEMORY = _Native.PIV_SW_NO_MEMORY
    WRONG_P1P2 = _Native.PIV_SW_WRONG_P1P2
    REFERENCE_NOT_FOUND = _Native.PIV_SW_REFERENCE_NOT_FOUND
    OTHER = _Native.PIV_SW_OTHER


class PivCommandStatus(NamedTuple):
    """Decoded status with optional retries. None means no count was reported, zero means none left."""

    status: PivStatus
    retries: Optional[int]


class PivApplicationInfo(NamedTuple):
    """Borrowed SELECT fields, command and response byte limits, and the advertised card profile."""

    aid: memoryview
    label: Optional[memoryview]
    url: Optional[memoryview]
    algorithms: Optional[memoryview]
    max_command_bytes: int
    max_response_bytes: int
    profile: CardProfile
    sm_suite: Optional[int]

    @property
    def version(self) -> memoryview:
        """The encoded version and subversion bytes from the selected AID."""
        return self.aid[-2:]


class PivIdentifiers(NamedTuple):
    """Fields borrowed from DER GeneralNames or the source certificate."""
    fascn: Optional[memoryview]
    fascn_oid: Optional[memoryview]
    uuid_urn: Optional[memoryview]
    cardholder_uuid_urn: Optional[memoryview]


class PivCertificateIdentity(NamedTuple):
    """Parsed profile fields. Check signature and trust separately."""
    identifiers: PivIdentifiers
    extended_key_usage: Optional[memoryview]
    not_after: datetime
    required_key_usage: CertificateKeyUsage


def _twic_reader_flag(value):
    if type(value) is not bool:
        raise TypeError("expected a boolean TWIC policy")
    return int(value)


class PivObjectKind(IntEnum):
    """Catalog object category. Several key slots can have the same certificate object kind."""

    CCC = _Native.PIV_KIND_CCC
    CHUID = _Native.PIV_KIND_CHUID
    UNSIGNED_CHUID = _Native.PIV_KIND_UNSIGNED_CHUID
    CERTIFICATE = _Native.PIV_KIND_CERTIFICATE
    FINGERPRINTS = _Native.PIV_KIND_FINGERPRINTS
    FACE = _Native.PIV_KIND_FACE
    IRIS = _Native.PIV_KIND_IRIS
    SECURITY = _Native.PIV_KIND_SECURITY
    PRINTED = _Native.PIV_KIND_PRINTED
    DISCOVERY = _Native.PIV_KIND_DISCOVERY
    KEY_HISTORY = _Native.PIV_KIND_KEY_HISTORY
    BIT_GROUP = _Native.PIV_KIND_BIT_GROUP
    SM_SIGNER = _Native.PIV_KIND_SM_SIGNER
    PAIRING_CODE = _Native.PIV_KIND_PAIRING_CODE
    TWIC_PRIVACY_KEY = _Native.PIV_KIND_TWIC_PRIVACY_KEY
    TWIC_PERSONAL = _Native.PIV_KIND_TWIC_PERSONAL
    TWIC_SIGNATURE_IMAGE = _Native.PIV_KIND_TWIC_SIGNATURE_IMAGE


class PivAccess(IntEnum):
    """Access condition for a card object, including PIN, biometric and virtual contact rules."""

    ALWAYS = _Native.PIV_ACCESS_ALWAYS
    PIN = _Native.PIV_ACCESS_PIN
    PIN_OR_OCC = _Native.PIV_ACCESS_PIN_OR_OCC
    VCI = _Native.PIV_ACCESS_VCI
    VCI_PIN = _Native.PIV_ACCESS_VCI_PIN
    VCI_PIN_OR_OCC = _Native.PIV_ACCESS_VCI_PIN_OR_OCC
    NEVER = _Native.PIV_ACCESS_NEVER


class PivRequirement(IntEnum):
    """Presence requirement for this object within the selected card profile."""

    MANDATORY = _Native.PIV_MANDATORY
    CONDITIONAL = _Native.PIV_CONDITIONAL
    OPTIONAL = _Native.PIV_OPTIONAL


class PivObjectInfo(NamedTuple):
    """Catalog metadata. The tag is encoded for GET DATA. Capacity is in bytes."""

    tag: bytes
    kind: PivObjectKind
    contact: PivAccess
    contactless: PivAccess
    requirement: PivRequirement
    key_reference: Optional[int]
    flags: int
    container: int
    minimum_capacity: int

    @property
    def secret(self) -> bool:
        """The object contains secret material."""
        return bool(self.flags & _Native.PIV_OBJECT_SECRET)


@dataclass(frozen=True)
class PivCatalog(Sequence[PivObjectInfo]):
    """Readable object definitions in native table order. No card access occurs."""

    _crypto: "Crypto" = field(repr=False)
    application: PivApplication
    profile: CardProfile

    def __post_init__(self) -> None:
        if not isinstance(self.application, PivApplication) or not isinstance(self.profile, CardProfile):
            raise TypeError("expected PivApplication and CardProfile")

    def __len__(self) -> int:
        return self._crypto._ops["piv_catalog_count"](self.application, self.profile)

    def _lookup(self, operation, selector) -> Optional[PivObjectInfo]:
        row = (ffi.c_size_t * _Host.PIV_CATALOG_ENTRIES)()
        status = operation(self.application, self.profile, selector, row, len(row))
        if status == Status.END:
            return None
        _check(status, "PIV catalog")
        if not 1 <= row[0] <= 3:
            raise RuntimeError("invalid native catalog tag length")
        return PivObjectInfo(bytes(row[1:1 + row[0]]), PivObjectKind(row[4]), PivAccess(row[5]),
                             PivAccess(row[6]), PivRequirement(row[7]), row[8] or None, *row[9:])

    def __getitem__(self, index: Any) -> Any:
        if isinstance(index, slice):
            return tuple(self[i] for i in range(*index.indices(len(self))))
        position = operator.index(index)
        if position < 0:
            position += len(self)
        if not 0 <= position <= sys.maxsize:
            raise IndexError(index)
        entry = self._lookup(self._crypto._ops["piv_catalog_at"], position)
        if entry is None:
            raise IndexError(index)
        return entry

    def find(self, tag: Union[bytes, memoryview]) -> Optional[PivObjectInfo]:
        """Find an encoded tag or return None. Disabled catalogs raise NotImplementedError."""
        return self._lookup(self._crypto._ops["piv_catalog_find"], _Span.borrow(tag))


class PivOidProfile(IntEnum):
    """The credential profile that determines which identifiers are recognized."""

    ONLY = _Native.PIV_OIDS_ONLY
    TWIC_COMPATIBLE = _Native.PIV_OIDS_TWIC_COMPATIBLE
    PIVI = _Native.PIV_OIDS_PIVI
    CIV = _Native.PIV_OIDS_CIV


class PivOid(IntEnum):
    """Registered identifier roles. Several identifiers may share a role."""

    UNKNOWN = _Native.PIV_OID_UNKNOWN
    POLICY_DIGITAL_SIGNATURE = _Native.PIV_OID_POLICY_DIGITAL_SIGNATURE
    POLICY_COMMON = _Native.PIV_OID_POLICY_COMMON
    POLICY_DEVICES = _Native.PIV_OID_POLICY_DEVICES
    POLICY_AUTHENTICATION = _Native.PIV_OID_POLICY_AUTHENTICATION
    POLICY_CARD_AUTHENTICATION = _Native.PIV_OID_POLICY_CARD_AUTHENTICATION
    CHUID_CONTENT = _Native.PIV_OID_CHUID_CONTENT
    BIOMETRIC_CONTENT = _Native.PIV_OID_BIOMETRIC_CONTENT
    SIGNER_NAME = _Native.PIV_OID_SIGNER_NAME
    FASCN = _Native.PIV_OID_FASCN
    CONTENT_SIGNING = _Native.PIV_OID_CONTENT_SIGNING
    CARD_AUTHENTICATION = _Native.PIV_OID_CARD_AUTHENTICATION
    BACKGROUND_CHECK = _Native.PIV_OID_BACKGROUND_CHECK
    POLICY_CONTENT_SIGNING = _Native.PIV_OID_POLICY_CONTENT_SIGNING
    POLICY_SOFTWARE = _Native.PIV_OID_POLICY_SOFTWARE


class PivCertificateProfile(IntEnum):
    """Select the certificate container rules for a slot, TWIC object or secure messaging signer."""

    SLOT = _Native.PIV_CERTIFICATE_SLOT
    TWIC = _Native.PIV_CERTIFICATE_TWIC
    SM_SIGNER = _Native.PIV_CERTIFICATE_SM_SIGNER


class PivCertificateCompression(IntEnum):
    """Indicates whether the certificate bytes need GZIP decoding before X.509 parsing."""

    PLAIN = _Native.PIV_CERTIFICATE_PLAIN
    GZIP = _Native.PIV_CERTIFICATE_GZIP


class PivCertificate(NamedTuple):
    """Borrowed fields. Compression describes the original certificate value."""

    certificate: memoryview
    intermediate_cvc: Optional[memoryview]
    mscuid: Optional[memoryview]
    compression: PivCertificateCompression

    @classmethod
    def _from_layout(cls, container, row, output=None):
        compression = PivCertificateCompression(row[6])
        source = container
        if output is not None and compression == PivCertificateCompression.GZIP:
            source = memoryview(output).toreadonly()
        certificate, = _borrowed_fields(source, row[:2])
        return cls(certificate, *_borrowed_fields(container, row[2:6]), compression)


def _piv_certificate_options(profile, maximum):
    if not isinstance(profile, PivCertificateProfile):
        raise TypeError("expected a PivCertificateProfile")
    if not _unsigned(maximum, ffi.c_size_t(-1).value):
        raise ValueError("expected a positive certificate size limit")
    return profile, maximum


class PivObjectProfile(IntEnum):
    """Rules for interpreting Discovery, Printed Information and facial records."""

    PIV = _Native.PIV_DISCOVERY_PIV
    TWIC = _Native.PIV_DISCOVERY_TWIC


class PivPinPolicy(IntFlag):
    """Card-advertised verification options. Authenticate the discovery object before relying on
    them.
    """

    PIV_PIN = _Native.PIV_POLICY_PIV_PIN
    GLOBAL_PIN = _Native.PIV_POLICY_GLOBAL_PIN
    OCC = _Native.PIV_POLICY_OCC
    VCI = _Native.PIV_POLICY_VCI
    VCI_WITHOUT_PAIRING = _Native.PIV_POLICY_VCI_WITHOUT_PAIRING


class PivPinPreference(IntEnum):
    """Preferred PIN reference advertised by the discovery object, if any."""

    NONE = _Native.PIV_PREFERENCE_NONE
    PIV = _Native.PIV_PREFERENCE_PIV_PIN
    GLOBAL = _Native.PIV_PREFERENCE_GLOBAL_PIN


class PivPinReference(IntEnum):
    """Key references from SP 800-73-5 Part 1, Table 4."""

    GLOBAL = _Native.PIV_REFERENCE_GLOBAL
    PIV = _Native.PIV_REFERENCE_PIV


class PivDiscovery(NamedTuple):
    """Unauthenticated policy. The reference is None when selection is disabled."""

    aid: memoryview
    policy: PivPinPolicy
    preference: PivPinPreference
    pin_reference: Optional[PivPinReference]


class PivPrinted(NamedTuple):
    """Borrowed text fields and their parsed date. None marks an absent organization line."""

    name: memoryview
    employee_affiliation: memoryview
    expiration_text: memoryview
    card_serial_number: memoryview
    issuer_identification: memoryview
    organization_1: Optional[memoryview]
    organization_2: Optional[memoryview]
    expiration: date


def _piv_object_profile(profile):
    if not isinstance(profile, PivObjectProfile):
        raise TypeError("expected a PivObjectProfile")
    return profile


class PivCbeffFormat(IntEnum):
    """Biometric record format inferred from CBEFF identifiers. UNKNOWN requires separate handling."""

    UNKNOWN = _Native.PIV_CBEFF_FORMAT_UNKNOWN
    FINGERPRINT_IMAGE = _Native.PIV_CBEFF_FINGERPRINT_IMAGE
    FINGERPRINT_TEMPLATE = _Native.PIV_CBEFF_FINGERPRINT_TEMPLATE
    IRIS_IMAGE = _Native.PIV_CBEFF_IRIS_IMAGE
    FACE_IMAGE = _Native.PIV_CBEFF_FACE_IMAGE


@dataclass(frozen=True, repr=False)
class PivCbeff:
    """Borrowed fields of a BC value. The signed bytes include the 88-byte header."""

    signed_content: memoryview
    record: memoryview
    signature: memoryview
    fascn: memoryview


@dataclass(frozen=True, repr=False)
class PivCbeffMetadata:
    """Header fields with UTC timestamps and quality in the range -2 through 100."""

    creator: memoryview
    format_owner: int
    format_type: int
    biometric_type: int
    data_type: int
    quality: int
    encrypted: bool
    created: datetime
    valid_from: datetime
    valid_until: datetime


@dataclass(frozen=True)
class PivFingerprint:
    """Dimensions and product information from an INCITS 378 template."""

    encoded: memoryview = field(repr=False)
    product_owner: int
    product_type: int
    capture_equipment: int
    width: int
    height: int
    view_count: int


@dataclass(frozen=True)
class PivFaceImage:
    """A borrowed image and its INCITS 385 block fields."""

    image: memoryview = field(repr=False)
    feature_count: int
    width: int
    height: int
    device_type: int
    quality: int
    image_type: int
    encoding: int
    color_space: int
    source_type: int


@dataclass(frozen=True)
class PivFace:
    """An INCITS 385 record checked under the selected card profile."""

    _crypto: "Crypto" = field(repr=False)
    encoded: memoryview = field(repr=False)
    profile: PivObjectProfile
    image_count: int

    def image(self, index: int) -> PivFaceImage:
        """Recheck the record and read a zero-based image. Out-of-range indices raise IndexError."""
        position = operator.index(index)
        if not 0 <= position < self.image_count or position > sys.maxsize:
            raise IndexError(index)
        row = _piv_object(self._crypto._ops["piv_face_image_read"], self.encoded,
                          _Host.PIV_FACE_IMAGE_ENTRIES, _piv_object_profile(self.profile), position)
        return PivFaceImage(*_borrowed_fields(self.encoded, row[:2]), *row[2:])


class PivCcc(NamedTuple):
    """Card Capability Container fields. Empty one-byte fields become None."""

    card_identifier: memoryview
    card_url: memoryview
    access_control_rules: memoryview
    container_version: Optional[int]
    grammar_version: Optional[int]
    pkcs15: Optional[int]
    data_model: int


class PivKeyHistory(NamedTuple):
    """Retired key counts by certificate location and an optional borrowed URL."""

    on_card: int
    off_card: int
    url: Optional[memoryview]


class PivBitGroup(NamedTuple):
    """Borrowed 7F60 contents in card order."""

    templates: tuple[memoryview, ...]

    @property
    def fingers(self) -> int:
        """Count the biometric information templates present in the group."""
        return len(self.templates)


def _piv_object(operation, encoded, entries, *options):
    row = (ffi.c_size_t * entries)()
    _check_encoding(operation(_Span.borrow(encoded), *options, row, len(row)), "PIV object")
    return row


def _application_info(encoded, row):
    return PivApplicationInfo(*_borrowed_fields(encoded, row[:8]), row[8], row[9],
                              CardProfile(row[10]), row[11] or None)


@_strict_enums
class _PivMethods(_CryptoBase):
    """Crypto methods for pIV and TWIC data objects, identifiers and application records."""

    def piv_catalog(self, application: PivApplication, profile: CardProfile) -> PivCatalog:
        """Select a read-only object catalog. Missing pairs have zero entries."""
        return PivCatalog(self, application, profile)  # type: ignore[arg-type]

    def piv_oid_identify(self, oid: Union[bytes, memoryview], profile: PivOidProfile) -> PivOid:
        """Classify OID contents without the DER tag or length. Unrecognized values return UNKNOWN."""
        if not isinstance(profile, PivOidProfile):
            raise TypeError("expected a PivOidProfile")
        role = ffi.c_size_t()
        _check(self._ops["piv_oid_identify"](_Span.borrow(oid), profile, ffi.byref(role)),
               "PIV OID classification")
        return PivOid(role.value)

    def piv_civ_content_signing_policy(self) -> bytes:
        """Return the OID contents for CertiPath's CIV content-signing certificate policy."""
        with _temporary_output(_Host.PIV_CIV_POLICY_BYTES) as output:
            _check(self._ops["piv_civ_content_signing_policy"](output, len(output)),
                   "CIV content-signing policy")
            return _output_bytes(output, len(output))

    def piv_certificate(
        self, container: Union[bytes, memoryview], profile: PivCertificateProfile, *,
        max_certificate_bytes: int = _Native.PIV_CERTIFICATE_RECOMMENDED_BYTES,
    ) -> PivCertificate:
        """Read tag 53 and borrow the encoded certificate value, even when compressed."""
        options = _piv_certificate_options(profile, max_certificate_bytes)
        row = _piv_object(self._ops["piv_certificate_read"], container,
                          _Host.PIV_CERTIFICATE_ENTRIES, *options)
        return PivCertificate._from_layout(container, row)

    def piv_certificate_decode_into(
        self, container: Union[bytes, memoryview], profile: PivCertificateProfile,
        output: bytearray, work: GzipBudget, *,
        max_certificate_bytes: int = _Native.PIV_CERTIFICATE_RECOMMENDED_BYTES,
    ) -> PivCertificate:
        """Return one DER sequence. Parse and authenticate the X.509 certificate separately.

        The size limit applies to the stored value. Plain certificates borrow the container.
        Only GZIP uses the budget and borrows output. Keep that bytearray unchanged while
        using the returned view. Optional fields always borrow the container.
        """
        options = _piv_certificate_options(profile, max_certificate_bytes)
        if not isinstance(work, GzipBudget):
            raise TypeError("expected a GzipBudget")
        destination = _destination(output, allow_empty=True)
        with work._lock:
            row = _piv_object(self._ops["piv_certificate_decode"], container,
                              _Host.PIV_CERTIFICATE_ENTRIES, *options, ffi.byref(work._counter),
                              _buffer_view(destination))
        return PivCertificate._from_layout(container, row, output)

    def piv_status(self, sw: int, command: PivCommand, application: PivApplication) -> PivCommandStatus:
        """Distinguish an absent retry count from a reported zero."""
        if not isinstance(command, PivCommand) or not isinstance(application, PivApplication):
            raise TypeError("expected PivCommand and PivApplication")
        row = (ffi.c_size_t * _Host.PIV_STATUS_ENTRIES)()
        _check(self._ops["piv_status_classify"](_unsigned(sw, 0xffff), command, application,
                                                row, len(row)), "PIV status")
        return PivCommandStatus(PivStatus(row[0]), None if row[1] == ffi.c_size_t(-1).value else row[1])

    def piv_application(self, encoded: bytes, application: PivApplication, *,
                        allow_twic_subversion: bool = False) -> PivApplicationInfo:
        """Read SELECT response data without its status bytes."""
        if not isinstance(application, PivApplication):
            raise TypeError("expected PivApplication")
        row = _piv_object(self._ops["piv_application_read"], encoded, _Host.PIV_APPLICATION_ENTRIES,
                          application, _twic_reader_flag(allow_twic_subversion))
        return _application_info(encoded, row)

    def piv_pairing_code(self, encoded: bytes, *, wrapped: bool = True) -> memoryview:
        """Borrow the eight ASCII digits without creating a text string."""
        offset, = _piv_object(self._ops["piv_pairing_code_read"], encoded, 1, _piv_wrapped(wrapped))
        return next(_borrowed_fields(encoded, (offset, _Native.PIV_PAIRING_CODE_BYTES)))

    def piv_card_identifiers(self, names: bytes, profile: CardProfile, limits: ParseLimits, *,
                             twic_reader_policy: bool = False) -> PivIdentifiers:
        """Read Card Authentication identifiers from DER GeneralNames."""
        if not isinstance(profile, CardProfile):
            raise TypeError("expected CardProfile")
        bounds, work = _parse_limits(limits)
        row = _piv_object(self._ops["piv_card_identifiers_read"], names, _Host.PIV_IDENTIFIERS_ENTRIES,
                          profile, _twic_reader_flag(twic_reader_policy), bounds, ffi.byref(work))
        return PivIdentifiers(*_borrowed_fields(names, row))

    def piv_authentication_identifiers(self, names: bytes, card_guid: bytes, limits: ParseLimits, *,
                                       twic_reader_policy: bool = False) -> PivIdentifiers:
        """Identify the card UUID using the GUID from an authenticated CHUID."""
        bounds, work = _parse_limits(limits)
        row = _piv_object(self._ops["piv_authentication_identifiers_read"], names,
                          _Host.PIV_IDENTIFIERS_ENTRIES, _Span.borrow(card_guid),
                          _twic_reader_flag(twic_reader_policy), bounds, ffi.byref(work))
        return PivIdentifiers(*_borrowed_fields(names, row))

    def piv_identifiers_match(self, identifiers: PivIdentifiers, fascn: bytes, guid: bytes, work: int,
                              *, twic_reader_policy: bool = False) -> bool:
        """Compare parsed certificate identifiers against authenticated CHUID fields."""
        if not isinstance(identifiers, PivIdentifiers):
            raise TypeError("expected PivIdentifiers")
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        matched = ffi.c_uint32()
        status = self._ops["piv_card_identifiers_match"](
            _Span.borrow(identifiers.fascn or b""), _Span.borrow(identifiers.uuid_urn or b""),
            _Span.borrow(fascn), _Span.borrow(guid), _twic_reader_flag(twic_reader_policy),
            ffi.byref(budget), ffi.byref(matched))
        _check_encoding(status, "PIV identifier comparison")
        return bool(matched.value)

    def piv_certificate_identity(self, certificate: bytes, limits: ParseLimits, *,
                                 profile: CardProfile, key_reference: CardKey,
                                 card_guid: bytes = b"") -> PivCertificateIdentity:
        """Check slot usage and identifiers. Validate certificate trust separately."""
        if not isinstance(profile, CardProfile) or not isinstance(key_reference, CardKey):
            raise TypeError("expected CardProfile and CardKey")
        bounds, work = _parse_limits(limits)
        row = _piv_object(self._ops["piv_certificate_identity_read"], certificate,
                          _Host.PIV_CERTIFICATE_IDENTITY_ENTRIES, profile, key_reference,
                          _Span.borrow(card_guid), bounds, ffi.byref(work))
        fields = _borrowed_fields(certificate, row[:10])
        return PivCertificateIdentity(PivIdentifiers(*islice(fields, 4)), next(fields),
                                      _utc(row[10:16]),
                                      CertificateKeyUsage(row[16]))

    def piv_discovery(self, encoded: Union[bytes, memoryview], profile: PivObjectProfile) -> PivDiscovery:
        """Read a complete 7E object. Authenticate it before relying on the policy."""
        row = _piv_object(self._ops["piv_discovery_read"], encoded, _Host.PIV_DISCOVERY_ENTRIES,
                          _piv_object_profile(profile))
        aid, = _borrowed_fields(encoded, row[:2])
        reference = None if row[4] == ffi.c_size_t(-1).value else PivPinReference(row[4])
        return PivDiscovery(aid, PivPinPolicy(row[2]), PivPinPreference(row[3]), reference)

    def piv_printed(self, encoded: Union[bytes, memoryview], profile: PivObjectProfile, *,
                    wrapped: bool = True) -> PivPrinted:
        """Read Printed Information. Pass wrapped=False for the decrypted TWIC contents."""
        row = _piv_object(self._ops["piv_printed_read"], encoded, _Host.PIV_PRINTED_ENTRIES,
                          _piv_wrapped(wrapped), _piv_object_profile(profile))
        return PivPrinted(*_borrowed_fields(encoded, row[:-3]), date(*row[-3:]))  # type: ignore[call-arg]

    def piv_printed_expiration_check(self, expiration: date, chuid_expiration: Union[bytes, memoryview],
                                     at: datetime) -> bool:
        """Require the authenticated CHUID date to match and include its final UTC second."""
        if type(expiration) is not date:
            raise TypeError("expected a printed expiration date")
        numeric = expiration.year * 10000 + expiration.month * 100 + expiration.day
        fields = _utc_time(at)
        valid = ffi.c_int32()
        status = self._ops["piv_printed_expiration_check"](
            numeric, _Span.borrow(chuid_expiration), fields, len(fields), ffi.byref(valid))
        return _read_decision(status, valid, "PIV printed expiration")

    def piv_cbeff(self, encoded: Union[bytes, memoryview]) -> PivCbeff:
        """Split a complete BC value. Verify its signature separately."""
        row = _piv_object(self._ops["piv_cbeff_read"], encoded, _Host.PIV_CBEFF_ENTRIES)
        return PivCbeff(*_borrowed_fields(encoded, row))

    def piv_cbeff_metadata(self, encoded: Union[bytes, memoryview]) -> PivCbeffMetadata:
        """Read the creator, format identifiers, quality and dates from a complete BC value."""
        row = _piv_object(self._ops["piv_cbeff_metadata_read"], encoded,
                          _Host.PIV_CBEFF_METADATA_ENTRIES)
        # The unsigned layout stores quality shifted by two to preserve -2 and -1.
        if row[6] > 102 or row[7] > 1:
            raise RuntimeError("invalid native CBEFF quality or encryption flag")
        times = (_utc(row[i:i + 6]) for i in (8, 14, 20))
        return PivCbeffMetadata(*_borrowed_fields(encoded, row[:2]), *row[2:6],  # type: ignore[call-arg]
                                row[6] - 2, bool(row[7]), *times)

    def piv_cbeff_format(self, format_owner: int, format_type: int, biometric_type: int,
                         data_type: int) -> PivCbeffFormat:
        """Classify the four header identifiers. Unrecognized tuples return UNKNOWN."""
        result = ffi.c_uint32()
        status = self._ops["piv_cbeff_format_identify"](
            _uint32(format_owner), _uint32(format_type), _uint32(biometric_type),
            _uint32(data_type), ffi.byref(result))
        _check(status, "CBEFF format")
        return PivCbeffFormat(result.value)

    def piv_fingerprint(self, encoded: Union[bytes, memoryview]) -> PivFingerprint:
        """Check an unencrypted PIV fingerprint template and borrow its encoding."""
        row = _piv_object(self._ops["piv_fingerprint_read"], encoded, _Host.PIV_FINGERPRINT_ENTRIES)
        return PivFingerprint(memoryview(encoded), *row)

    def piv_face(self, encoded: Union[bytes, memoryview], profile: PivObjectProfile) -> PivFace:
        """Check every image block under the supplied profile and borrow the facial record."""
        row = _piv_object(self._ops["piv_face_read"], encoded, _Host.PIV_FACE_ENTRIES,
                          _piv_object_profile(profile))
        return PivFace(self, memoryview(encoded), profile, row[0])  # type: ignore[arg-type]

    def piv_ccc(self, encoded: Union[bytes, memoryview], *, wrapped: bool = True) -> PivCcc:
        """Read the Card Capability Container. Set wrapped=False for the 53 contents."""
        row = _piv_object(self._ops["piv_ccc_read"], encoded, _Host.PIV_CCC_ENTRIES,
                          _piv_wrapped(wrapped))
        absent = ffi.c_size_t(-1).value
        scalars = tuple(None if value == absent else value for value in row[6:9])
        return PivCcc(*_borrowed_fields(encoded, row[:6]), *scalars, row[9])  # type: ignore[call-arg]

    def piv_key_history(self, encoded: Union[bytes, memoryview], *,
                        wrapped: bool = True) -> PivKeyHistory:
        """Read the Key History object. Set wrapped=False for the 53 contents."""
        row = _piv_object(self._ops["piv_key_history_read"], encoded, _Host.PIV_KEY_HISTORY_ENTRIES,
                          _piv_wrapped(wrapped))
        return PivKeyHistory(row[0], row[1], *_borrowed_fields(encoded, row, 2))

    def piv_bit_group(self, encoded: Union[bytes, memoryview]) -> PivBitGroup:
        """Read the complete 7F61 BIT group. Template contents remain opaque."""
        row = _piv_object(self._ops["piv_bit_group_read"], encoded, _Host.PIV_BIT_GROUP_ENTRIES)
        templates = tuple(_borrowed_fields(encoded, row, 1))
        if row[0] > len(templates) or any((item is not None) != (i < row[0])
                                          for i, item in enumerate(templates)):
            raise RuntimeError("invalid native BIT count")
        return PivBitGroup(templates[:row[0]])
