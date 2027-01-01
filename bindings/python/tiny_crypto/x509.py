# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""X.509 certificate, CRL and name parsing."""
import ctypes as ffi
import sys
from collections.abc import Callable, Sequence
from datetime import datetime
from enum import IntEnum, IntFlag
from itertools import islice
from typing import NamedTuple, Optional, Union, Any

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import _strict_enums, Status, _NativeSession, _Span, _Workspace, _aligned_workspace, _unsigned
from ._abi import _CrlReadAt
from ._core import (
    ParseLimits, VALIDATION_MAX_PARTS, _CryptoBase, _borrowed_fields, _check_encoding, _native_error,
    _parse_limits, _utc_time, _validation_inputs, _validation_spans, _verified, _utc,
)
from .der import DerAlgorithmIdentifier
from .identity import _ordered_parts


class CertificateKeyUsage(IntFlag):
    """X.509 KeyUsage flags in ASN.1 bit order. Combine with | and test with &."""

    NONE = 0
    DIGITAL_SIGNATURE = _Native.KEY_USAGE_DIGITAL_SIGNATURE
    CONTENT_COMMITMENT = _Native.KEY_USAGE_CONTENT_COMMITMENT
    KEY_ENCIPHERMENT = _Native.KEY_USAGE_KEY_ENCIPHERMENT
    DATA_ENCIPHERMENT = _Native.KEY_USAGE_DATA_ENCIPHERMENT
    KEY_AGREEMENT = _Native.KEY_USAGE_KEY_AGREEMENT
    CERT_SIGN = _Native.KEY_USAGE_CERT_SIGN
    CRL_SIGN = _Native.KEY_USAGE_CRL_SIGN
    ENCIPHER_ONLY = _Native.KEY_USAGE_ENCIPHER_ONLY
    DECIPHER_ONLY = _Native.KEY_USAGE_DECIPHER_ONLY
    ALL = _Native.KEY_USAGE_ALL


class X509BasicConstraints(NamedTuple):
    """A missing path length is None. Zero is an explicit bound."""

    ca: bool
    path_length: Optional[int]


class X509AuthorityKeyIdentifier(NamedTuple):
    """Borrowed identifier, GeneralNames contents and signed INTEGER contents."""

    key_identifier: Optional[memoryview]
    issuer: Optional[memoryview]
    serial: Optional[memoryview]
    serial_negative: bool

    @property
    def has_key_identifier(self) -> bool:
        """Return True when the field was encoded, including an explicitly empty identifier."""
        return self.key_identifier is not None

    @classmethod
    def _from_layout(cls, encoded, row):
        identifier, issuer, serial = _borrowed_fields(encoded, row[:6])
        if bool(row[6]) != (identifier is not None):
            raise RuntimeError("inconsistent native authority key identifier")
        return cls(identifier, issuer, serial, bool(row[7]))


class X509OcspResponseCode(IntEnum):
    """The responder's protocol status. A successful reply carries a signed body."""

    SUCCESSFUL = _Native.X509_OCSP_SUCCESSFUL
    MALFORMED_REQUEST = _Native.X509_OCSP_MALFORMED_REQUEST
    INTERNAL_ERROR = _Native.X509_OCSP_INTERNAL_ERROR
    TRY_LATER = _Native.X509_OCSP_TRY_LATER
    SIG_REQUIRED = _Native.X509_OCSP_SIG_REQUIRED
    UNAUTHORIZED = _Native.X509_OCSP_UNAUTHORIZED


class X509OcspResponse(NamedTuple):
    """Parsed OCSP response. Only successful responses carry signed fields."""

    code: X509OcspResponseCode
    remaining: int
    signed_bytes: Optional[memoryview] = None
    signature: Optional[memoryview] = None
    signature_algorithm: Optional[DerAlgorithmIdentifier] = None
    responder: Optional[memoryview] = None
    responses: Optional[memoryview] = None
    certificates: Optional[memoryview] = None
    extensions: Optional[memoryview] = None
    produced_at: Optional[datetime] = None
    responder_by_key: Optional[bool] = None
    response_count: Optional[int] = None


class CrlScanLimits(NamedTuple):
    """Bound each object and the total source I/O and entry count for one CRL."""

    parsing: ParseLimits
    max_read_bytes: int
    """Total source byte allowance across all reads, including repeated reads."""
    max_reads: int
    """Maximum number of source callback invocations during preparation."""
    max_entries: int
    """Maximum number of revoked certificate entries to inspect."""


class CrlTarget(NamedTuple):
    """A certificate serial (INTEGER contents) and complete issuer Name DER."""

    serial: bytes
    """Complete INTEGER contents, including any sign octet."""
    issuer: bytes
    """Complete DER Name from the certificate's issuer field."""


class CrlMatch(NamedTuple):
    """Revocation reason and time, plus the optional date when the certificate became invalid."""

    reason: int
    revoked_at: datetime
    invalidity_date: Optional[datetime]


class PreparedCrlInfo(NamedTuple):
    """Copied CRL metadata and signed-data digest. Verify the signature before using matches."""

    issuer: bytes
    signature: bytes
    algorithm_oid: bytes
    parameters: Optional[bytes]
    digest: bytes
    extensions: Optional[bytes]
    this_update: datetime
    next_update: Optional[datetime]
    hash_algorithm: int
    extension_policy: Status


class PreparedCrl(_NativeSession):
    """Scan a stable CRL and retain selected entries. Use as a context manager."""

    _clear_operation = "x509_crl_prepare_clear"
    _callback_stream = True
    _protocol = "CRL preparation"

    def __init__(self, crypto: "_CryptoBase", targets: Any, limits: CrlScanLimits, encoded: Optional[bytes] = None, read_at: Optional[Callable[..., Any]] = None, length: int = 0) -> None:
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace CRL storage")
        if not isinstance(limits, CrlScanLimits):
            raise TypeError("expected CrlScanLimits")
        bounds, work = _parse_limits(limits.parsing)
        targets = _validation_inputs(targets, VALIDATION_MAX_PARTS)
        if not all(isinstance(t, CrlTarget) for t in targets):
            raise TypeError("expected CrlTarget records")
        fields = _validation_spans([value for t in targets for value in t])
        maximum = ffi.c_uint64(-1).value
        args = (fields, len(targets), bounds, *(_unsigned(v, maximum) for v in limits[1:]),
                ffi.byref(work))
        size = crypto._ops["x509_crl_prepare_size"]()
        alignment = crypto._ops["x509_crl_prepare_alignment"]()
        if not size or not alignment:
            raise NotImplementedError("CRL preparation unavailable")
        self._allocate(crypto._ops, size, alignment)
        try:
            if read_at is None:
                self._reader = None
                self._call("x509_crl_prepare_memory", _Span.borrow(encoded), *args)
            else:
                @_CrlReadAt
                @self._guard.capture(Status.IO)
                def read(_, offset, destination, count):
                    block = read_at(offset, count)
                    if type(block) is not bytes or len(block) != count:
                        return Status.IO
                    ffi.memmove(destination, block, count)
                    return Status.OK
                self._reader = read
                self._call("x509_crl_prepare_begin", read, None, _unsigned(length, maximum), *args)
            self.remaining = work.value
        except BaseException:
            self.close()
            raise

    def _release(self):
        self._reader = None
        super()._release()

    @staticmethod
    def _error(operation, status):
        if status == Status.IO:
            return OSError("CRL source read failed")
        if status == Status.INVALID:
            return ValueError("invalid CRL")
        return _native_error(status, operation)

    def step(self, entries: int, byte_count: int, work: int) -> bool:
        """Return True when finish can publish the record. Refill work per step."""
        with self._lock:
            self._require_available()
            if self._reader is None:
                raise RuntimeError("CRL has no active reader")
            maximum = ffi.c_size_t(-1).value
            budget = ffi.c_size_t(_unsigned(work, maximum))
            complete = ffi.c_uint32()
            self._call("x509_crl_prepare_step", self._reader, None, _unsigned(entries, maximum),
                       _unsigned(byte_count, maximum), ffi.byref(budget), ffi.byref(complete))
            self.remaining = budget.value
            return bool(complete.value)

    def finish(self) -> None:
        """Complete a source scan and release the reader."""
        with self._lock:
            self._call("x509_crl_prepare_finish")
            self._reader = None

    def info(self) -> PreparedCrlInfo:
        """Copy the retained fields so they survive closing this job."""
        with self._lock:
            row = (ffi.c_size_t * 27)()
            self._call("x509_crl_prepared_info", row, len(row))
            workspace = self._workspace
            fields: list = []
            for offset, length in zip(row[:12:2], row[1:12:2]):
                if offset == ffi.c_size_t(-1).value and not length:
                    fields.append(None)
                elif offset + length <= workspace.capacity:
                    fields.append(ffi.string_at(workspace.data + offset, length))
                else:
                    raise RuntimeError("invalid CRL field range")
            return PreparedCrlInfo(*fields, _utc(row[12:18]),  # type: ignore[call-arg]
                                   _utc(row[18:24]) if row[24] else None,
                                   row[25], Status(row[26]))

    def match_target(self, index: int) -> Optional[CrlMatch]:
        """Look up a supplied target. Check signature, scope and freshness separately."""
        row = (ffi.c_size_t * 15)()
        self._call("x509_crl_prepared_match", _unsigned(index, sys.maxsize), row, len(row))
        if not row[0]:
            return None
        return CrlMatch(row[1], _utc(row[3:9]),
                        _utc(row[9:15]) if row[2] else None)

    def verify_signature(self, spki: bytes, *, work: int = 2_000_000) -> bool:
        """Verify the retained signature under a DER SubjectPublicKeyInfo."""
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        return self._call("x509_crl_verify_prepared", _Span.borrow(spki), ffi.byref(budget),
                          allow_invalid=True)


class X509Crl(NamedTuple):
    """Borrowed CertificateList fields, UTC update times and remaining work."""

    encoded: memoryview
    tbs: memoryview
    """Exact signed TBSCertList bytes. Preserve the original encoding."""
    issuer: memoryview
    signature: memoryview
    revoked: Optional[memoryview]
    extensions: Optional[memoryview]
    signature_algorithm: DerAlgorithmIdentifier
    this_update: datetime
    next_update: Optional[datetime]
    """UTC date of the expected next issue or None if omitted."""
    version: int
    remaining: int

    @property
    def has_next_update(self) -> bool:
        """Return True when the issuer included a nextUpdate time in this CRL."""
        return self.next_update is not None


class X509DistributionName(NamedTuple):
    """The encoded point name, its contents and whether the name is issuer-relative."""

    encoded: Optional[memoryview]
    contents: Optional[memoryview]
    relative: bool


class X509CrlDistribution(NamedTuple):
    """Scope and reason flags of an issuing distribution point."""

    name: X509DistributionName
    reasons: int
    has_reasons: bool
    user_only: bool
    ca_only: bool
    indirect: bool
    attribute_only: bool


class X509CrlExtensions(NamedTuple):
    """Borrowed CRL extensions. Use Native.X509_CRL_EXT_* masks with present and critical."""

    number: Optional[memoryview]
    base_number: Optional[memoryview]
    distribution_encoded: Optional[memoryview]
    freshest: Optional[memoryview]
    issuer_alt: Optional[memoryview]
    unknown_critical_oid: Optional[memoryview]
    """Check for unsupported critical extensions before relying on the list."""
    authority: X509AuthorityKeyIdentifier
    distribution: X509CrlDistribution
    present: int
    critical: int
    remaining: int


class X509PolicyConstraints(NamedTuple):
    """An absent skip count is None. Zero applies immediately."""

    require_explicit_policy: Optional[int]
    inhibit_policy_mapping: Optional[int]


class X509NameConstraints(NamedTuple):
    """Optional GeneralSubtrees contents, borrowed from the extension."""

    permitted: Optional[memoryview]
    excluded: Optional[memoryview]


class X509PublicKey(NamedTuple):
    """Borrowed key material. Type and curve use Native.KEY_* and Native.EC_* identifiers."""

    algorithm: DerAlgorithmIdentifier
    key: memoryview
    modulus: Optional[memoryview]
    exponent: Optional[memoryview]
    curve_oid: Optional[memoryview]
    type: int
    curve: int
    bits: int

    @classmethod
    def _from_fields(cls, fields, metadata):
        algorithm = DerAlgorithmIdentifier(*islice(fields, 2))
        return cls(algorithm, *islice(fields, 4), *metadata)


class X509TrustAnchor(NamedTuple):
    """An RFC 5914 record with normalized path controls. Parsing leaves local trust unchanged."""

    name: Optional[memoryview]
    public_key: X509PublicKey
    names: X509NameConstraints
    key_id: Optional[memoryview]
    title: Optional[memoryview]
    title_language: Optional[memoryview]
    policy_set: Optional[memoryview]
    extensions: Optional[memoryview]
    certificate_extensions: Optional[memoryview]
    policy_flags: int
    usage: int
    replaced_controls: int
    path_len: Optional[int]
    x509_unusable: bool
    """A parsed key can lack the information required to anchor an X.509 path."""
    certificate_version: Optional[int]
    """X.509 version of the certificate this record came from, or None without one."""
    not_before: Optional[datetime]
    """Start of that certificate's validity period (UTC), or None."""
    not_after: Optional[datetime]
    """End of that certificate's validity period (UTC), or None.

    Path validation compares the period and, for version 3, the CA constraint.
    Pass the certificate DER as the trust anchor so both checks apply.
    """
    certificate_serial: Optional[memoryview]
    """INTEGER contents of that certificate's serialNumber, or None."""

    @classmethod
    def _from_layout(cls, encoded, row):
        version = row[39] or None
        period = tuple(_utc(row[at:at + 6]) if version else None
                       for at in (40, 46))
        fields = _borrowed_fields(encoded, row[:30])
        name = next(fields)
        key = X509PublicKey._from_fields(fields, row[30:33])
        names = X509NameConstraints(*islice(fields, 2))
        return cls(name, key, names, *fields, *row[33:36], row[36] if row[37] else None, bool(row[38]),
                   version, *period, *_borrowed_fields(encoded, row[52:54]))


class X509NameAttribute(NamedTuple):
    """One AttributeTypeAndValue, with the complete DER value and OID contents."""

    encoded: memoryview
    oid: memoryview
    value: memoryview


class X509Extension(NamedTuple):
    """The value is the contents of extnValue, ready for the selected extension decoder."""

    oid: memoryview
    value: memoryview
    critical: bool


class X509Policy(NamedTuple):
    """The qualifiers, when present, include the SEQUENCE header."""

    oid: memoryview
    qualifiers: Optional[memoryview]


class X509PolicyQualifier(NamedTuple):
    """The qualifier value includes its DER tag and length."""

    oid: memoryview
    value: memoryview


class X509PolicyMapping(NamedTuple):
    """Borrowed policy OID contents, in issuer and subject order."""

    issuer_policy: memoryview
    subject_policy: memoryview


class X509GeneralNameType(IntEnum):
    """GeneralName choice. Interpret the encoded value according to its tag."""

    OTHER_NAME = _Host.X509_NAME_OTHER_NAME
    RFC822_NAME = _Host.X509_NAME_RFC822_NAME
    DNS_NAME = _Host.X509_NAME_DNS_NAME
    X400_ADDRESS = _Host.X509_NAME_X400_ADDRESS
    DIRECTORY_NAME = _Host.X509_NAME_DIRECTORY_NAME
    EDI_PARTY_NAME = _Host.X509_NAME_EDI_PARTY_NAME
    URI = _Host.X509_NAME_URI
    IP_ADDRESS = _Host.X509_NAME_IP_ADDRESS
    REGISTERED_ID = _Host.X509_NAME_REGISTERED_ID


class X509GeneralName(NamedTuple):
    """One GeneralName with its ASN.1 choice number, such as 2 for a DNS name."""

    encoded: memoryview
    value: memoryview
    type: X509GeneralNameType


class X509GeneralSubtree(NamedTuple):
    """A subtree base and its distances. An absent maximum is None."""

    base: X509GeneralName
    minimum: int
    maximum: Optional[int]


class _X509Match(IntEnum):
    EQUAL = _Host.X509_MATCH_EQUAL
    WITHIN = _Host.X509_MATCH_WITHIN
    GENERAL_WITHIN = _Host.X509_MATCH_GENERAL_WITHIN
    CONSTRAINTS = _Host.X509_MATCH_CONSTRAINTS
    CERTIFICATE = _Host.X509_MATCH_CERTIFICATE


def _read_decision(status, result, operation):
    _check_encoding(status, operation)
    if result.value not in (0, 1):
        raise RuntimeError(f"invalid native {operation} result")
    return bool(result.value)


class _X509List(IntEnum):
    RDNS = _Host.X509_LIST_RDNS
    ATTRIBUTES = _Host.X509_LIST_ATTRIBUTES
    EXTENSIONS = _Host.X509_LIST_EXTENSIONS
    POLICIES = _Host.X509_LIST_POLICIES
    QUALIFIERS = _Host.X509_LIST_QUALIFIERS
    MAPPINGS = _Host.X509_LIST_MAPPINGS
    GENERAL_NAMES = _Host.X509_LIST_GENERAL_NAMES
    GENERAL_NAMES_CONTENTS = _Host.X509_LIST_GENERAL_NAMES_CONTENTS
    SUBTREES = _Host.X509_LIST_SUBTREES
    KEY_PURPOSES = _Host.X509_LIST_KEY_PURPOSES


def _x509_item(kind, encoded, row):
    fields = _borrowed_fields(encoded, row)
    if kind == _X509List.RDNS:
        return next(fields)
    if kind == _X509List.ATTRIBUTES:
        return X509NameAttribute(*islice(fields, 3))
    first, second = islice(fields, 2)
    if kind == _X509List.EXTENSIONS:
        return X509Extension(first, second, bool(row[4]))
    if kind == _X509List.POLICIES:
        return X509Policy(first, second)
    if kind == _X509List.QUALIFIERS:
        return X509PolicyQualifier(first, second)
    if kind == _X509List.MAPPINGS:
        return X509PolicyMapping(first, second)
    name = X509GeneralName(first, second, X509GeneralNameType(row[4]))
    if kind == _X509List.SUBTREES:
        return X509GeneralSubtree(name, row[5], row[7] if row[6] else None)
    return name


def _bounded_layout(operation, encoded, limits, entries, label):
    bounds, _ = _parse_limits(limits)
    row = (ffi.c_size_t * entries)()
    _check_encoding(operation(_Span.borrow(encoded), bounds, row, len(row)), label)
    return row


def _extension_layout(operation, encoded, limits, entries):
    return _bounded_layout(operation, encoded, limits, entries, "X.509 extension")


def _revocation_layout(operation, encoded, limits, entries, *options):
    bounds, work = _parse_limits(limits)
    row = (ffi.c_size_t * entries)()
    _check_encoding(operation(_Span.borrow(encoded), bounds, *options, ffi.byref(work), row, len(row)),
                    "X.509 revocation evidence")
    return row, work.value


@_strict_enums
class _X509Methods(_CryptoBase):
    """Crypto methods for x.509 certificate, CRL and name parsing."""

    def prepare_crl(self, encoded: bytes, targets: Sequence[CrlTarget],
                    limits: CrlScanLimits) -> PreparedCrl:
        """Prepare one DER CertificateList from memory in a single call."""
        return PreparedCrl(self, targets, limits, encoded=encoded)

    def begin_crl(self, read_at: Callable[[int, int], bytes], length: int,
                  targets: Sequence[CrlTarget], limits: CrlScanLimits) -> PreparedCrl:
        """Read exactly count bytes at each requested offset from a stable source."""
        if not callable(read_at):
            raise TypeError("expected a CRL read callback")
        return PreparedCrl(self, targets, limits, read_at=read_at, length=length)

    def x509_crl(self, encoded: Union[bytes, memoryview], limits: ParseLimits) -> X509Crl:
        """Read a DER CertificateList. Check issuer trust, signature and freshness separately."""
        row, remaining = _revocation_layout(self._ops["x509_crl_read"], encoded, limits,
                                            _Host.X509_CRL_ENTRIES)
        algorithm = DerAlgorithmIdentifier(*_borrowed_fields(encoded, row[10:14]))
        this_update = _utc(row[14:20])
        next_update = _utc(row[20:26]) if row[27] else None
        return X509Crl(memoryview(encoded), *_borrowed_fields(encoded, row[:10]), algorithm,  # type: ignore[call-arg]
                       this_update, next_update, row[26], remaining)

    def x509_crl_extensions(self, encoded: Optional[Union[bytes, memoryview]],
                            limits: ParseLimits) -> X509CrlExtensions:
        """Read the complete extensions sequence or None. Inspect unknown_critical_oid before use."""
        data = b"" if encoded is None else encoded
        row, remaining = _revocation_layout(self._ops["x509_crl_extensions_read"], data, limits,
                                            _Host.X509_CRL_EXTENSIONS_ENTRIES)
        authority = X509AuthorityKeyIdentifier._from_layout(data, row[12:18] + row[24:26])
        name = X509DistributionName(*_borrowed_fields(data, row[18:22]), bool(row[26]))  # type: ignore[call-arg]
        distribution = X509CrlDistribution(name, row[27], *map(bool, row[28:33]))
        return X509CrlExtensions(*_borrowed_fields(data, row[:12]), authority, distribution,  # type: ignore[call-arg]
                                 row[22], row[23], remaining)

    def x509_basic_constraints(self, encoded: Union[bytes, memoryview],
                               limits: ParseLimits) -> X509BasicConstraints:
        """Read the CA flag and optional path length from a DER BasicConstraints value."""
        ca, present, length = _extension_layout(self._ops["x509_basic_constraints_read"],
                                                encoded, limits, _Host.X509_BASIC_ENTRIES)
        return X509BasicConstraints(bool(ca), length if present else None)

    def x509_key_usage(self, encoded: Union[bytes, memoryview],
                       limits: ParseLimits) -> CertificateKeyUsage:
        """Decode the DER KeyUsage BIT STRING into flags suitable for key_usage."""
        mask, = _extension_layout(self._ops["x509_key_usage_read"], encoded, limits,
                                  _Host.X509_USAGE_ENTRIES)
        return CertificateKeyUsage(mask)

    def x509_subject_key_identifier(self, encoded: Union[bytes, memoryview],
                                   limits: ParseLimits) -> memoryview:
        """Borrow the identifier from the SubjectKeyIdentifier OCTET STRING."""
        row = _extension_layout(self._ops["x509_subject_key_identifier_read"], encoded,
                                limits, _Host.X509_SKI_ENTRIES)
        identifier, = _borrowed_fields(encoded, row)
        if identifier is None:
            raise RuntimeError("missing native subject key identifier")
        return identifier

    def x509_authority_key_identifier(self, encoded: Union[bytes, memoryview],
                                     limits: ParseLimits) -> X509AuthorityKeyIdentifier:
        """Read AuthorityKeyIdentifier. An absent identifier is None, distinct from empty."""
        row = _extension_layout(self._ops["x509_authority_key_identifier_read"], encoded,
                                limits, _Host.X509_AKI_ENTRIES)
        return X509AuthorityKeyIdentifier._from_layout(encoded, row)

    def x509_policy_constraints(self, encoded: Union[bytes, memoryview],
                                limits: ParseLimits) -> X509PolicyConstraints:
        """Read optional skip counts from a DER PolicyConstraints value."""
        row = _extension_layout(self._ops["x509_policy_constraints_read"], encoded,
                                limits, _Host.X509_POLICY_ENTRIES)
        return X509PolicyConstraints(row[1] if row[0] else None, row[3] if row[2] else None)

    def x509_name_constraints(self, encoded: Union[bytes, memoryview],
                              limits: ParseLimits) -> X509NameConstraints:
        """Borrow the encoded subtree lists. Path validation applies the constraints."""
        row = _extension_layout(self._ops["x509_name_constraints_read"], encoded,
                                limits, _Host.X509_NAMES_ENTRIES)
        return X509NameConstraints(*_borrowed_fields(encoded, row))

    def _x509_list_layout(self, encoded, limits, maximum, kind=_X509List.KEY_PURPOSES):
        bounds, _ = _parse_limits(limits)
        span = _Span.borrow(encoded)
        eku = kind == _X509List.KEY_PURPOSES
        width = 2 if eku else _Host.X509_ROW_ENTRIES
        slots = self._ops["x509_list_capacity"](kind, span.length, bounds)
        if maximum is not None:
            slots = min(slots, _unsigned(maximum, ffi.c_size_t(-1).value))
        workspace = None
        if eku or kind == _X509List.POLICIES:
            scratch = (_Span * slots)()
            workspace = ffi.byref(_Workspace(ffi.addressof(scratch), ffi.sizeof(scratch)))
        layout = (ffi.c_size_t * (1 + slots * width))()
        status = self._ops["x509_list_read"](kind, span if span.length else _Span(), bounds,
                                            workspace, layout, len(layout))
        _check_encoding(status, "X.509 list")
        if layout[0] > slots or (eku and not layout[0]):
            raise RuntimeError("invalid native X.509 list count")
        return layout

    def x509_extended_key_usage(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                                *, max_purposes: Optional[int] = None) -> tuple[memoryview, ...]:
        """Borrow each purpose OID's contents in order, including unknown OIDs.

        max_purposes optionally caps temporary storage. Exceeding it raises OverflowError.
        """
        row = self._x509_list_layout(encoded, limits, max_purposes)
        return tuple(islice(_borrowed_fields(encoded, row, 1), row[0]))

    def _x509_list(self, kind, encoded, limits, max_items):
        rows = self._x509_list_layout(encoded, limits, max_items, kind)
        width = _Host.X509_ROW_ENTRIES
        return tuple(_x509_item(kind, encoded, rows[i:i + width])
                     for i in range(1, 1 + rows[0] * width, width))

    def x509_rdns(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                  *, max_items: Optional[int] = None) -> tuple[memoryview, ...]:
        """Read a full DER Name. Each returned view holds the contents of one RDN SET."""
        return self._x509_list(_X509List.RDNS, encoded, limits, max_items)

    def x509_rdn_attributes(self, contents: Union[bytes, memoryview], limits: ParseLimits,
                            *, max_items: Optional[int] = None) -> tuple[X509NameAttribute, ...]:
        """Read the SET contents of one relative distinguished name in encoded order."""
        return self._x509_list(_X509List.ATTRIBUTES, contents, limits, max_items)

    def x509_extensions(self, encoded: Optional[Union[bytes, memoryview]], limits: ParseLimits,
                        *, max_items: Optional[int] = None) -> tuple[X509Extension, ...]:
        """Read a complete Extensions SEQUENCE. None or empty input represents absence."""
        return self._x509_list(_X509List.EXTENSIONS, b"" if encoded is None else encoded,
                               limits, max_items)

    def x509_policies(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                      *, max_items: Optional[int] = None) -> tuple[X509Policy, ...]:
        """Read CertificatePolicies. A repeated policy identifier rejects the entire list."""
        return self._x509_list(_X509List.POLICIES, encoded, limits, max_items)

    def x509_policy_qualifiers(self, encoded: Optional[Union[bytes, memoryview]], limits: ParseLimits,
                               *, max_items: Optional[int] = None) -> tuple[X509PolicyQualifier, ...]:
        """Read a policy's qualifier SEQUENCE. None or empty input represents absence."""
        return self._x509_list(_X509List.QUALIFIERS, b"" if encoded is None else encoded,
                               limits, max_items)

    def x509_policy_mappings(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                             *, max_items: Optional[int] = None) -> tuple[X509PolicyMapping, ...]:
        """Read a PolicyMappings SEQUENCE. A mapping to or from anyPolicy is invalid."""
        return self._x509_list(_X509List.MAPPINGS, encoded, limits, max_items)

    def x509_general_names(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                           *, max_items: Optional[int] = None) -> tuple[X509GeneralName, ...]:
        """Read the complete nonempty GeneralNames SEQUENCE of an alternative name extension."""
        return self._x509_list(_X509List.GENERAL_NAMES, encoded, limits, max_items)

    def x509_general_names_contents(self, contents: Union[bytes, memoryview], limits: ParseLimits,
                                    *, max_items: Optional[int] = None) -> tuple[X509GeneralName, ...]:
        """Read GeneralNames without a SEQUENCE header, as in an authority key identifier."""
        return self._x509_list(_X509List.GENERAL_NAMES_CONTENTS, contents, limits, max_items)

    def x509_general_subtrees(self, contents: Union[bytes, memoryview], limits: ParseLimits,
                              *, max_items: Optional[int] = None) -> tuple[X509GeneralSubtree, ...]:
        """Read permitted or excluded contents from a name constraints extension."""
        return self._x509_list(_X509List.SUBTREES, contents, limits, max_items)

    def _x509_match(self, kind, subject, rule, limits, scalar_capacity, attribute_capacity):
        bounds, work = _parse_limits(limits)
        left, right = _Span.borrow(subject), _Span.borrow(rule)
        # Two Unicode scalar buffers followed by one flag byte per attribute.
        # Account for the extra alignment bytes allocated by _aligned_workspace.
        scalars = _unsigned(scalar_capacity, (sys.maxsize - 3) // 8)
        attributes = _unsigned(attribute_capacity, sys.maxsize - 3 - scalars * 8)
        storage, workspace = _aligned_workspace(scalars * 8 + attributes, 4)
        matched = ffi.c_uint32()
        status = self._ops["x509_name_match"](
            kind, left, right, bounds, ffi.byref(work), ffi.byref(workspace), scalars,
            ffi.byref(matched))
        return _read_decision(status, matched, "X.509")

    def x509_name_equal(
        self, left: Union[bytes, memoryview], right: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Compare two full DER Names using X.509 name matching rules."""
        return self._x509_match(_X509Match.EQUAL, left, right, limits,
                                scalar_capacity, attribute_capacity)

    def x509_name_within(
        self, name: Union[bytes, memoryview], subtree: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Check whether the directory Name starts with the subtree's RDN sequence."""
        return self._x509_match(_X509Match.WITHIN, name, subtree, limits,
                                scalar_capacity, attribute_capacity)

    def x509_general_name_within(
        self, name: Union[bytes, memoryview], subtree: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Check a tagged GeneralName against one complete GeneralSubtree sequence.

        Matching follows TC_X509_general_name_within. A malformed name or
        constraint raises ValueError, such as a dNSName constraint with a leading
        period (RFC 5280 section 4.2.1.10).
        """
        return self._x509_match(_X509Match.GENERAL_WITHIN, name, subtree, limits,
                                scalar_capacity, attribute_capacity)

    def x509_name_permitted(
        self, name: Union[bytes, memoryview], constraints: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Apply a NameConstraints sequence to a single encoded GeneralName."""
        return self._x509_match(_X509Match.CONSTRAINTS, name, constraints, limits,
                                scalar_capacity, attribute_capacity)

    def x509_certificate_names_permitted(
        self, certificate: Union[bytes, memoryview], constraints: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Apply a NameConstraints sequence to a DER certificate's names."""
        return self._x509_match(_X509Match.CERTIFICATE, certificate, constraints, limits,
                                scalar_capacity, attribute_capacity)

    def x509_time_compare(self, left: datetime, right: datetime) -> int:
        """Compare aware whole-second times in UTC. Return -1, 0 or 1."""
        order = ffi.c_int32()
        status = self._ops["x509_time_compare"](
            _utc_time(left), _utc_time(right), _Host.X509_TIME_FIELDS, ffi.byref(order))
        _check_encoding(status, "X.509 time")
        return order.value

    def x509_time_to_unix(self, at: datetime) -> int:
        """Convert an aware whole-second time to signed seconds since the Unix epoch."""
        seconds = ffi.c_int64()
        fields = _utc_time(at)
        status = self._ops["x509_time_to_unix"](fields, len(fields), ffi.byref(seconds))
        _check_encoding(status, "X.509 time")
        return seconds.value

    def x509_valid_at(self, certificate: Union[bytes, memoryview], at: datetime,
                      limits: ParseLimits) -> bool:
        """Check only the inclusive validity interval at an aware whole-second time."""
        bounds, work = _parse_limits(limits)
        fields = _utc_time(at)
        valid = ffi.c_uint32()
        status = self._ops["x509_valid_at"](
            _Span.borrow(certificate), fields, len(fields), bounds, ffi.byref(work), ffi.byref(valid))
        return _read_decision(status, valid, "X.509")

    def x509_subject_public_key(self, encoded: bytes) -> X509PublicKey:
        """Decode DER SubjectPublicKeyInfo. The returned fields borrow encoded."""
        row = (ffi.c_size_t * 15)()
        status = self._ops["x509_subject_public_key"](_Span.borrow(encoded), row, len(row))
        _check_encoding(status, "X.509 SubjectPublicKeyInfo")
        return X509PublicKey._from_fields(_borrowed_fields(encoded, row[:12]), row[12:])

    def x509_verify_message(self, parts: Sequence[bytes], algorithm: bytes, signature: bytes,
                            spki: bytes, *, work: int = 2_000_000) -> bool:
        """Verify up to 128 ordered segments with DER AlgorithmIdentifier and SubjectPublicKeyInfo."""
        segments = _ordered_parts(parts, VALIDATION_MAX_PARTS)
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        status = self._ops["x509_verify_message"](
            segments, len(segments), _Span.borrow(algorithm), _Span.borrow(signature),
            _Span.borrow(spki), ffi.byref(budget))
        return _verified(status, "X.509 message signature")

    def x509_verify_digest(self, digest: bytes, algorithm: bytes, signature: bytes,
                           spki: bytes, *, work: int = 2_000_000) -> bool:
        """Check a precomputed digest with DER AlgorithmIdentifier and SubjectPublicKeyInfo."""
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        status = self._ops["x509_verify_digest"](
            _Span.borrow(digest), _Span.borrow(algorithm), _Span.borrow(signature),
            _Span.borrow(spki), ffi.byref(budget))
        return _verified(status, "X.509 digest signature")

    def x509_check_issuer(self, certificate: bytes, issuer_name: bytes, spki: bytes,
                          limits: ParseLimits) -> bool:
        """Compare the DER issuer Name and verify the signature with a DER SubjectPublicKeyInfo."""
        bounds, work = _parse_limits(limits)
        status = self._ops["x509_issuer_check"](
            _Span.borrow(certificate), _Span.borrow(issuer_name), _Span.borrow(spki),
            bounds, ffi.byref(work))
        return _verified(status, "X.509 issuer link")

    def x509_verify_signature(self, certificate: bytes, issuer: bytes, limits: ParseLimits) -> bool:
        """Verify a DER certificate signature with the issuer certificate's public key.

        Malformed certificates and rejected signatures return False. Check trust,
        validity, usage and revocation separately with validate_certificate.
        """
        bounds, work = _parse_limits(limits)
        status = self._ops["x509_verify_signature"](
            _Span.borrow(certificate), _Span.borrow(issuer), bounds, ffi.byref(work))
        return _verified(status, "X.509 signature")
