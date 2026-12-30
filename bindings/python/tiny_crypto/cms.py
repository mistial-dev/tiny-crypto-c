# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""CMS SignedData readers."""
import ctypes as ffi
from datetime import datetime
from enum import IntEnum
from typing import NamedTuple, Optional

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import _strict_enums, _Span, _output_bytes, _temporary_output, _unsigned
from ._abi import _CMS_MAX_DIGEST, _CMS_SIGNED_DATA_ENTRIES, _CMS_SIGNER_ENTRIES
from ._core import (
    Digest, ParseLimits, _CryptoBase, _borrowed_fields, _check_encoding, _digest_id, _parse_limits,
    _span, _utc,
)
from .der import DerAlgorithmIdentifier
from .tlv import TlvProfile


class CmsSignedData(NamedTuple):
    """Borrowed CMS encodings. Content is the complete OCTET STRING, or None when detached."""

    version: int
    digest_algorithms: memoryview
    content_type: memoryview
    """Object identifier contents, excluding the ASN.1 tag and length."""
    content: Optional[memoryview]
    """Complete OCTET STRING or None when content must be supplied separately."""
    certificates: Optional[memoryview]
    revocations: Optional[memoryview]
    signers: memoryview


class CmsSignerInfo(NamedTuple):
    """Borrowed SignerInfo fields. The signature and key identifier retain their tags."""

    version: int
    serial_negative: bool
    encoded: memoryview
    issuer: Optional[memoryview]
    serial: Optional[memoryview]
    subject_key_id: Optional[memoryview]
    digest_algorithm: DerAlgorithmIdentifier
    signature_algorithm: DerAlgorithmIdentifier
    signed_attributes: Optional[memoryview]
    unsigned_attributes: Optional[memoryview]
    signature: memoryview
    """Encoded OCTET STRING, including its tag and length."""


class CmsAttributeEncoding(IntEnum):
    """BER accepts unsorted members and preserves their definite lengths."""

    DER = 0
    BER_DEFINITE_ORDER = 1


class CmsInput(IntEnum):
    """Supply original content, a complete encoded OCTET STRING or a precomputed digest."""

    RAW = _Host.CMS_INPUT_RAW
    """Original content bytes, such as a detached payload."""
    OCTETS = _Host.CMS_INPUT_OCTETS
    """Complete encoded OCTET STRING, including the tag and length."""
    DIGEST = _Host.CMS_INPUT_DIGEST
    """Precomputed digest of the content bytes."""


class CmsPath(NamedTuple):
    """Verified signer path before revocation checks, with the leaf last."""

    certificates: tuple[bytes, ...]
    anchor_index: int
    remaining: int


class CmsAttributeOids(IntEnum):
    """Select which attribute OIDs to recognize when processing signed CMS attributes."""

    CMS = 0
    PIV = 1
    PIV_TWIC = 2


class CmsOtherAttributes(IntEnum):
    """Reject additional attributes, skip a listed subset or skip all unhandled attributes.

    The listed attributes are cmsAlgorithmProtection, signingCertificate and
    signingCertificateV2. Signature verification compares them.
    """

    SKIP_LISTED = 0
    REJECT = 1
    SKIP_ALL = 2


class CmsSignedAttributes(NamedTuple):
    """Borrowed fields. The signature covers both parts of signature_input in order.

    Signing time is a signer assertion expressed in UTC.
    """

    content_type: memoryview
    message_digest: memoryview
    signature_input: tuple[bytes, memoryview]
    """Hash both fragments in order to preserve the bytes covered by the signature."""
    signing_time: Optional[datetime] = None
    """Time claimed by the signer, independent of the validation clock."""
    smime_capabilities: Optional[memoryview] = None
    signer_name: Optional[memoryview] = None
    fascn_oid: Optional[memoryview] = None
    fascn_octets: Optional[memoryview] = None
    entry_uuid_octets: Optional[memoryview] = None
    signing_certificate: Optional[memoryview] = None
    """SigningCertificate value (RFC 2634). Verification compares it."""
    signing_certificate_v2: Optional[memoryview] = None
    """SigningCertificateV2 value (RFC 5035). Verification compares it."""
    algorithm_protection: Optional[memoryview] = None
    """CMSAlgorithmProtection value (RFC 6211). Verification compares it."""


def _cms_signing_certificate_rule(allow_unchecked):
    if not isinstance(allow_unchecked, bool):
        raise TypeError("expected a boolean signing-certificate opt-out")
    return (_Host.CMS_SIGNING_CERTIFICATE_UNCHECKED if allow_unchecked
            else _Host.CMS_SIGNING_CERTIFICATE_CHECK)


def _cms_status(status):
    _check_encoding(status, "CMS")


def _cms_read(operation, encoded, limits, profile, entries, *, max_signers=None):
    if not isinstance(profile, TlvProfile):
        raise TypeError("expected a TlvProfile")
    bounds, work = _parse_limits(limits)
    data, length = _span(encoded)
    tail = ()
    if max_signers is not None:
        # Each member needs at least a tag and a length. Respect the caller's
        # byte and element limits before reserving storage for the SET.
        slots = min(max_signers, bounds.max_elements, length // 2)
        entries = slots * entries if length <= bounds.max_input else 0
        count = ffi.c_size_t()
        tail = (ffi.byref(count),)
    layout = (ffi.c_size_t * entries)()
    _cms_status(operation(data, length, profile, bounds, ffi.byref(work), layout, entries, *tail))
    if max_signers is not None:
        return layout, count.value
    return layout


class PivCmsKind(IntEnum):
    """Signed object profile that determines the required CMS attributes and identifiers."""

    CHUID = _Native.PIV_CMS_CHUID
    BIOMETRIC = _Native.PIV_CMS_BIOMETRIC
    BIOMETRIC_FIPS201_1 = _Native.PIV_CMS_BIOMETRIC_FIPS201_1
    SECURITY = _Native.PIV_CMS_SECURITY


class PivCms(NamedTuple):
    """Borrowed CMS fields. Verify the signature and signer trust separately."""

    envelope: CmsSignedData
    signer: CmsSignerInfo
    attributes: CmsSignedAttributes
    certificate: Optional[memoryview]
    identifiers_match: Optional[bool]


def _cms_attributes(encoded, row):
    signing_time = _utc(row[1:7]) if row[0] else None
    content_type, message_digest, suffix, *optional = _borrowed_fields(encoded, row, 8)
    return CmsSignedAttributes(content_type, message_digest, (bytes((row[7],)), suffix),
                               signing_time, *optional)


def _cms_signer(encoded, row):
    fields = tuple(_borrowed_fields(encoded, row, 2))
    return CmsSignerInfo(row[0], bool(row[1]), *fields[:4], DerAlgorithmIdentifier(*fields[4:6]),
                         DerAlgorithmIdentifier(*fields[6:8]), *fields[8:])


@_strict_enums
class _CmsMethods(_CryptoBase):
    """Crypto methods for cMS SignedData readers."""

    def cms_signed_data(self, encoded: bytes, limits: ParseLimits,
                        profile: TlvProfile = TlvProfile.DER) -> CmsSignedData:
        """Decode a CMS ContentInfo and borrow the original signed-data fields.

        Select BER only when the consuming profile allows it. A detached message
        has content set to None. Use validate_cms() with the required content type
        and trust records before accepting the message.
        """
        row = _cms_read(self._ops["cms_signed_data_read"], encoded, limits, profile,
                        _CMS_SIGNED_DATA_ENTRIES)
        return CmsSignedData(row[0], *_borrowed_fields(encoded, row, 2))

    def cms_signer_info(self, encoded: bytes, limits: ParseLimits,
                        profile: TlvProfile = TlvProfile.DER) -> CmsSignerInfo:
        """Parse one complete SignerInfo and borrow its original fields."""
        row = _cms_read(self._ops["cms_signer_info_read"], encoded, limits, profile,
                        _CMS_SIGNER_ENTRIES)
        return _cms_signer(encoded, row)

    def cms_signers(self, encoded: bytes, limits: ParseLimits, max_signers: int,
                    profile: TlvProfile = TlvProfile.DER) -> tuple[CmsSignerInfo, ...]:
        """Read an entire signerInfos SET in encoded order under a single work budget."""
        maximum = _unsigned(max_signers, ffi.c_size_t(-1).value)
        stride = _CMS_SIGNER_ENTRIES
        layout, count = _cms_read(self._ops["cms_signers_read"], encoded, limits, profile,
                                  stride, max_signers=maximum)
        return tuple(_cms_signer(encoded, layout[i:i + stride])
                     for i in range(0, count * stride, stride))

    def cms_digest_algorithms_check(self, algorithms: bytes, selected: DerAlgorithmIdentifier,
                                    limits: ParseLimits,
                                    profile: TlvProfile = TlvProfile.DER) -> Digest:
        """Check the signer's digest against the encoded digestAlgorithms SET.

        profile is the framing that read the SignedData with cms_signed_data.
        """
        return self._cms_digest_check("cms_digest_algorithms_check_envelope", (profile,),
                                      algorithms, selected, limits)

    def cms_digest_algorithm_set_check(self, algorithms: bytes, selected: DerAlgorithmIdentifier,
                                       limits: ParseLimits) -> Digest:
        """Check a digest identifier against a digestAlgorithms SET held on its own.

        The SET may use any framing the build reads, BER included. For a SET taken
        from cms_signed_data, call cms_digest_algorithms_check with its profile.
        """
        return self._cms_digest_check("cms_digest_algorithms_check", (), algorithms, selected,
                                      limits)

    def _cms_digest_check(self, operation, framing, algorithms, selected, limits):
        if not isinstance(selected, DerAlgorithmIdentifier):
            raise TypeError("expected a DerAlgorithmIdentifier")
        bounds, work = _parse_limits(limits)
        parameters = _Span() if selected.parameters is None else _Span.borrow(selected.parameters)
        algorithm = ffi.c_uint32()
        _cms_status(self._ops[operation](
            _Span.borrow(algorithms), *framing, _Span.borrow(selected.oid), parameters, bounds,
            ffi.byref(work), ffi.byref(algorithm)))
        return Digest(algorithm.value)

    def cms_signed_attributes(self, encoded: bytes, limits: ParseLimits, *,
                              encoding: CmsAttributeEncoding, oids: CmsAttributeOids,
                              other: CmsOtherAttributes) -> CmsSignedAttributes:
        """Read a complete [0] signedAttrs field under explicit encoding and OID policies."""
        for value, kind in ((encoding, CmsAttributeEncoding), (oids, CmsAttributeOids),
                            (other, CmsOtherAttributes)):
            if not isinstance(value, kind):
                raise TypeError(f"expected a {kind.__name__}")
        bounds, work = _parse_limits(limits)
        row = (ffi.c_size_t * _Host.CMS_ATTRIBUTE_ENTRIES)()
        _cms_status(self._ops["cms_signed_attributes_read"](
            _Span.borrow(encoded), encoding, oids, other, bounds, ffi.byref(work), row, len(row)))
        return _cms_attributes(encoded, row)

    def piv_cms(self, encoded: bytes, kind: PivCmsKind, limits: ParseLimits, *,
                identifiers: Optional[tuple[bytes, bytes]] = None,
                profile: TlvProfile = TlvProfile.DER,
                encoding: CmsAttributeEncoding = CmsAttributeEncoding.DER,
                oids: CmsAttributeOids = CmsAttributeOids.PIV,
                other: CmsOtherAttributes = CmsOtherAttributes.SKIP_LISTED) -> PivCms:
        """Parse one signed object. Supply a FASC-N and GUID to compare signed attributes."""
        for value, expected in ((kind, PivCmsKind), (profile, TlvProfile),
                                (encoding, CmsAttributeEncoding), (oids, CmsAttributeOids),
                                (other, CmsOtherAttributes)):
            if not isinstance(value, expected):
                raise TypeError(f"expected a {expected.__name__}")
        fascn, guid = (b"", b"") if identifiers is None else identifiers
        if identifiers is not None and (len(fascn) != 25 or len(guid) != 16):
            raise ValueError("expected a 25-byte FASC-N and 16-byte GUID")
        bounds, work = _parse_limits(limits)
        row = (ffi.c_size_t * _Host.PIV_CMS_ENTRIES)()
        _cms_status(self._ops["piv_cms_read"](
            _Span.borrow(encoded), kind, profile, encoding, oids, other, _Span.borrow(fascn),
            _Span.borrow(guid), bounds, ffi.byref(work), row, len(row)))
        end = _CMS_SIGNED_DATA_ENTRIES
        envelope = CmsSignedData(row[0], *_borrowed_fields(encoded, row[:end], 2))
        signer = _cms_signer(encoded, row[end:end + _CMS_SIGNER_ENTRIES])
        end += _CMS_SIGNER_ENTRIES
        attrs = _cms_attributes(signer.signed_attributes, row[end:end + _Host.CMS_ATTRIBUTE_ENTRIES])
        certificate, = _borrowed_fields(encoded, row[-3:-1])
        match = None if row[-1] == ffi.c_size_t(-1).value else bool(row[-1])
        return PivCms(envelope, signer, attrs, certificate, match)

    def cms_content_digest(self, encoded: bytes, algorithm: Digest, limits: ParseLimits) -> bytes:
        """Hash an encapsulated OCTET STRING's value. For detached content use digest()."""
        bounds, work = _parse_limits(limits)
        written = ffi.c_size_t()
        with _temporary_output(_CMS_MAX_DIGEST) as output:
            _cms_status(self._ops["cms_content_digest"](
                _Span.borrow(encoded), _digest_id(algorithm), bounds, ffi.byref(work),
                output, len(output), ffi.byref(written)))
            return _output_bytes(output, written.value)

    def cms_content_digest_check(self, attributes: CmsSignedAttributes, expected_type: bytes,
                                 algorithm: Digest, digest: bytes, work: int) -> bool:
        """Match the type OID contents and full digest. Verify the signature and trust separately."""
        if not isinstance(attributes, CmsSignedAttributes):
            raise TypeError("expected CmsSignedAttributes")
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        matched = ffi.c_uint32()
        _cms_status(self._ops["cms_content_digest_check"](
            _Span.borrow(attributes.content_type), _Span.borrow(attributes.message_digest),
            _Span.borrow(expected_type), _digest_id(algorithm), _Span.borrow(digest),
            ffi.byref(budget), ffi.byref(matched)))
        return bool(matched.value)
