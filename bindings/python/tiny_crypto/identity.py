# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""FASC-N, CHUID, LDS and TWIC identity objects."""
import ctypes as ffi
from collections.abc import Sequence
from enum import IntEnum
from typing import NamedTuple, Optional, Union

from ._session import _strict_enums, Status, _BytesLike, _Span, _buffer_view, _input, _temporary_output, _unsigned
from ._core import (
    Digest, ParseLimits, _CryptoBase, _borrowed_fields, _check, _check_encoding, _destination,
    _parse_limits, _span, _uint32,
)


FASCN_BYTES = 25


"""Encoded FASC-N length, including parity and check bits."""


TWIC_UUID_BYTES = 16


"""Storage required for a binary TWIC NEXGEN UUID."""


TWIC_TPK_BYTES = 16


"""Length in bytes of a decoded TWIC privacy key."""


_CHUID_LAYOUT_ENTRIES = 16


class TwicTpkEncoding(IntEnum):
    """Complete DFC101 object, hexadecimal ZTA field or unwrapped C0/C1/C2 fields."""

    CARD = 0
    BARCODE_HEX = 1
    CONTENTS = 2


class Fascn(NamedTuple):
    """Numeric fields in PACS order. Encoding restores the fixed decimal widths."""

    agency: int
    system: int
    credential: int
    series: int
    issue: int
    person: int
    category: int
    organization: int
    association: int

    def __repr__(self) -> str:
        return "Fascn(...)"


class ChuidProfile(IntEnum):
    """Select an explicit CHUID schema at the application boundary."""

    PIV = 0
    TWIC_SIGNED = 1
    TWIC_UNSIGNED = 2
    PIV_SP800_73_4 = 3


class Chuid(NamedTuple):
    """Unverified fields borrowed from the encoded bytes. None indicates absence."""

    fascn: memoryview
    card_uuid: memoryview
    cardholder_uuid: Optional[memoryview]
    expiration: memoryview
    signature: Optional[memoryview]
    authentication_key_map: Optional[memoryview]
    signed_content: tuple[memoryview, ...]


class PivSecurity(NamedTuple):
    """Borrowed mapping and CMS views, plus the group mask. Authenticate separately."""

    mapping: memoryview
    cms: memoryview
    groups: int


def _piv_wrapped(wrapped):
    if type(wrapped) is not bool:
        raise TypeError("wrapped must be a bool")
    return int(wrapped)


def _piv_input(encoded, wrapped):
    return (*_span(encoded), _piv_wrapped(wrapped))


def _security_check(status):
    _check_encoding(status, "Security Object")


def _ordered_parts(values, maximum):
    if not isinstance(values, Sequence) or isinstance(values, (bytes, bytearray, memoryview, str)):
        raise TypeError("expected an ordered sequence of byte buffers")
    count = len(values)
    if count > maximum:
        raise ValueError("too many components")
    return (_Span * count)(*(_Span.consume(values[i]) for i in range(count)))


_LDS_LAYOUT_ENTRIES = 10


LDS_MAX_PARTS = 128


"""Maximum number of segments for one logical data group digest check."""


class LdsSecurityObject(NamedTuple):
    """Unauthenticated LDS fields. The group mask uses bit n-1 for group n."""

    encoded: memoryview
    hashes: memoryview
    lds_version: Optional[memoryview]
    unicode_version: Optional[memoryview]
    algorithm: Digest
    groups: int
    version: int


def _lds_status(status):
    _check_encoding(status, "LDS")


@_strict_enums
class _IdentityMethods(_CryptoBase):
    """Crypto methods for fASC-N, CHUID, LDS and TWIC identity objects."""

    def lds_read(self, encoded: bytes, limits: ParseLimits, *, content: bool = False) -> LdsSecurityObject:
        """Read DER, or a complete CMS OCTET STRING with content=True."""
        data, length = _span(encoded)
        if type(content) is not bool:
            raise TypeError("content must be a bool")
        bounds, work = _parse_limits(limits)
        if length > limits.max_input:
            raise OverflowError("LDS input exceeds max_input")
        capacity = length if content and bytes.startswith(data, b"\x24") else 0
        joined = (ffi.c_uint8 * capacity)() if capacity else None
        layout = (ffi.c_size_t * _LDS_LAYOUT_ENTRIES)()
        _lds_status(self._ops["lds_read"](data, length, content, bounds, ffi.byref(work),
                                          joined, capacity, layout, len(layout)))
        copied, start, size, hashes, count, lds, unicode, algorithm, groups, version = layout
        der = memoryview(bytes(memoryview(joined)[:size])) if copied else memoryview(encoded)[start:start + size]  # type: ignore[arg-type]
        return LdsSecurityObject(der, der[hashes:hashes + count], der[lds:lds + 4] if version else None,
                                 der[unicode:unicode + 6] if version else None, Digest(algorithm),
                                 groups, version)

    def lds_hash(self, der: bytes, group: int, limits: ParseLimits) -> Optional[memoryview]:
        """Find the digest for a group in DER. None means absent."""
        bounds, work = _parse_limits(limits)
        field = (ffi.c_size_t * 2)()
        status = self._ops["lds_hash_find"](*_span(der), _uint32(group), bounds,
                                            ffi.byref(work), field, len(field))
        if status == Status.END:
            return None
        _lds_status(status)
        return memoryview(der)[field[0]:field[0] + field[1]]

    def lds_hash_check(self, der: bytes, group: int, parts: Sequence[bytes],
                       limits: ParseLimits) -> Optional[bool]:
        """Compare ordered data against a group digest. None means absent."""
        bounds, work = _parse_limits(limits)
        if isinstance(parts, Sequence) and len(parts) > min(LDS_MAX_PARTS, limits.max_elements):
            raise OverflowError("LDS component limit exceeded")
        spans = _ordered_parts(parts, LDS_MAX_PARTS)
        matched = ffi.c_uint32()
        status = self._ops["lds_hash_check"](*_span(der), _uint32(group), spans, len(spans),
                                             bounds, ffi.byref(work), ffi.byref(matched))
        if status == Status.END:
            return None
        _lds_status(status)
        return bool(matched.value)

    def _aamva_find(self, operation, data, code):
        offset, length = ffi.c_size_t(), ffi.c_size_t()
        status = self._ops[operation](_Span.borrow(data), _Span.borrow(code),
                                      ffi.byref(offset), ffi.byref(length))
        if status == Status.END:
            return None
        _check_encoding(status, "AAMVA")
        return next(_borrowed_fields(data, (offset.value, length.value)))

    def aamva_find_subfile(self, encoded: bytes, designator: bytes) -> Optional[memoryview]:
        """Borrow the full subfile for two uppercase ASCII letters, or None if absent."""
        return self._aamva_find("aamva_subfile_find", encoded, designator)

    def aamva_find_field(self, subfile: Union[bytes, memoryview],
                         identifier: bytes) -> Optional[memoryview]:
        """Borrow a field for three uppercase ASCII letters. Empty values have a zero-length view.

        Pass a complete subfile or its view from aamva_find_subfile. None means absent.
        """
        return self._aamva_find("aamva_field_find", subfile, identifier)

    def fascn_read(self, encoded: bytes) -> Fascn:
        """Decode a 25-byte FASC-N, checking delimiters, digits, parity and LRC."""
        fields = (ffi.c_uint64 * len(Fascn._fields))()
        status = self._ops["fascn_read"](*_input(encoded), fields, len(fields))
        if status == Status.INVALID:
            raise ValueError("invalid FASC-N")
        _check(status)
        return Fascn(*fields)

    def fascn_write(self, fields: Fascn) -> bytes:
        """Encode the nine numeric fields into a 25-byte FASC-N."""
        if type(fields) is not Fascn:
            raise TypeError("expected Fascn fields")
        values = (ffi.c_uint64 * len(fields))(*(_unsigned(v, (1 << 64) - 1) for v in fields))
        with _temporary_output(FASCN_BYTES) as result:
            status = self._ops["fascn_write"](values, len(values), result, len(result))
            if status == Status.ARGUMENT:
                raise ValueError("FASC-N field exceeds its decimal width")
            _check(status)
            return bytes(result)

    def twic_tpk_read_into(self, encoded: _BytesLike, encoding: TwicTpkEncoding,
                           output: bytearray) -> int:
        """Write a 16-byte TWIC privacy key. Failure preserves the destination.

        Keep the buffers separate and exclusive. Wipe the key and input after use.
        """
        if not isinstance(encoding, TwicTpkEncoding):
            raise TypeError("expected a TwicTpkEncoding")
        key = _destination(output, allow_empty=True)
        status = self._ops["twic_tpk_read"](_Span.consume(encoded), encoding, _buffer_view(key))
        _check_encoding(status, "TWIC privacy key")
        return TWIC_TPK_BYTES

    def _twic_object(self, operation, key, buffer, *args):
        storage = _destination(buffer, allow_empty=True)
        written = ffi.c_size_t()
        status = self._ops[operation](_Span.consume(key), _buffer_view(storage), *args, ffi.byref(written))
        _check(status, "TWIC object")
        return written.value

    def twic_object_encrypt_in_place(self, key: _BytesLike, buffer: bytearray,
                                     plaintext_length: int) -> int:
        """Encrypt the plaintext prefix and return the padded length.

        Allow 1 to 16 bytes for PKCS#7 padding. Keep the key separate from the buffer.
        """
        length = _unsigned(plaintext_length, ffi.c_size_t(-1).value)
        return self._twic_object("twic_object_encrypt", key, buffer, length)

    def twic_object_decrypt_in_place(self, key: _BytesLike, ciphertext: bytearray) -> int:
        """Decrypt exactly the supplied ciphertext and return the unpadded length.

        Bad padding or cipher failure wipes the buffer and raises RuntimeError.
        Authenticate the recovered object before using its contents.
        """
        return self._twic_object("twic_object_decrypt", key, ciphertext)

    def twic_uuid_read(self, encoded: Union[bytes, memoryview]) -> int:
        """Read the 14-digit agency, system and credential number from a NEXGEN UUID."""
        number = ffi.c_uint64()
        status = self._ops["twic_uuid_read"](_Span.borrow(encoded), ffi.byref(number))
        _check_encoding(status, "TWIC UUID")
        return number.value

    def twic_uuid_write(self, number: int) -> bytes:
        """Encode a number from 0 through 99,999,999,999,999 as a 16-byte NEXGEN UUID."""
        with _temporary_output(TWIC_UUID_BYTES) as output:
            status = self._ops["twic_uuid_write"](_unsigned(number, (1 << 64) - 1),
                                                   _buffer_view(output))
            _check_encoding(status, "TWIC UUID")
            return bytes(output)

    def twic_uuid_match(self, encoded: Union[bytes, memoryview],
                        fascn: Union[bytes, memoryview]) -> bool:
        """Compare the UUID with the agency, system and credential of an encoded FASC-N.

        Accepts borrowed CHUID and card certificate fields directly.
        A different number returns False. Malformed encodings raise ValueError.
        """
        matched = ffi.c_uint32()
        status = self._ops["twic_uuid_match"](_Span.borrow(encoded), _Span.borrow(fascn),
                                               ffi.byref(matched))
        _check_encoding(status, "TWIC UUID or FASC-N")
        if matched.value not in (0, 1):
            raise RuntimeError("invalid native TWIC UUID match result")
        return bool(matched.value)

    def chuid(self, encoded: bytes, profile: ChuidProfile, *, wrapped: bool = True) -> Chuid:
        """Borrow CHUID fields and signed spans. Set wrapped=False for the 53 contents."""
        if profile is ChuidProfile.TWIC_UNSIGNED:
            raise ValueError("the unsigned CHUID is a footgun operation: use tiny_crypto.footguns")
        return self._chuid(encoded, profile, wrapped)

    def _chuid(self, encoded, profile, wrapped):
        if not isinstance(profile, ChuidProfile):
            raise TypeError("expected a ChuidProfile")
        layout = (ffi.c_size_t * _CHUID_LAYOUT_ENTRIES)()
        status = self._ops["piv_chuid_read"](
            *_piv_input(encoded, wrapped), profile, layout, len(layout))
        _check_encoding(status, "CHUID")
        fields = tuple(_borrowed_fields(encoded, layout))
        return Chuid(*fields[:6], tuple(part for part in fields[6:] if part is not None))  # type: ignore[call-arg]

    def piv_security(self, encoded: bytes, *, wrapped: bool = True) -> PivSecurity:
        """Read a PIV or TWIC Security Object. Set wrapped=False for the 53 contents."""
        layout = (ffi.c_size_t * 5)()
        _security_check(self._ops["piv_security_read"](
            *_piv_input(encoded, wrapped), layout, len(layout)))
        start, length, cms, size, groups = layout
        view = memoryview(encoded)
        return PivSecurity(view[start:start + length], view[cms:cms + size], groups)

    def piv_security_group(self, encoded: bytes, container: int, *,
                           wrapped: bool = True) -> Optional[int]:
        """Return the group number for a container ID or None when absent."""
        group = ffi.c_uint32()
        status = self._ops["piv_security_group_find"](
            *_piv_input(encoded, wrapped), _unsigned(container, 65535), ffi.byref(group))
        if status == Status.END:
            return None
        _security_check(status)
        return group.value
