# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""BER, DER and card TLV readers and writers."""
import ctypes as ffi
from collections.abc import Callable, Iterator
from enum import IntEnum
from typing import NamedTuple, Optional, Union

from tiny_crypto_constants import Host as _Host
from ._session import (
    _strict_enums,
    Status, _CallbackGuard, _NativeSession, _Span, _input, _output_bytes, _temporary_output, _unsigned,
)
from ._abi import _TlvVisit
from ._core import (
    ParseLimits, _CryptoBase, _check, _check_encoding, _destination, _native_error, _parse_limits,
)


class TlvProfile(IntEnum):
    """Tag and length rules. Padding profiles add no padding when encoding."""

    DER = _Host.TLV_DER
    ISO7816 = _Host.TLV_ISO7816
    BER = _Host.TLV_BER
    ISO7816_PAD_ZERO = _Host.TLV_ISO7816_PAD_ZERO
    """Accept zero-byte padding when reading ISO 7816 data."""
    ISO7816_PAD_ZERO_FF = _Host.TLV_ISO7816_PAD_ZERO_FF
    """Accept 00 and FF padding when reading ISO 7816 data."""


class TlvTagClass(IntEnum):
    """Meaning of the tag's class bits. Interpret the tag number within this class."""

    UNIVERSAL = _Host.TLV_CLASS_UNIVERSAL
    APPLICATION = _Host.TLV_CLASS_APPLICATION
    CONTEXT_SPECIFIC = _Host.TLV_CLASS_CONTEXT_SPECIFIC
    PRIVATE = _Host.TLV_CLASS_PRIVATE


class TlvHeader(NamedTuple):
    """The tag borrows the input. Indefinite BER declares no value length."""

    tag: memoryview
    """Original tag octets, including any high-tag-number continuations."""
    number: int
    """Decoded numeric part of the tag, interpreted within tag_class."""
    tag_class: TlvTagClass
    constructed: bool
    indefinite: bool
    header_length: int
    """Length of the tag and length fields together, in bytes."""
    value_length: Optional[int]
    """Declared byte count or None for an indefinite BER length."""


class TlvElement(NamedTuple):
    """Views of one element. Only encoded includes the BER end marker."""

    header: TlvHeader
    encoded: memoryview
    """The complete element, including its tag, length and any end marker."""
    value: memoryview
    """Only the payload bytes, excluding any BER end-of-contents marker."""


class TlvEventKind(IntEnum):
    """BEGIN supplies the header, VALUE delivers a chunk, and CLOSE ends the element."""

    BEGIN = _Host.TLV_BEGIN
    VALUE = _Host.TLV_VALUE
    CLOSE = _Host.TLV_CLOSE


class TlvEvent(NamedTuple):
    """Offset in the whole message and zero-based depth. Only BEGIN has a header."""

    kind: TlvEventKind
    offset: int
    """Byte position in the entire input, including earlier chunks."""
    depth: int
    """Number of enclosing elements. Root elements have depth zero."""
    data: memoryview
    header: Optional[TlvHeader]
    """Available on BEGIN only."""


def _tlv_bounds(profile, limits):
    if not isinstance(profile, TlvProfile):
        raise TypeError("expected a TlvProfile")
    bounds, _ = _parse_limits(limits)
    return bounds


def _tlv_header(view, layout):
    tag, start, number, kind, constructed, indefinite, length, _ = layout
    if not 0 < tag < start <= len(view):
        raise RuntimeError("invalid TLV header bounds")
    return TlvHeader(view[:tag], number, TlvTagClass(kind), bool(constructed),
                     bool(indefinite), start, None if indefinite else length)


def _tlv_element(view, layout):
    header = _tlv_header(view, layout)
    start, length, end = header.header_length, layout[6], layout[7]
    if end != start + length + (2 if header.indefinite else 0) or end > len(view):
        raise RuntimeError("invalid TLV element bounds")
    return TlvElement(header, view[:end], view[start:start + length])


def _read_tlv(operation, profile, data, limits, *, header_only=False):
    bounds = _tlv_bounds(profile, limits)
    layout = (ffi.c_size_t * _Host.TLV_LAYOUT_ENTRIES)()
    _check_encoding(operation(profile, _Span.borrow(data), bounds, layout, len(layout)), "TLV")
    view = memoryview(data)
    return _tlv_header(view, layout) if header_only else _tlv_element(view, layout)


def _tlv_elements(operation, profile, data, limits, *, child):
    bounds = _tlv_bounds(profile, limits)
    span, view = _Span.borrow(data), memoryview(data)
    cursor = (ffi.c_size_t * _Host.TLV_CURSOR_ENTRIES)()
    while True:
        previous = cursor[0]
        status = operation(profile, span, bounds, child, cursor, len(cursor))
        if status == Status.END:
            return
        _check_encoding(status, "TLV")
        end = cursor[0]
        start = end - cursor[-1]
        if not previous <= start < end <= len(view):
            raise RuntimeError("invalid TLV cursor bounds")
        yield _tlv_element(view[start:end], cursor[2:])


def _visit_tlv(operation, args, visit, view=None):
    if visit is None:
        return operation(*args, _TlvVisit(), None)
    if not callable(visit):
        raise TypeError("expected a TLV visitor")
    guard = _CallbackGuard()

    @_TlvVisit
    @guard.capture(Status.SINK_ERROR)
    def deliver(_, kind, offset, depth, data, length, layout):
        # Stream headers can straddle chunks. Their native storage expires
        # when this callback returns. Whole-buffer walks borrow the input.
        if view is None:
            chunk = memoryview(ffi.string_at(data, length) if length else b"")
        elif offset + length <= len(view):
            chunk = view[offset:offset + length]
        else:
            raise RuntimeError("invalid TLV event bounds")
        header = _tlv_header(chunk, layout[:_Host.TLV_LAYOUT_ENTRIES]) if layout else None
        visit(TlvEvent(TlvEventKind(kind), offset, depth, chunk, header))
        return Status.OK

    status = operation(*args, deliver, None)
    guard.raise_pending()
    return status


class TlvStream(_NativeSession):
    """Validate TLV roots across chunks. Require finish before accepting events.

    Reentrant or concurrent calls during a visit raise RuntimeError.
    """

    _callback_stream = True
    _protocol = "TLV"

    def __init__(self, crypto: "_CryptoBase", profile: TlvProfile, limits: ParseLimits) -> None:
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace TLV stream storage")
        bounds = _tlv_bounds(profile, limits)
        size = crypto._ops["tlv_stream_size"]()
        if not size:
            raise NotImplementedError("TLV streams unavailable in this build")
        self._allocate(crypto._ops, size, 1)
        self._call("tlv_stream_init", profile, bounds)

    def _error(self, operation, status):
        if status == Status.INVALID:
            return ValueError("invalid or incomplete TLV encoding")
        return _native_error(status, operation)

    def feed(self, chunk: Union[bytes, memoryview],
             visit: Optional[Callable[[TlvEvent], None]] = None) -> bool:
        """Consume the chunk. Return True between objects or False inside one.

        Each event owns a copy of its bytes. Raise in the visitor to stop delivery.
        Discard all events if any feed or finish fails.
        """
        with self._lock:
            self._require_available()
            self._calling = True
            try:
                args = (ffi.byref(self._workspace), _Span.borrow(chunk))
                status = _visit_tlv(self._operations["tlv_stream_feed"], args, visit)
            finally:
                self._calling = False
            if status == Status.MORE:
                return False
            _check_encoding(status, "TLV")
            return True

    def finish(self) -> None:
        """End the message. An unfinished header, value or container raises ValueError."""
        self._call("tlv_stream_finish")

    def close(self) -> None:
        """Wipe the workspace. Call finish separately to check for truncation."""
        with self._lock:
            if self._workspace is not None:
                self._require_available()
                self._release()


def _tlv_count(operation, profile, tag, *args):
    if not isinstance(profile, TlvProfile):
        raise TypeError("expected a TlvProfile")
    count = ffi.c_size_t()
    status = operation(profile, *_input(tag), *args, ffi.byref(count))
    if status == Status.LIMIT:
        raise OverflowError("TLV exceeds a profile limit or the output capacity")
    if status == Status.INVALID:
        raise ValueError("expected a complete encoded TLV tag")
    _check(status)
    return count.value


@_strict_enums
class _TlvMethods(_CryptoBase):
    """Crypto methods for bER, DER and card TLV readers and writers."""

    def tlv_header_read(self, profile: TlvProfile, data: Union[bytes, memoryview],
                        limits: ParseLimits) -> TlvHeader:
        """Read the tag and declared length, even before the value arrives."""
        return _read_tlv(self._ops["tlv_header_read"], profile, data, limits, header_only=True)

    def tlv_read(self, profile: TlvProfile, data: Union[bytes, memoryview],
                 limits: ParseLimits) -> TlvElement:
        """Read the first definite element and leave its contents opaque."""
        return _read_tlv(self._ops["tlv_read"], profile, data, limits)

    def tlv_read_tree(self, profile: TlvProfile, data: Union[bytes, memoryview],
                      limits: ParseLimits) -> TlvElement:
        """Check nested framing up to 32 constructed levels, including indefinite BER."""
        return _read_tlv(self._ops["tlv_read_tree"], profile, data, limits)

    def tlv_reader(self, profile: TlvProfile, data: Union[bytes, memoryview],
                   limits: ParseLimits) -> Iterator[TlvElement]:
        """Iterate definite roots with one sibling count. Exhaust to check the full field."""
        return _tlv_elements(self._ops["tlv_next"], profile, data, limits, child=False)

    def tlv_children(self, profile: TlvProfile, parent: TlvElement,
                     limits: ParseLimits) -> Iterator[TlvElement]:
        """Iterate a definite template with a fresh sibling count. Reject inner padding."""
        if not isinstance(parent, TlvElement):
            raise TypeError("expected a TLV element")
        return _tlv_elements(self._ops["tlv_next"], profile, parent.encoded, limits, child=True)

    def tlv_walk(self, profile: TlvProfile, data: Union[bytes, memoryview],
                 limits: ParseLimits, visit: Optional[Callable[[TlvEvent], None]] = None) -> None:
        """Check all roots and descendants with one budget and up to 32 constructed levels.

        Optionally call visit(event) with views of the immutable input. Raise in the
        visitor to stop delivery. Discard earlier events if the walk fails.
        """
        args = (profile, _Span.borrow(data), _tlv_bounds(profile, limits))
        _check_encoding(_visit_tlv(self._ops["tlv_walk"], args, visit, memoryview(data)), "TLV")

    def tlv_stream(self, profile: TlvProfile, limits: ParseLimits) -> TlvStream:
        """Open a bounded incremental TLV parser. Use as a context manager."""
        return TlvStream(self, profile, limits)

    def tlv_encoded_size(self, profile: TlvProfile, tag: bytes, value_length: int) -> int:
        """Return the complete encoded length in bytes for an opaque value."""
        length = _unsigned(value_length, ffi.c_size_t(-1).value)
        return _tlv_count(self._ops["tlv_encoded_size"], profile, tag, length)

    def tlv_encode_into(self, profile: TlvProfile, tag: bytes, value: bytes,
                        output: bytearray) -> int:
        """Write one element and return its byte count. Errors leave output unchanged."""
        dest = _destination(output, allow_empty=True)
        return _tlv_count(self._ops["tlv_encode"], profile, tag, *_input(value), dest, len(dest))

    def tlv_encode(self, profile: TlvProfile, tag: bytes, value: bytes) -> bytes:
        """Return the encoded tag, shortest definite length and unmodified value."""
        data, length = _input(value)
        size = self.tlv_encoded_size(profile, tag, length)
        with _temporary_output(size) as dest:
            count = _tlv_count(self._ops["tlv_encode"], profile, tag, data, length, dest, size)
            return _output_bytes(dest, count)
