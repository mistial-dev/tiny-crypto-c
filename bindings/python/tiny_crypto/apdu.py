# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""APDU framing and bounded command channels."""
import ctypes as ffi
import sys
from collections.abc import Callable
from enum import IntEnum
from typing import NamedTuple, Union

from tiny_crypto_constants import Native as _Native
from ._session import _strict_enums, Command as ApduCommand, Status, _NativeSession, _Span, _buffer_view, _unsigned
from ._core import _CryptoBase, _check, _check_encoding, _destination, _native_error, _uint32


class ApduFormat(IntEnum):
    """Select short or extended command length fields supported by the card and transport."""

    SHORT = 0
    EXTENDED = 1


class ApduKind(IntEnum):
    """Select the command framing rules for standard or proprietary APDUs."""

    STANDARD = 0
    PROPRIETARY = 1


class ApduStatusClass(IntEnum):
    """Response category for deciding whether to finish, request more bytes or correct Le."""

    SUCCESS = 0
    MORE_DATA = 1
    WARNING = 2
    EXECUTION = 3
    WRONG_LE = 4
    CHECKING = 5
    PROPRIETARY = 6
    INVALID = 7


class ApduResponse(NamedTuple):
    """Response data view and integer status word (SW1 followed by SW2)."""

    data: memoryview
    status_word: int
    """Integer formed from SW1 in the high byte and SW2 in the low byte."""


def _apdu_args(command, ne, format, kind):
    if (type(command) is not ApduCommand or type(format) is not ApduFormat
            or type(kind) is not ApduKind):
        raise TypeError("expected ApduCommand, ApduFormat and ApduKind")
    return _Span.consume(command.data), _uint32(ne), format, kind


class ApduTransmission(NamedTuple):
    """Send command once and return up to capacity bytes including SW1 SW2."""
    command: bytes
    capacity: int
    """Maximum complete response length in bytes, including SW1 and SW2."""


class ApduChannel(_NativeSession):
    """Manage one command and its follow-up exchanges at a time.

    Pass the first transmission from begin() to the card. Supply the response
    including SW1 and SW2 to resume(). Repeat while it returns ApduTransmission.
    Call abort() on transport failure and use a with block to clear storage.
    """

    _protocol = "APDU"
    _clear_operation = "apdu_channel_clear"
    _callback_stream = True

    def __init__(self, crypto: "_CryptoBase", exchanges: int, format: ApduFormat, max_data: int, response_bytes: int) -> None:
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace APDU storage")
        if type(format) is not ApduFormat:
            raise TypeError("expected ApduFormat")
        self._format = format
        self._offered = 0  # Response capacity of the pending transmission.
        alignment = crypto._ops["apdu_channel_alignment"]()
        if not alignment:
            raise NotImplementedError("APDU channel unavailable in this build")
        size = crypto._ops["apdu_channel_size"](format, _unsigned(max_data, _Native.APDU_MAX_NC),
                                                _unsigned(response_bytes, sys.maxsize))
        if not size or size > sys.maxsize - alignment + 1:
            raise ValueError("invalid APDU channel capacity")
        self._allocate(crypto._ops, size, alignment)
        self._call("apdu_channel_init", format, _unsigned(exchanges, ffi.c_size_t(-1).value),
                   max_data, response_bytes)

    @staticmethod
    def _error(operation, status):
        if status == Status.INVALID:
            return ValueError("invalid APDU response")
        return _native_error(status, operation)

    @property
    def exchanges_left(self) -> int:
        """Return the remaining transmission budget, including any follow-up commands."""
        left = ffi.c_size_t()
        self._call("apdu_channel_exchanges_left", ffi.byref(left))
        return left.value

    def restrict(self, *, max_command_bytes: int = 0, max_response_bytes: int = 0,
                 plain_cla: bool = False) -> None:
        """Tighten card limits and select the GET RESPONSE class byte."""
        if type(plain_cla) is not bool:
            raise TypeError("expected bool")
        self._call("apdu_channel_restrict", _unsigned(max_command_bytes, sys.maxsize),
                   _unsigned(max_response_bytes, sys.maxsize), plain_cla)

    def begin(self, command: ApduCommand, *, ne: int = 0,
              kind: ApduKind = ApduKind.STANDARD) -> ApduTransmission:
        """Start an exchange. Call abort if the transport fails."""
        data, ne, _, kind = _apdu_args(command, ne, self._format, kind)
        frame, offered = _Span(), ffi.c_size_t()
        with self._lock:
            self._call("apdu_exchange_begin", command.cla, command.instruction, command.p1,
                       command.p2, data, ne, kind, ffi.byref(frame), ffi.byref(offered))
            self._offered = offered.value
            return ApduTransmission(ffi.string_at(frame.data, frame.length), offered.value)

    def resume(self, answer: bytes) -> Union[ApduTransmission, ApduResponse]:
        """Report one complete wire response, including both status bytes."""
        frame, offered, sw = _Span(), ffi.c_size_t(), ffi.c_uint16()
        with self._lock:
            view = _Span.borrow(answer)
            capacity = self._offered
            try:
                self._call("apdu_exchange_resume", view, ffi.byref(frame), ffi.byref(offered),
                           ffi.byref(sw))
            except RuntimeError:
                # The native call has stopped the channel. Report what the card sent.
                if capacity and not 2 <= view.length <= capacity:
                    self._offered = 0
                    raise ValueError(f"malformed APDU response of {view.length} bytes, expected "
                                     f"2 to {capacity}") from None
                raise
            self._offered = offered.value
            data = ffi.string_at(frame.data, frame.length)
            if offered.value:
                return ApduTransmission(data, offered.value)
            return ApduResponse(memoryview(data), sw.value)

    def abort(self) -> None:
        """Stop a pending exchange after uncertain delivery."""
        self._call("apdu_exchange_abort")
        self._offered = 0

    def transceive(self, command: ApduCommand, transmit: Callable[[bytes, int], bytes], *,
                   ne: int = 0, kind: ApduKind = ApduKind.STANDARD) -> ApduResponse:
        """Run a complete command exchange over a synchronous transport.

        For each frame, transmit(command_bytes, response_capacity) must return
        bytes including the status word, within the requested capacity. If the
        transport raises, this method aborts the exchange and propagates the error.
        """
        with self._lock:
            step: Union[ApduTransmission, ApduResponse] = self.begin(command, ne=ne, kind=kind)
            try:
                while isinstance(step, ApduTransmission):
                    self._calling = True
                    try:
                        answer = transmit(step.command, step.capacity)
                    finally:
                        self._calling = False
                    step = self.resume(answer)
                return step
            except BaseException:
                self.abort()
                raise


@_strict_enums
class _ApduMethods(_CryptoBase):
    """Crypto methods for aPDU framing and bounded command channels."""

    def apdu_channel(self, exchanges: int, *, format: ApduFormat = ApduFormat.SHORT,
                     max_data: int = 255, response_bytes: int = 258) -> ApduChannel:
        """Reserve command data and an aggregate response including SW1 SW2."""
        return ApduChannel(self, exchanges, format, max_data, response_bytes)

    def apdu_command_size(self, command: ApduCommand, *, ne: int = 0,
                          format: ApduFormat = ApduFormat.SHORT,
                          kind: ApduKind = ApduKind.STANDARD) -> int:
        """Return the exact encoded size. Zero ne omits Le."""
        args = _apdu_args(command, ne, format, kind)
        size = ffi.c_size_t()
        _check(self._ops["apdu_command_size"](command.cla, *args, ffi.byref(size)), "APDU size")
        return size.value

    def apdu_command_encode_into(self, command: ApduCommand, output: bytearray, *, ne: int = 0,
                                 format: ApduFormat = ApduFormat.SHORT,
                                 kind: ApduKind = ApduKind.STANDARD) -> int:
        """Write one command to output and return the number of bytes written."""
        args = _apdu_args(command, ne, format, kind)
        dest = _destination(output, allow_empty=True)
        written = ffi.c_size_t()
        status = self._ops["apdu_command_encode"](
            command.cla, command.instruction, command.p1, command.p2,
            *args, _buffer_view(dest), ffi.byref(written))
        if status:
            raise _native_error(status, "APDU command", output_limit=True)
        return written.value

    def apdu_command_encode(self, command: ApduCommand, *, ne: int = 0,
                            format: ApduFormat = ApduFormat.SHORT,
                            kind: ApduKind = ApduKind.STANDARD) -> bytes:
        """Encode one command using the shortest permitted length fields."""
        size = self.apdu_command_size(command, ne=ne, format=format, kind=kind)
        output = bytearray(size)
        count = self.apdu_command_encode_into(command, output, ne=ne, format=format, kind=kind)
        return bytes(memoryview(output)[:count])

    def apdu_response_read(self, encoded: bytes) -> ApduResponse:
        """Borrow the response data and decode the two-byte status word."""
        sw = ffi.c_uint16()
        _check_encoding(self._ops["apdu_response_read"](_Span.borrow(encoded), ffi.byref(sw)),
                        "APDU response")
        return ApduResponse(memoryview(encoded)[:-2], sw.value)

    def apdu_status_classify(self, status_word: int) -> ApduStatusClass:
        """Classify a raw status word, including invalid words."""
        result = ffi.c_uint32()
        _check(self._ops["apdu_status_classify"](_unsigned(status_word, 0xffff),
                                                 ffi.byref(result)), "APDU status")
        return ApduStatusClass(result.value)
