# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Card communication over a transmit callback."""
from collections.abc import Callable
import ctypes as ffi
import sys
from typing import NamedTuple, Optional

from tiny_crypto_constants import Host as _Host
from ._session import (
    Status, TinyCryptoError, _BytesLike, _NativeSession, _Span, _Workspace, _output_bytes,
    _strict_enums, _temporary_output, _unsigned,
)
from ._abi import _PivTransmit
from ._core import _CryptoBase, _native_error, _uint32
from .apdu import ApduFormat
from .piv import PivApplication, PivApplicationInfo, _application_info, _twic_reader_flag
from .piv_sm import _PivSecureMixin
from .proof import _PivProofMixin
from .report import _PivInventoryMixin
from .trust import CardProfile


class PivLinkInfo(NamedTuple):
    """Snapshot of the selected application, last status and security state on a PIV link."""

    contactless: bool
    application: PivApplication
    profile: CardProfile
    secured: bool
    lost: bool
    vci: bool
    pin_verified: bool
    suite: Optional[int]
    status: int


class PivCardStatusError(TinyCryptoError, RuntimeError):
    """The card answered an operation with a status word other than success.

    status_word holds SW1 and SW2. A wrong PIN reports 0x63CX, where X is the
    remaining retry count, and a blocked reference reports 0x6983.
    """

    def __init__(self, operation: str, status_word: int):
        super().__init__(f"{operation} failed with card status {status_word:04X}")
        self.status_word = status_word

    @property
    def retries(self) -> Optional[int]:
        """Remaining attempts from a 0x63CX status, or None for any other status."""
        return self.status_word & 0xF if self.status_word & 0xFFF0 == 0x63C0 else None


class PivRefusedError(TinyCryptoError, RuntimeError):
    """The link declined to send the command: retry floor, interface policy or link state."""


class PivReference(NamedTuple):
    """Verification outcome. Check submitted before interpreting retries as a result of this
    attempt.
    """

    verified: bool
    submitted: bool
    retries: Optional[int]
    """None if the card supplied no count. Zero means the count is exhausted."""


@_strict_enums
class PivLink(_PivSecureMixin, _PivInventoryMixin, _PivProofMixin, _NativeSession):
    """One serial transport. Close the link before releasing the transport."""

    _protocol = "PIV link"
    _clear_operation = "piv_link_clear"
    _callback_stream = True

    def __init__(self, crypto: "_CryptoBase", transmit: Callable[[bytes, int], bytes], exchanges: int, format: ApduFormat, contactless: bool, plain_cla: bool,
                 command_max: int, response_max: int, ne: int) -> None:
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace a PIV link")
        if not callable(transmit) or not isinstance(format, ApduFormat):
            raise TypeError("expected a synchronous transport and APDU format")
        if type(contactless) is not bool or type(plain_cla) is not bool:
            raise TypeError("expected boolean contactless and plain_cla options")
        size = crypto._ops["piv_link_size"]()
        if not size:
            raise NotImplementedError("PIV links unavailable")
        self._crypto = crypto  # type: ignore[assignment]
        self._allocate(crypto._ops, size, crypto._ops["piv_link_alignment"]())

        @_PivTransmit
        @self._guard.capture(Status.ERROR)
        def send(_, command, length, response, capacity, written):
            data = transmit(ffi.string_at(command, length), capacity)
            if type(data) is not bytes or len(data) > capacity:
                raise ValueError("expected response bytes within capacity")
            ffi.memmove(response, data, len(data))
            written[0] = len(data)
            return Status.OK

        self._keepalive = (send,)
        try:
            self._call("piv_link_init", send, None, format, contactless, plain_cla,
                       _unsigned(exchanges, sys.maxsize), _unsigned(command_max, sys.maxsize),
                       _unsigned(response_max, sys.maxsize), _uint32(ne))
        except BaseException:
            self._release()
            raise

    def _error(self, operation, status):
        if status == Status.INVALID:
            return ValueError("invalid PIV response")
        if status == Status.CARD_STATUS:
            return PivCardStatusError(operation, self.info.status)
        if status == Status.REFUSED:
            return PivRefusedError(f"{operation} refused by the retry floor or the link state")
        return _native_error(status, operation)

    @property
    def info(self) -> PivLinkInfo:
        """Read the link's current state, including loss of the connection and PIN verification."""
        row = (ffi.c_size_t * 9)()
        self._call("piv_link_info", row, len(row))
        return PivLinkInfo(bool(row[0]), PivApplication(row[1]), CardProfile(row[2]),  # type: ignore[call-arg]
                           *map(bool, row[3:7]), row[7] or None, row[8])

    def select(self, application: PivApplication, *, allow_twic_subversion: bool = False,
               capacity: int = 4096) -> PivApplicationInfo:
        """Select the application and return its validated property template."""
        if not isinstance(application, PivApplication):
            raise TypeError("expected PivApplication")
        row = (ffi.c_size_t * _Host.PIV_APPLICATION_ENTRIES)()
        with _temporary_output(_unsigned(capacity, sys.maxsize)) as output:
            self._call("piv_select", application, _twic_reader_flag(allow_twic_subversion),
                       _Workspace(ffi.addressof(output), len(output)), row, len(row))
            end = max(offset + length for offset, length in zip(row[:8:2], row[1:8:2])
                      if offset != ffi.c_size_t(-1).value)
            return _application_info(_output_bytes(output, end), row)

    def get_data(self, tag: bytes, *, capacity: int = 65538) -> bytes:
        """Read a complete encoded data object, including its tag and length."""
        length = ffi.c_size_t()
        with _temporary_output(_unsigned(capacity, sys.maxsize)) as output:
            self._call("piv_get_data", _Span.consume(tag), _Workspace(ffi.addressof(output), len(output)),
                       ffi.byref(length))
            return _output_bytes(output, length.value)

    def _reference(self, reference, submit, pin, minimum):
        row = (ffi.c_size_t * 4)()
        self._call("piv_reference", _unsigned(reference, 255), submit, _Span.consume(pin),
                   _uint32(minimum), row, len(row))
        return PivReference(bool(row[0]), bool(row[1]), row[3] if row[2] else None)

    def verify_status(self, reference: int) -> PivReference:
        """Query the current reference state without submitting a PIN."""
        return self._reference(reference, False, b"", 0)

    def verify_pin(self, reference: int, pin: _BytesLike, *, minimum_retries: int) -> PivReference:
        """Request one verification subject to the native retry floor.

        Raises:
            PivCardStatusError: The card rejected the PIN or the reference.
            PivRefusedError: The retries are below minimum_retries, and no PIN was sent.
        """
        return self._reference(reference, True, pin, minimum_retries)


@_strict_enums
class _PivLinkMethods(_CryptoBase):
    """Crypto methods for card communication over a transmit callback."""

    def piv_link(self, transmit: Callable[[bytes, int], bytes], *, exchanges: int, format: ApduFormat = ApduFormat.SHORT,
                 contactless: bool = False, plain_cla: bool = False, command_max: int = 0,
                 response_max: int = 0, ne: int = 0) -> PivLink:
        """Open a card link over a synchronous transmit(command, capacity) callback.

        Return response bytes including SW1 and SW2 within the supplied byte
        capacity. Keep the transport open for the entire with block. Let the
        link manage follow-up exchanges and its remaining command budget.
        """
        return PivLink(self, transmit, exchanges, format, contactless, plain_cla,
                       command_max, response_max, ne)
