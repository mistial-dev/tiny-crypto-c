# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""GlobalPlatform SCP11 host and card sessions over the installed host ABI."""

import ctypes as ffi
from dataclasses import dataclass
from enum import IntEnum
from threading import Lock

from _tiny_crypto_session import (
    Command, _SecureSession, _Span, _Workspace, _aligned_workspace, _bind_library, _buffer_view,
    _bytes, _check_layouts, _messaging_operations, _unsigned,
)


class Curve(IntEnum):
    P256 = 256
    P384 = 384
    P521 = 521
    BRAINPOOL_P256 = 1256
    BRAINPOOL_P384 = 1384
    BRAINPOOL_P512 = 1512


class Variant(IntEnum):
    A = 0x11
    B = 0x12
    C = 0x13


@dataclass(frozen=True)
class Parameters:
    variant: Variant
    key_version: int
    key_usage: int
    key_length: int
    host_id: bytes = b""
    ca_klcc_id: bytes = b""

    def __post_init__(self):
        object.__setattr__(self, "variant", Variant(self.variant))
        _unsigned(self.key_version, 127)
        _unsigned(self.key_usage, 255)
        if self.key_length not in (16, 24, 32):
            raise ValueError("SCP11 key length must be 16, 24, or 32 bytes")
        _bytes(self.host_id)
        _bytes(self.ca_klcc_id)


class Scp11Error(RuntimeError):
    """A status reported by the native SCP11 implementation."""

    def __init__(self, operation, status):
        self.operation = operation
        self.status = status
        super().__init__(f"SCP11 {operation} failed with ABI status {status}")


_Authorize = ffi.CFUNCTYPE(
    ffi.c_int32, ffi.c_void_p, ffi.c_uint8, ffi.c_uint8, ffi.c_uint8, ffi.c_uint8,
    ffi.c_void_p, ffi.c_size_t,
)


class _Policy(ffi.Structure):
    _fields_ = [("authorize", _Authorize), ("context", ffi.c_void_p)]


class _AuthCommandRequest(ffi.Structure):
    _fields_ = [
        ("curve", ffi.c_uint32), ("variant", ffi.c_uint32), ("key_version", ffi.c_uint8),
        ("key_usage", ffi.c_uint8), ("key_length", ffi.c_uint8), ("host_id", _Span),
        ("ca_klcc_id", _Span), ("ephemeral_public", _Span),
    ]


class _Configuration(ffi.Structure):
    _fields_ = [
        ("curve", ffi.c_uint32), ("mode", ffi.c_uint32), ("work_units", ffi.c_uint32),
        ("key_version", ffi.c_uint8), ("sin_or_group", _Span), ("sdin", _Span),
    ]


class _HostRequest(ffi.Structure):
    _fields_ = [
        ("status_word", ffi.c_uint16), ("command", _Span), ("response", _Span),
        ("trusted_card", _Span), ("static_private", _Span), ("ephemeral_private", _Span),
    ]


class _CardRequest(ffi.Structure):
    _fields_ = [
        ("command", _Span), ("trusted_host", _Span), ("static_private", _Span),
        ("ephemeral_private", _Span), ("card_public", _Span),
    ]


class Scp11:
    """Load one installed host library for SCP11 authentication and messaging."""

    def __init__(self, library_path):
        bind = _bind_library(library_path)
        size, identifier, status = ffi.c_size_t, ffi.c_uint32, ffi.c_int32
        workspace, count = ffi.POINTER(_Workspace), ffi.POINTER(size)
        layouts = (_Span, _AuthCommandRequest, _Configuration, _HostRequest, _CardRequest, _Policy)
        _check_layouts(bind, enumerate(layouts, start=1))
        self._size = bind("scp11_session_size", size, size)
        self._alignment = bind("scp11_session_alignment", size, size)
        self._ec_size = bind("scp11_ec_workspace_size", size, identifier)
        self._ec_alignment = bind("scp11_ec_workspace_alignment", size, identifier)
        self._measure = bind(
            "scp11_handshake_requirements", status, ffi.POINTER(_Configuration),
            ffi.POINTER(_Span), count, count, count,
        )
        self._encode = bind(
            "scp11_auth_command", status, ffi.POINTER(_AuthCommandRequest), workspace, count,
        )
        self._operations = _messaging_operations(bind, "scp11")
        self._operations.update(
            session_clear=bind("scp11_session_clear", status, workspace),
            session_abort=bind("scp11_session_abort", status, workspace),
            host_confirm=bind(
                "scp11_host_confirm", status, workspace, workspace, ffi.POINTER(_Configuration),
                ffi.POINTER(_HostRequest), workspace,
            ),
            card_reply=bind(
                "scp11_card_reply", status, workspace, workspace, ffi.POINTER(_Configuration),
                ffi.POINTER(_CardRequest), ffi.POINTER(_Policy), workspace, workspace, count,
            ),
        )

    def _handshake_requirements(self, configuration, command):
        key, scratch, reply = (ffi.c_size_t() for _ in range(3))
        status = self._measure(
            ffi.byref(configuration), ffi.byref(command), ffi.byref(key),
            ffi.byref(scratch), ffi.byref(reply),
        )
        if status:
            raise Scp11Error("handshake_requirements", status)
        return key.value, scratch.value, reply.value

    def _workspaces(self, curve, scratch_bytes):
        size, alignment = self._ec_size(curve), self._ec_alignment(curve)
        if not size or not alignment:
            raise Scp11Error("ec_workspace", 3)
        owner, ec = _aligned_workspace(size, alignment)
        scratch = ffi.create_string_buffer(scratch_bytes)
        return owner, ec, scratch

    def prepare_host(self, curve, parameters, ephemeral_point):
        """Encode a host authentication command and retain its exact data."""
        curve = Curve(curve)
        written = ffi.c_size_t()
        request = _AuthCommandRequest(
            curve, parameters.variant, parameters.key_version, parameters.key_usage,
            parameters.key_length, _Span.borrow(parameters.host_id),
            _Span.borrow(parameters.ca_klcc_id), _Span.borrow(ephemeral_point),
        )
        status = self._encode(ffi.byref(request), None, ffi.byref(written))
        if status:
            raise Scp11Error("auth_command", status)
        output = ffi.create_string_buffer(written.value)
        status = self._encode(
            ffi.byref(request), ffi.byref(_buffer_view(output)), ffi.byref(written),
        )
        if status:
            raise Scp11Error("auth_command", status)
        return HostHandshake(self, curve, parameters, bytes(output[:written.value]))

    def card_reply(self, curve, key_version, command_data, *, trusted_host, static_private,
                   ephemeral_private, public_point, authorize=None, mode=8,
                   sin_or_group=b"", sdin=b"", work_units=0xffffffff):
        """Return a provisional session and its reply body to send with status 9000.

        Supply the authorized host point for SCP11a/c and empty bytes for SCP11b.
        SCP11c requires an authorization callback. It receives each verified
        Command and returns True to accept it.
        """
        curve = Curve(curve)
        configuration = _Configuration(
            curve, _unsigned(mode, 16), _unsigned(work_units, 0xffffffff),
            _unsigned(key_version, 127), _Span.borrow(sin_or_group), _Span.borrow(sdin),
        )
        request = _CardRequest(
            *map(_Span.borrow, (command_data, trusted_host, static_private, ephemeral_private,
                               public_point)),
        )
        if authorize is not None and not callable(authorize):
            raise TypeError("authorize must be a callable")
        width, scratch_bytes, reply_bytes = self._handshake_requirements(
            configuration, request.command,
        )
        owner, ec, scratch = self._workspaces(curve, scratch_bytes)
        session = Session(self, width)
        output = ffi.create_string_buffer(reply_bytes)
        written = ffi.c_size_t()
        try:
            policy = session._policy(authorize)
            session._call(
                "card_reply", ffi.byref(ec), ffi.byref(configuration), ffi.byref(request), policy,
                ffi.byref(_buffer_view(scratch)), ffi.byref(_buffer_view(output)),
                ffi.byref(written),
            )
        except BaseException:
            session.close()
            raise
        return session, bytes(output[:written.value])


class HostHandshake:
    """One prepared SCP11 command. Confirm it once after the card responds."""

    def __init__(self, library, curve, parameters, command):
        self._library, self._curve, self._parameters = library, curve, parameters
        self._command = command
        self._used = False
        self._lock = Lock()

    @property
    def command_data(self):
        return self._command

    def confirm(self, response, status_word, *, trusted_card, static_private, ephemeral_private,
                mode=8, sin_or_group=b"", sdin=b"", work_units=0xffffffff):
        """Verify the receipt against the authorized card point and open a host session."""
        with self._lock:
            if self._used:
                raise RuntimeError("SCP11 host handshake was already used")
            self._used = True
        configuration = _Configuration(
            self._curve, _unsigned(mode, 16), _unsigned(work_units, 0xffffffff),
            self._parameters.key_version, _Span.borrow(sin_or_group), _Span.borrow(sdin),
        )
        request = _HostRequest(
            _unsigned(status_word, 65535),
            *map(_Span.borrow, (self._command, response, trusted_card, static_private,
                               ephemeral_private)),
        )
        width, scratch_bytes, _ = self._library._handshake_requirements(
            configuration, request.command,
        )
        owner, ec, scratch = self._library._workspaces(self._curve, scratch_bytes)
        session = Session(self._library, width)
        try:
            session._call(
                "host_confirm", ffi.byref(ec), ffi.byref(configuration), ffi.byref(request),
                ffi.byref(_buffer_view(scratch)),
            )
        except BaseException:
            session.close()
            raise
        return session


class Session(_SecureSession):
    """An SCP11 session. Use a with block to wipe its aligned storage on exit."""

    _protocol = "SCP11"
    _error = Scp11Error

    def __init__(self, library, key_length):
        self._open(library, key_length)

    def _policy(self, authorize):
        if authorize is None:
            return None

        @_Authorize
        def callback(_context, cla, instruction, p1, p2, data, length):
            try:
                command = Command(cla, instruction, p1, p2, ffi.string_at(data, length))
                return 0 if authorize(command) is True else 4
            except BaseException as error:
                self._callback_error = error
                return 4

        descriptor = _Policy(callback, None)
        self._keepalive = (callback, descriptor)
        return ffi.byref(descriptor)
