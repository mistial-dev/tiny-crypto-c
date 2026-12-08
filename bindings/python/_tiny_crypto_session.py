# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared APDU and native storage handling for the Python SCP bindings."""

import ctypes as ffi
from contextlib import contextmanager
from dataclasses import dataclass
from os import fspath
from threading import RLock


def _unsigned(value, maximum):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= maximum:
        raise ValueError(f"expected an integer from 0 through {maximum}")
    return value


def _bytes(value):
    if not isinstance(value, bytes):
        raise TypeError("expected bytes")
    return value


@dataclass(frozen=True)
class Command:
    """An APDU header and data, with response length managed by the transport."""

    cla: int
    instruction: int
    p1: int
    p2: int
    data: bytes = b""

    def __post_init__(self):
        for byte in (self.cla, self.instruction, self.p1, self.p2):
            _unsigned(byte, 255)
        _bytes(self.data)


class _Workspace(ffi.Structure):
    _fields_ = [("data", ffi.c_void_p), ("capacity", ffi.c_size_t)]


class _Span(ffi.Structure):
    _fields_ = [("data", ffi.c_char_p), ("length", ffi.c_size_t)]

    @classmethod
    def borrow(cls, data):
        data = _bytes(data)
        return cls(data, len(data))


def _buffer_view(buffer):
    return _Workspace(ffi.addressof(buffer), ffi.sizeof(buffer))


@contextmanager
def _temporary_output(capacity):
    output = (ffi.c_uint8 * capacity)()
    try:
        yield output
    finally:
        ffi.memset(output, 0, capacity)


def _output_bytes(output, length):
    if length > len(output):
        raise RuntimeError("native output length exceeds its buffer")
    return ffi.string_at(output, length)


def _aligned_workspace(size, alignment):
    storage = (ffi.c_uint8 * (size + alignment - 1))()
    address = ffi.addressof(storage)
    return storage, _Workspace(address + (-address % alignment), size)


def _bind_library(path):
    library = ffi.CDLL(fspath(path))

    def bind(name, result, *args):
        function = getattr(library, f"TC_FFI_{name}")
        function.restype = result
        function.argtypes = args
        return function

    version = bind("abi_version", ffi.c_uint32)
    matches = bind("workspace_layout_matches", ffi.c_uint32, ffi.c_size_t, ffi.c_size_t)
    if version() != 1 or not matches(ffi.sizeof(_Workspace), _Workspace.capacity.offset):
        raise RuntimeError("incompatible tiny-crypto-c host ABI")
    return bind


def _check_layouts(bind, records):
    size, identifier = ffi.c_size_t, ffi.c_uint32
    layout = bind("scp_layout_matches", identifier, identifier, size, ffi.POINTER(size), size)
    for record, struct in records:
        offsets = (size * len(struct._fields_))(
            *(getattr(struct, field).offset for field, _ in struct._fields_)
        )
        if not layout(record, ffi.sizeof(struct), offsets, len(offsets)):
            raise RuntimeError(f"incompatible {struct.__name__} layout")


def _messaging_operations(bind, prefix):
    pointer, size = ffi.c_void_p, ffi.c_size_t
    workspace, count = ffi.POINTER(_Workspace), ffi.POINTER(size)
    status, byte = ffi.c_int32, ffi.c_uint8
    operations = {
        "message_capacity": bind(
            f"{prefix}_message_capacity", status, workspace, ffi.c_uint32,
            ffi.c_uint16, size, count,
        ),
    }
    for operation in ("command_protect", "command_unprotect"):
        operations[operation] = bind(
            f"{prefix}_{operation}", status, workspace, ffi.POINTER(byte), byte, byte, byte,
            pointer, size, pointer, size, count,
        )
    for operation in ("response_protect", "response_unprotect"):
        operations[operation] = bind(
            f"{prefix}_{operation}", status, workspace, ffi.c_uint16, pointer, size, pointer,
            size, count,
        )
    return operations


class _SecureSession:
    """Owns and wipes one aligned ABI session workspace."""

    def _open(self, library, key_length):
        self._lock = RLock()
        self._workspace = None
        self._operations = library._operations
        self._calling = False
        self._callback_error = None
        self._keepalive = ()
        size = library._size(key_length)
        alignment = library._alignment(key_length)
        if not size or not alignment:
            raise self._error("session_init", 3)
        self._storage, self._workspace = _aligned_workspace(size, alignment)

    def _require_available(self):
        if self._workspace is None:
            raise RuntimeError(f"{self._protocol} session is closed")
        if self._calling:
            raise RuntimeError(f"cannot reenter a {self._protocol} session during a native call")

    def _call(self, operation, *args):
        with self._lock:
            self._require_available()
            self._calling = True
            try:
                status = self._operations[operation](ffi.byref(self._workspace), *args)
            finally:
                self._calling = False
            error, self._callback_error = self._callback_error, None
            if status:
                raise self._error(operation, status) from error

    def __enter__(self):
        with self._lock:
            self._require_available()
        return self

    def __exit__(self, *_):
        self.close()

    def abort(self):
        """Clear keys and mark the session unusable."""
        self._call("session_abort")

    def close(self):
        """Wipe and release the session. Repeated close calls are harmless."""
        with self._lock:
            if self._workspace is None:
                return
            self._require_available()
            try:
                status = self._operations["session_clear"](ffi.byref(self._workspace))
                if status:
                    raise self._error("session_clear", status)
            finally:
                ffi.memset(self._storage, 0, ffi.sizeof(self._storage))
                self._workspace = None
                self._storage = None
                self._keepalive = ()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def _message_capacity(self, operation, status_word, length):
        actions = ("command_protect", "command_unprotect", "response_protect", "response_unprotect")
        required = ffi.c_size_t()
        self._call("message_capacity", actions.index(operation) + 1, status_word, length,
                   ffi.byref(required))
        return required.value

    def _command(self, operation, command):
        cla, written = ffi.c_uint8(command.cla), ffi.c_size_t()
        with self._lock:
            capacity = self._message_capacity(operation, 0, len(command.data))
            with _temporary_output(capacity) as output:
                self._call(
                    operation, ffi.byref(cla), command.instruction, command.p1, command.p2,
                    command.data, len(command.data), output, len(output), ffi.byref(written),
                )
                return Command(cla.value, command.instruction, command.p1, command.p2,
                               _output_bytes(output, written.value))

    def protect_command(self, command):
        """Protect one short command and enter the pending-response state."""
        if len(command.data) > 255:
            raise ValueError(f"{self._protocol} command data exceeds a short APDU")
        return self._command("command_protect", command)

    def unprotect_command(self, command):
        """Authenticate and decrypt one short command before dispatch."""
        if len(command.data) > 255:
            raise ValueError(f"{self._protocol} command data exceeds a short APDU")
        return self._command("command_unprotect", command)

    def _response(self, operation, status_word, data):
        status_word, data = _unsigned(status_word, 65535), _bytes(data)
        written = ffi.c_size_t()
        with self._lock:
            capacity = self._message_capacity(operation, status_word, len(data))
            with _temporary_output(capacity) as output:
                self._call(operation, status_word, data, len(data), output, len(output),
                           ffi.byref(written))
                return _output_bytes(output, written.value)

    def protect_response(self, status_word, data):
        """Protect response data. Append the status word when sending."""
        return self._response("response_protect", status_word, data)

    def unprotect_response(self, status_word, data):
        """Verify and decrypt the response to the pending host command."""
        return self._response("response_unprotect", status_word, data)
