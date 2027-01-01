# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared native storage and SCP messaging for the Python bindings."""

import ctypes as ffi
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from functools import wraps
import inspect
import sys
import warnings
from os import PathLike, fspath
from threading import RLock
from typing import TypeVar, Callable, NoReturn, SupportsIndex, Union, get_args


ABI_VERSION = 5
"""Native ABI version checked before resolving protocol operations."""


class Proof(IntEnum):
    """The party that produced the cryptogram."""

    HOST = 1
    CARD = 2


class Status(IntEnum):
    """Native operation results from tiny_crypto/ffi.h, including OSDP session outcomes."""

    OK = 0
    ARGUMENT = 1
    LIMIT = 2
    """The operation could not complete within its resource allowance."""
    UNSUPPORTED = 3
    """The native build or selected profile lacks this operation."""
    INVALID = 4
    """An encoding or verification result failed the operation's checks."""
    ERROR = 5
    STATE = 6
    """The current session phase does not allow this operation."""
    AUTH = 7
    IO = 8
    END = 9
    MORE = 10
    """More input is needed to finish the current object."""
    IN_PROGRESS = 11
    """A resumable operation needs another step."""
    CANCELLED = 12
    CARD_STATUS = 13
    REFUSED = 14
    ENTROPY = 15
    REVOKED = 16
    """The applicable evidence reports a revoked certificate."""
    UNAVAILABLE = 17
    """Required evidence is unavailable for this decision."""
    STALE = 18
    """The selected publication is out of date."""
    CHECKSUM_MISMATCH = 19
    SINK_ERROR = 20
    SOURCE_ERROR = 21
    REVOCATION_UNKNOWN = 22
    """An authenticated OCSP responder does not know the certificate."""


def _unsigned(value, maximum):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= maximum:
        raise ValueError(f"expected an integer from 0 through {maximum}")
    return value


_Self = TypeVar("_Self")
_Handle = TypeVar("_Handle", bound="_NativeSession")
StrPath = Union[str, "PathLike[str]"]
"""A filesystem path to the trusted library."""
EntropySource = Callable[[int], bytes]
"""Return exactly the requested number of fresh random bytes."""


class TinyCryptoError(Exception):
    """Base of the exceptions this library defines.

    Argument, capacity and build mistakes also raise the standard TypeError, ValueError,
    OverflowError and NotImplementedError.
    """


class NativeError(TinyCryptoError, RuntimeError):
    """A native operation failed for a reason no standard exception describes."""


def _enum_parameters(function):
    """Return (position, name, enum, optional) for each parameter annotated with an enum."""
    found = []
    for position, parameter in enumerate(inspect.signature(function).parameters.values()):
        kinds = get_args(parameter.annotation) or (parameter.annotation,)
        enums = [kind for kind in kinds if isinstance(kind, type) and issubclass(kind, Enum)]
        if enums:
            if parameter.kind == parameter.KEYWORD_ONLY:
                position = None
            found.append((position, parameter.name, enums[0], type(None) in kinds))
    return found


# Enum members that name a deprecated algorithm, with the label their use reports.
_DEPRECATED = {
    ("Digest", "SHA1"): "Deprecated: SHA-1 is disallowed for signature generation and legacy for verification (NIST SP 800-131A Rev. 2 section 9).",
    ("Digest", "MD5"): "Deprecated: MD5 collisions are practical (RFC 6151 section 2).",
    ("Mac", "HMAC_SHA1"): "Deprecated: SHA-1 is disallowed for signature generation and legacy for verification (NIST SP 800-131A Rev. 2 section 9).",
    ("Mac", "DES_CMAC"): "Deprecated: TDEA is disallowed for new encryption and kept for legacy processing (NIST SP 800-131A Rev. 2 section 2).",
    ("Curve", "P192"): "Deprecated: P-192 is legacy, for verification only (NIST SP 800-131A Rev. 2 section 3).",
    ("An10922Algorithm", "TDEA_2KEY"): "Deprecated: TDEA is disallowed for new encryption and kept for legacy processing (NIST SP 800-131A Rev. 2 section 2).",
    ("An10922Algorithm", "TDEA_3KEY"): "Deprecated: TDEA is disallowed for new encryption and kept for legacy processing (NIST SP 800-131A Rev. 2 section 2).",
    ("CipherMode", "BLOWFISH_ECB"): "Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms (NIST SP 800-131A Rev. 2 section 2).",
    ("CipherMode", "BLOWFISH_CBC"): "Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms (NIST SP 800-131A Rev. 2 section 2).",
    **{("CipherMode", "DES_" + mode): "Deprecated: TDEA is disallowed for new encryption and kept for legacy processing (NIST SP 800-131A Rev. 2 section 2)."
       for mode in ("ECB", "CBC", "CBC_INVERSE", "CTR", "OFB", "CFB1", "CFB8", "CFB64")},
    **{("Iso9797Algorithm", name): "Deprecated: TDEA is disallowed for new encryption and kept for legacy processing (NIST SP 800-131A Rev. 2 section 2)." for name in ("ALG1", "ALG3", "ALG3_3KEY_EXTENSION")},
    ("Protocol", "SCP01"): "Deprecated: SCP01 is deprecated (GlobalPlatform Card Specification v2.3.1 Appendix D).",
    ("Protocol", "SCP02"): "Deprecated: SCP02 is deprecated (GlobalPlatform Card Specification v2.3.1 Appendix E).",
}


def _warn_deprecated(value, caller):
    """Warn where code outside this package selects a deprecated algorithm."""
    if not isinstance(value, Enum):
        return
    message = _DEPRECATED.get((type(value).__name__, value.name))
    if message and not caller.f_globals.get("__name__", "").startswith("tiny_crypto"):
        warnings.warn(message, DeprecationWarning, stacklevel=3)


def _strict_enums(cls):
    """Make each method raise TypeError for a plain integer where it declares an enum."""
    for attribute, function in list(vars(cls).items()):
        if not inspect.isfunction(function):
            continue
        parameters = _enum_parameters(function)
        if not parameters:
            continue

        def checked(*args, __function=function, __parameters=parameters, **kwargs):
            for position, name, kind, optional in __parameters:
                if position is not None and position < len(args):
                    value = args[position]
                elif name in kwargs:
                    value = kwargs[name]
                else:
                    continue
                if not isinstance(value, kind) and not (optional and value is None):
                    raise TypeError(f"expected a {kind.__name__} for {name}")
                _warn_deprecated(value, sys._getframe(1))
            return __function(*args, **kwargs)

        setattr(cls, attribute, wraps(function)(checked))
    return cls


# Statuses that report a caller mistake, with the standard type that describes it.
_STANDARD_ERRORS: "dict[int, type[Exception]]" = {Status.ARGUMENT: ValueError, Status.UNSUPPORTED: NotImplementedError,
                    Status.LIMIT: OverflowError}
_VARIANTS = {}


class _StatusError(TinyCryptoError, RuntimeError):
    """A native channel status with its operation name.

    Invalid arguments also raise ValueError, unavailable operations
    NotImplementedError and exhausted limits OverflowError.
    """

    _label = "native"

    def __new__(cls, operation: str, status: int) -> "_StatusError":
        standard = _STANDARD_ERRORS.get(status)
        if standard is not None and not issubclass(cls, standard):
            key = cls, standard
            if key not in _VARIANTS:
                _VARIANTS[key] = type(cls.__name__, (cls, standard), {"__module__": cls.__module__})
            cls = _VARIANTS[key]
        return RuntimeError.__new__(cls, operation, status)

    def __init__(self, operation: str, status: int) -> None:
        self.operation = operation
        self.status = status
        RuntimeError.__init__(self, f"{self._label} {operation} failed with ABI status {status}")


_BytesLike = Union[bytes, bytearray, memoryview]


def _bytes(value):
    """Return immutable input that a result may borrow."""
    if isinstance(value, bytes):
        return value
    if (isinstance(value, memoryview) and isinstance(value.obj, bytes) and value.ndim == 1
            and value.format == "B" and value.c_contiguous):
        return value.tobytes()
    raise TypeError("expected bytes or a byte view of immutable bytes")


def _input(value):
    """Return the ctypes argument and length of input that one call reads and releases.

    Any contiguous byte buffer qualifies. A writable buffer is borrowed without a
    copy, so the caller can wipe it afterwards.
    """
    if isinstance(value, bytes):
        return value, bytes.__len__(value)
    view = memoryview(value)
    if view.ndim != 1 or view.itemsize != 1 or not view.c_contiguous:
        raise TypeError("expected a contiguous byte buffer")
    if view.readonly:
        data = _bytes(view)
        return data, len(data)
    return (ffi.c_uint8 * view.nbytes).from_buffer(view), view.nbytes


@dataclass(frozen=True)
class Command:
    """APDU header and command data.

    Supply one byte each for cla, instruction, p1 and p2. Keep Le separate
    from data. The encoder or secure channel adds the length fields.
    """

    cla: int
    """Class byte. Keep the logical channel and messaging bits required by the session."""
    instruction: int
    """Instruction byte (INS), excluding the class and parameters."""
    p1: int
    p2: int
    data: _BytesLike = field(default=b"", repr=False)
    """Command payload, excluding Lc and Le. repr omits it because it can hold a PIN or a key."""

    def __post_init__(self) -> None:
        for byte in (self.cla, self.instruction, self.p1, self.p2):
            _unsigned(byte, 255)
        _input(self.data)


class _Limits(ffi.Structure):
    _fields_ = [(field, ffi.c_size_t)
                for field in ("max_input", "max_value", "max_elements", "max_depth")]


class _Workspace(ffi.Structure):
    _fields_ = [("data", ffi.c_void_p), ("capacity", ffi.c_size_t)]


class _Span(ffi.Structure):
    # Reading a c_char_p field would scan binary command data for a terminator.
    _fields_ = [("data", ffi.POINTER(ffi.c_uint8)), ("length", ffi.c_size_t)]

    @classmethod
    def borrow(cls, data):
        """Span over immutable input, for results that keep referring to it."""
        data = _bytes(data)
        pointer = ffi.cast(ffi.c_char_p(data), ffi.POINTER(ffi.c_uint8))
        return cls(pointer, bytes.__len__(data))

    @classmethod
    def consume(cls, value):
        """Span over any byte buffer, for input that one call reads and releases."""
        data, length = _input(value)
        return cls.borrow(data) if isinstance(data, bytes) else cls(data, length)


class _Buffer(ffi.Structure):
    _fields_ = [("data", ffi.POINTER(ffi.c_uint8)), ("capacity", ffi.c_size_t)]


class _PackedSpan(_Span):
    """A TC_FFI_bytes argument that callers pass as data and length."""


class _PackedBuffer(_Buffer):
    """A TC_FFI_buffer argument that callers pass as data and capacity."""


def _packing(function, args):
    """Declare function with args and join each data and size pair into its record."""
    records = {_PackedSpan: _Span, _PackedBuffer: _Buffer}
    function.argtypes = tuple(records.get(kind, kind) for kind in args)
    packed = [(position, records[kind]) for position, kind in enumerate(args) if kind in records]
    if not packed:
        return function
    def call(*values):
        joined = list(values)
        for position, record in packed:
            data, size = joined[position:position + 2]
            joined[position:position + 2] = [record(_address(data), size)]
        return function(*joined)

    return call


def _address(data):
    """A record field value for data. The call arguments keep its storage alive."""
    # A uint8 array assigns directly. cast() of an array makes a reference cycle
    # that would hold a borrowed bytearray until collection.
    if data is None or (isinstance(data, ffi.Array) and data._type_ is ffi.c_uint8):
        return data
    return ffi.cast(data, ffi.POINTER(ffi.c_uint8))


_EntropyFill = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.POINTER(ffi.c_uint8), ffi.c_size_t)


class _Entropy(ffi.Structure):
    _fields_ = [("fill", _EntropyFill), ("context", ffi.c_void_p)]


class _CmsRequest(ffi.Structure):
    _fields_ = [("expected_type", _Span), ("signer", _Span),  # type: ignore[assignment]
                ("detached", ffi.POINTER(_Span)), ("detached_count", ffi.c_size_t),
                ("signer_index", ffi.c_size_t)] + [
        (name, ffi.c_uint32) for name in
        ("attribute_oids", "other_attributes", "signer_key_usage", "signing_certificate")
    ]


class _Trust(ffi.Structure):
    _fields_ = [("anchors", ffi.POINTER(_Span)), ("anchor_count", ffi.c_size_t),  # type: ignore[assignment]
                ("candidates", ffi.POINTER(_Span)), ("candidate_count", ffi.c_size_t),
                ("crls", ffi.POINTER(_Span)), ("crl_count", ffi.c_size_t),
                ("purpose", _Span)] + [
        (name, ffi.c_uint32) for name in
        ("key_usage", "year", "month", "day", "hour", "minute", "second", "revocation", "compatibility",
         "path_flags")
    ] + [("max_depth", ffi.c_size_t), ("has_max_depth", ffi.c_uint32),
         ("initial_policies", ffi.POINTER(_Span)), ("initial_policy_count", ffi.c_size_t)]


class _PivCardEvidence(ffi.Structure):
    _fields_ = [("content_trust", ffi.POINTER(_Trust)), ("content_validation", ffi.POINTER(_Workspace)),
                ("plain_responses", ffi.POINTER(ffi.c_uint16)), ("plain_data", ffi.POINTER(_Span)),
                ("plain_count", ffi.c_size_t), ("ocsp_responses", ffi.POINTER(_Span)),
                ("ocsp_max_responses", ffi.c_size_t), ("ocsp_max_certificates", ffi.c_size_t)]


class _CardCertificateRequest(ffi.Structure):
    _fields_ = [("card_guid", _Span), ("ocsp", _Span), ("max_responses", ffi.c_size_t),
                ("max_certificates", ffi.c_size_t), ("profile", ffi.c_uint32),
                ("key_reference", ffi.c_uint32), ("twic_reader_policy", ffi.c_uint32)]


class _ValidationReport(ffi.Structure):
    _fields_ = [("anchor_index", ffi.c_size_t), ("remaining", ffi.c_size_t),
                ("revocation_checked", ffi.c_uint32)]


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
        return _packing(function, args)

    version = bind("abi_version", ffi.c_uint32)
    if version() != ABI_VERSION:
        raise RuntimeError("incompatible tiny-crypto-c host ABI")
    _check_layouts(bind, ((1, _Span), (12, _Workspace), (13, _Limits), (14, _Trust),
                          (15, _ValidationReport), (16, _CardCertificateRequest), (17, _CmsRequest),
                          (18, _Entropy), (20, _Buffer)))
    return bind


def _check_layouts(bind, records):
    size, identifier = ffi.c_size_t, ffi.c_uint32
    layout = bind("layout_matches", identifier, identifier, size, size, ffi.POINTER(size), size)
    for record, struct in records:
        offsets = (size * len(struct._fields_))(
            *(getattr(struct, field).offset for field, _ in struct._fields_)
        )
        if not layout(record, ffi.sizeof(struct), ffi.alignment(struct), offsets, len(offsets)):
            raise RuntimeError(f"incompatible {struct.__name__} layout")


def _messaging_operations(bind, prefix):
    size = ffi.c_size_t
    workspace, count = ffi.POINTER(_Workspace), ffi.POINTER(size)
    status, byte = ffi.c_int32, ffi.c_uint8
    payload = (_PackedSpan, _PackedBuffer, count)
    operations = {
        "session_response_ne": bind(
            f"{prefix}_session_response_ne", status, workspace, ffi.c_uint32, ffi.POINTER(ffi.c_uint32),
        ),
        "message_capacity": bind(
            f"{prefix}_message_capacity", status, workspace, ffi.c_uint32,
            ffi.c_uint16, size, count,
        ),
    }
    for operation in ("command_protect", "command_unprotect"):
        operations[operation] = bind(
            f"{prefix}_{operation}", status, workspace, ffi.POINTER(byte), byte, byte, byte,
            *payload,
        )
    for operation in ("response_protect", "response_unprotect"):
        operations[operation] = bind(
            f"{prefix}_{operation}", status, workspace, ffi.c_uint16, *payload,
        )
    return operations


class _CallbackGuard:
    """Carry an exception out of a native callback and raise it again in the caller.

    An exception cannot cross the native frames, so every Python callback is wrapped
    with capture() and the native call is followed by raise_pending().
    """

    _error = None

    def capture(self, failure):
        """Decorate a callback to return failure and keep whatever it raised."""
        def wrap(function):
            @wraps(function)
            def guarded(*args):
                try:
                    return function(*args)
                except BaseException as error:
                    self._error = error
                    return failure
            return guarded
        return wrap

    def raise_pending(self):
        """Raise the kept exception once, unchanged."""
        error, self._error = self._error, None
        if error is not None:
            try:
                raise error
            finally:
                error = None


class _CallbackStreamGuard:
    """A visitor may wait for another thread. That thread must never wait on the visitor."""

    def __init__(self):
        # close() can call _call() while holding the guard. _require_available
        # separately rejects reentry from a callback on the owning thread.
        self._lock = RLock()

    def __enter__(self) -> "_CallbackStreamGuard":
        if not self._lock.acquire(blocking=False):
            raise RuntimeError("stream is busy on another thread")
        return self

    def __exit__(self, *_):
        self._lock.release()


class _NativeSession:
    """Owns and wipes one aligned ABI session workspace."""

    _clear_operation = "session_clear"
    _callback_stream = False

    def _open(self, library, *dimensions):
        size = library._size(*dimensions)
        alignment = library._alignment(*dimensions)
        if not size or not alignment:
            raise self._error("session_init", Status.UNSUPPORTED)
        self._allocate(library._operations, size, alignment)

    def _allocate(self, operations, size, alignment):
        self._lock = _CallbackStreamGuard() if self._callback_stream else RLock()
        self._workspace = None
        self._operations = operations
        self._calling = False
        self._guard = _CallbackGuard()
        self._keepalive = ()
        self._storage, self._workspace = _aligned_workspace(size, alignment)

    def __reduce_ex__(self, protocol: SupportsIndex) -> NoReturn:
        raise TypeError("native workspaces cannot be copied or serialized")

    def _require_available(self):
        if self._workspace is None:
            raise RuntimeError(f"{self._protocol} session is closed")
        if self._calling:
            raise RuntimeError(f"cannot reenter a {self._protocol} session during a native call")

    def _call(self, operation, *args, allow_invalid=False, no_match=None):
        with self._lock:
            self._require_available()
            self._calling = True
            try:
                status = self._operations[operation](ffi.byref(self._workspace), *args)
            finally:
                self._calling = False
            self._guard.raise_pending()
            if allow_invalid and status in (Status.INVALID, no_match):
                return False
            if status:
                raise self._error(operation, status)
            if allow_invalid:
                return True

    def __enter__(self: _Handle) -> _Handle:
        with self._lock:
            self._require_available()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _release(self):
        ffi.memset(self._storage, 0, ffi.sizeof(self._storage))
        self._workspace = None
        self._storage = None
        self._keepalive = ()

    def close(self) -> None:
        """Clear the native workspace and release the session.

        A with block calls close() on exit, including on exceptions. Repeated
        calls are harmless. Python-owned copies remain the caller's responsibility.
        """
        with self._lock:
            if self._workspace is None:
                return
            self._require_available()
            try:
                self._call(self._clear_operation)
            finally:
                self._release()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class _SecureSession(_NativeSession):
    """Shared SCP command and response operations."""

    _protocol: str

    def abort(self) -> None:
        """Clear keys and mark the session unusable."""
        self._call("session_abort")

    def response_ne(self, clear_ne: int) -> int:
        """Size the protected short response after protecting a command.

        Check the clear limit separately after verifying the response.
        """
        result = ffi.c_uint32()
        self._call("session_response_ne", _unsigned(clear_ne, 256), ffi.byref(result))
        return result.value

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
                    *_input(command.data), output, len(output), ffi.byref(written),
                )
                return Command(cla.value, command.instruction, command.p1, command.p2,
                               _output_bytes(output, written.value))

    def protect_command(self, command: Command) -> Command:
        """Return a protected Command and enter the pending-response state.

        Serialize the result once. If delivery becomes uncertain, abort the
        session rather than advancing its counters a second time.
        """
        if len(command.data) > 255:
            raise ValueError(f"{self._protocol} command data exceeds a short APDU")
        return self._command("command_protect", command)

    def unprotect_command(self, command: Command) -> Command:
        """Return the decoded Command for dispatch after checking its protection.

        Pass the received header and data together. The data must fit a short APDU.
        """
        if len(command.data) > 255:
            raise ValueError(f"{self._protocol} command data exceeds a short APDU")
        return self._command("command_unprotect", command)

    def _response(self, operation, status_word, data):
        status_word, (data, length) = _unsigned(status_word, 65535), _input(data)
        written = ffi.c_size_t()
        with self._lock:
            capacity = self._message_capacity(operation, status_word, length)
            with _temporary_output(capacity) as output:
                self._call(operation, status_word, data, length, output, len(output),
                           ffi.byref(written))
                return _output_bytes(output, written.value)

    def protect_response(self, status_word: int, data: bytes) -> bytes:
        """Return protected response bytes for the current command.

        Pass the integer status word separately. Append SW1 and SW2 to the returned
        data when constructing the response APDU.
        """
        return self._response("response_protect", status_word, data)

    def unprotect_response(self, status_word: int, data: bytes) -> bytes:
        """Check the response to the pending host command and return the clear bytes.

        Split SW1 and SW2 from the received data and pass them as one status_word.
        """
        return self._response("response_unprotect", status_word, data)
