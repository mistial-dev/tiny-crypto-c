# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared error mapping, work budgets, parser limits and workspaces."""
from collections.abc import Callable
import ctypes as ffi
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import IntEnum
from itertools import islice
from threading import Lock, get_ident
from typing import NamedTuple, Any, NoReturn, SupportsIndex

from tiny_crypto_constants import Host as _Host
from ._session import (
    NativeError, Status, TinyCryptoError, _Entropy, _EntropyFill, _Limits, _NativeSession, _Span,
    _bytes, _input, _output_bytes, _temporary_output, _unsigned,
)


class ParseLimits(NamedTuple):
    """Bound input bytes, value bytes, elements, nesting depth and work per call.

    Choose limits from the largest message your application accepts.
    Work is measured in native operation units. Each call starts with
    the supplied allowance.
    """

    max_input: int
    """Maximum total input length in bytes."""
    max_value: int
    """Maximum length in bytes of a single encoded value."""
    max_elements: int
    """Upper bound on the number of elements inspected."""
    max_depth: int
    """Maximum nesting depth of constructed values."""
    work: int
    """Per-call allowance for the parser's native work counter."""

    def _native(self):
        values = [_unsigned(n, ffi.c_size_t(-1).value) for n in self]
        return _Limits(*values[:4]), ffi.c_size_t(values[4])


class Digest(IntEnum):
    """Digest selector. Check support for each operation. Reserve MD5 and SHA-1 for legacy uses."""

    SHA1 = 1
    SHA224 = 2
    SHA256 = 3
    """SHA-256 with a 32-byte digest."""
    SHA384 = 4
    """SHA-384 with a 48-byte digest."""
    SHA512 = 5
    """SHA-512 with a 64-byte digest."""
    MD5 = 6  # Legacy checksums only.


def _digest_id(algorithm):
    if not isinstance(algorithm, Digest):
        raise TypeError("expected a Digest")
    return algorithm


class Curve(IntEnum):
    """Named curve for point arithmetic, ECDSA or ECDH. Use ec_point_size() to size outputs."""

    P192 = 192
    P256 = 256
    P384 = 384
    P521 = 521
    BRAINPOOL_P256 = 1256
    BRAINPOOL_P384 = 1384
    BRAINPOOL_P512 = 1512


class _WorkCounter:
    def __init__(self, remaining: int, counter: Callable[[int], Any]) -> None:
        self._counter = counter(_unsigned(remaining, counter(-1).value))
        self._guard = Lock()
        self._owner = None

    @property
    @contextmanager
    def _lock(self):
        # Native callbacks must never wait on or spend their own in-flight budget.
        caller = get_ident()
        if self._owner == caller:
            raise RuntimeError("cannot reenter a work budget from its callback")
        with self._guard:
            self._owner = caller
            try:
                yield
            finally:
                self._owner = None

    @property
    def remaining(self) -> int:
        """Read the remaining work after the current native operation returns."""
        with self._lock:
            return self._counter.value


class WorkBudget(_WorkCounter):
    """Share a 32-bit work allowance across operations.

    Read remaining after the call returns. A callback must not inspect or reuse
    the same in-flight budget. Reentry raises RuntimeError.
    """

    def __init__(self, remaining: int):
        super().__init__(remaining, ffi.c_uint32)


def _destination(output, *, allow_empty=False):
    if type(output) is not bytearray:
        raise TypeError("expected a bytearray destination")
    if not output and not allow_empty:
        raise ValueError("expected a nonempty destination")
    return (ffi.c_uint8 * len(output)).from_buffer(output)


def _room(output, required):
    """Borrow a caller destination that holds a result of up to required bytes."""
    buffer = _destination(output, allow_empty=True)
    if ffi.sizeof(buffer) < required:
        raise ValueError(f"destination too small: {required} bytes required")
    return buffer


def _result(source, length, destination):
    """Return bytes, or copy into the destination and return the length written.

    The source is a temporary that the caller wipes. A destination keeps secrets
    out of immutable objects, and a failed operation leaves it unchanged."""
    if destination is None:
        return _output_bytes(source, length)
    ffi.memmove(destination, source, length)
    return length


def _native_error(status, operation="native operation", *, output_limit=False):
    if status == Status.ARGUMENT:
        return ValueError(f"invalid {operation} arguments")
    if status == Status.LIMIT:
        if output_limit:
            return ValueError(f"destination too small for {operation}")
        return OverflowError(f"{operation} resource limit exceeded")
    if status == Status.UNSUPPORTED:
        return NotImplementedError(f"{operation} unavailable in this build")
    if status == Status.STATE:
        return NativeError(f"wrong state for {operation}")
    if status == Status.ENTROPY:
        return NativeError(f"{operation} entropy source failed")
    return NativeError(f"{operation} failed with status {status}")


def _check(status, operation="native operation"):
    if status:
        raise _native_error(status, operation)


def _check_lengths(status, operation):
    """Check a one-shot AEAD call.

    Builds with hardware AES report a rejected length with ERROR. Software builds report ARGUMENT.
    """
    if status == Status.ERROR:
        raise ValueError(f"invalid {operation} key, nonce, tag or input length")
    _check(status, operation)


def _key_refused(operation, length, widths):
    """Separate a key length the algorithm never accepts from one this build omits."""
    if length not in widths:
        return ValueError(f"invalid {operation} key length {length}")
    return NotImplementedError(f"{operation} unavailable for this key length")


def _verified(status, operation):
    if status == Status.INVALID:
        return False
    _check(status, operation)
    return True


def _check_encoding(status, operation):
    if status in (Status.INVALID, Status.MORE):
        raise ValueError(f"invalid or incomplete {operation} encoding")
    _check(status, operation)


def _span(value):
    return _bytes(value), bytes.__len__(value)


def _uint32(value):
    return _unsigned(value, ffi.c_uint32(-1).value)


def _tag_length(length, short_tag, maximum):
    if type(short_tag) is not bool or type(length) is not int:
        raise TypeError("expected boolean short_tag and integer tag length")
    if not 1 <= length <= maximum:
        raise ValueError("invalid tag length")


def _tag_inputs(selection, short_tag, inputs):
    args = [*selection, short_tag]
    for value in inputs:
        args.extend(_input(value))
    return args


class _NativeContext(_NativeSession):
    """Own a byte-aligned cipher, digest or MAC workspace."""

    def _begin(self, crypto, name, workspace_size, init_operation, *init_args):
        if not workspace_size:
            raise NotImplementedError(f"{name} unavailable in this build")
        self._name = name.lower()
        self._clear_operation = f"{self._prefix}_clear"
        self._allocate(crypto._ops, workspace_size, 1)
        try:
            initialize = self._operations[init_operation]
            status = initialize(*init_args, ffi.byref(self._workspace))
            if status:
                raise self._error(init_operation, status)
        except BaseException:
            self._release()
            raise

    @property
    def name(self) -> str:
        """Return the lowercase algorithm name."""
        return self._name

    def _finish(self, output, *args):
        with self._lock:
            self._call(self._final_operation, *args, output, ffi.sizeof(output))
            self._release()

    def _finish_bytes(self, size, *args):
        with _temporary_output(size) as output:
            self._finish(output, *args)
            return bytes(output)


def _parse_limits(limits):
    if not isinstance(limits, ParseLimits):
        raise TypeError("expected ParseLimits")
    return limits._native()


def _borrowed_fields(encoded, row, offset=0):
    view = memoryview(encoded)
    absent = ffi.c_size_t(-1).value
    for i in range(offset, len(row) - 1, 2):
        start, length = row[i], row[i + 1]
        if start == absent and length == 0:
            yield None
        elif start + length <= len(view):
            yield view[start:start + length]
        else:
            raise RuntimeError("invalid native field range")


VALIDATION_MAX_ANCHORS = _Host.VALIDATION_MAX_ANCHORS


"""Maximum number of supplied trust anchors."""


VALIDATION_MAX_CANDIDATES = _Host.VALIDATION_MAX_CANDIDATES
_VALIDATION_WORK = _Host.VALIDATION_WORK_DEFAULT


"""Maximum number of candidate certificates supplied for path discovery."""


VALIDATION_MAX_CRLS = _Host.VALIDATION_MAX_CRLS


"""Maximum number of CRLs in one set of trust records."""


VALIDATION_MAX_PARTS = _Host.VALIDATION_MAX_PARTS


"""Upper bound on a validation input sequence, including path members."""


def _validation_inputs(values, maximum):
    # Bound the snapshot even when a caller passes a lazy iterable.
    records = tuple(islice(values, maximum + 1))
    if len(records) > maximum:
        raise OverflowError("too many validation inputs")
    return records


def _validation_spans(values):
    return (_Span * len(values))(*(_Span.borrow(value) for value in values))


def _utc_fields(at):
    if not isinstance(at, datetime) or at.utcoffset() is None:
        raise ValueError("expected a timezone-aware evaluation time")
    utc = at.astimezone(timezone.utc)
    if at.microsecond or utc.microsecond:
        raise ValueError("evaluation time requires whole seconds")
    return utc.year, utc.month, utc.day, utc.hour, utc.minute, utc.second


def _utc_time(at):
    return (ffi.c_uint32 * _Host.X509_TIME_FIELDS)(*_utc_fields(at))


class StaleRevisionError(TinyCryptoError, RuntimeError):
    """The active publication no longer has the expected revision."""


class _StoreBound:
    def __reduce_ex__(self, protocol: SupportsIndex) -> NoReturn:
        raise TypeError("native store handles cannot be copied or serialized")


def _entropy_source(source, guard):
    @_EntropyFill
    @guard.capture(Status.ENTROPY)
    def fill(_, output, length):
        data = source(length)
        if type(data) is not bytes or len(data) != length:
            return Status.ENTROPY
        ffi.memmove(output, data, length)
        return Status.OK

    return _Entropy(fill, None)


def _utc(parts) -> datetime:
    """Read year, month, day, hour, minute and second fields as a UTC time."""
    return datetime(*parts, tzinfo=timezone.utc)  # type: ignore[misc]


class _CryptoBase:
    """State that every group of Crypto methods uses."""

    _ops: dict
