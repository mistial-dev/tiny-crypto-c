# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""TWIC cancelled card lists."""
import ctypes as ffi
import sys
from collections.abc import Iterator, Callable
from contextlib import contextmanager
from datetime import date
from typing import Any, NamedTuple, Optional

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import (
    _strict_enums,
    Status, TinyCryptoError, _NativeSession, _Span, _Workspace, _bytes, _input, _temporary_output,
    _unsigned,
)
from ._abi import _CclSource, _CclVisit
from ._core import StaleRevisionError, _CryptoBase, _StoreBound, _check, _check_encoding, _native_error


class StaleCclError(TinyCryptoError, RuntimeError):
    """Publication would roll back the list, or a newer list superseded this reader."""


class TwicCclRecord(NamedTuple):
    """A binary FASC-N and its listing date from one TWIC cancellation record."""

    fascn: bytes
    listed_on: date

    @classmethod
    def _decode(cls, packed):
        end = _Native.TWIC_CCL_FASCN_BYTES
        year = int.from_bytes(packed[end:end + 2], "big")
        return cls(packed[:end], date(year, packed[end + 2], packed[end + 3]))


def _ccl_size(value):
    return _unsigned(value, ffi.c_size_t(-1).value)


class _CclWorkspace(_NativeSession):
    _protocol = "TWIC CCL"
    _clear_operation = "twic_ccl_clear"

    def _create(self, crypto, size, alignment):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace CCL storage")
        if not alignment:
            raise NotImplementedError("CCL operation unavailable in this build")
        if not size or size > sys.maxsize - alignment + 1:
            raise ValueError("invalid CCL capacity")
        self._allocate(crypto._ops, size, alignment)

    def _error(self, operation, status):
        if status == Status.STALE:
            return StaleCclError("CCL superseded by a newer publication")
        if status == Status.INVALID:
            if operation == "twic_ccl_store_publish":
                return StaleRevisionError("CCL store revision changed")
            return ValueError(f"invalid data for {operation}")
        if status == Status.UNAVAILABLE:
            return _EmptyCclStore()
        if status in (Status.SOURCE_ERROR, Status.SINK_ERROR):
            return RuntimeError(f"callback failed in {operation}")
        return _native_error(status, operation)

    def _contains(self, operation, fascn, max_reads, *args):
        listed = ffi.c_uint32()
        self._call(operation, *args, _Span.borrow(fascn), _ccl_size(max_reads), ffi.byref(listed))
        return bool(listed.value)


class TwicCclStream(_CclWorkspace):
    """Deliver records to a staging callback. Discard all staged rows after any error.

    Reentrant or concurrent calls during a visit raise RuntimeError.
    """

    _callback_stream = True

    def __init__(self, crypto: "_CryptoBase", max_bytes: int, max_records: int, visit: Callable[..., object]) -> None:
        if not callable(visit):
            raise TypeError("expected a record visitor")
        self._create(crypto, crypto._ops["twic_ccl_stream_size"](),
                     crypto._ops["twic_ccl_stream_alignment"]())
        self._call("twic_ccl_stream_init", _ccl_size(max_bytes), _ccl_size(max_records))
        self._keepalive = (visit,)

    def update(self, chunk: bytes) -> None:
        """Accept partial records. Raising from the visitor aborts the import."""
        @_CclVisit
        @self._guard.capture(Status.SINK_ERROR)
        def deliver(_, record):
            self._keepalive[0](TwicCclRecord._decode(ffi.string_at(record, _Host.TWIC_CCL_RECORD_BYTES)))
            return Status.OK

        self._call("twic_ccl_stream_update", _Span.borrow(chunk), deliver, None)

    def finish(self) -> None:
        """Require a nonempty list ending on a complete line."""
        self._call("twic_ccl_stream_finish")


class TwicCclIndex(_CclWorkspace):
    """An owned, sorted set of 25-byte keys. Duplicate entries are permitted."""

    def __init__(self, crypto: "_CryptoBase", count: int, max_records: int, *, image: Optional[bytes] = None, source: Any = None) -> None:
        count, limit = _ccl_size(count), _ccl_size(max_records)
        if count > limit:
            raise OverflowError("CCL exceeds max_records")
        self._create(crypto, crypto._ops["twic_ccl_index_size"](count),
                     crypto._ops["twic_ccl_index_alignment"]())
        if image is not None:
            self._call("twic_ccl_index_from_memory", _Span.borrow(image), limit)
            return
        if not callable(source):
            raise TypeError("expected an indexed source")

        @_CclSource
        @self._guard.capture(Status.SOURCE_ERROR)
        def fetch(_, position, key):
            data = source(position)
            if type(data) is not bytes or len(data) != _Native.TWIC_CCL_FASCN_BYTES:
                raise ValueError("expected a 25-byte FASC-N")
            ffi.memmove(key, data, len(data))
            return Status.OK

        self._call("twic_ccl_index_prepare", count, limit, fetch, None)

    def contains(self, fascn: bytes, max_reads: int) -> bool:
        """Bound the number of keys inspected by binary search."""
        return self._contains("twic_ccl_index_contains", fascn, max_reads)


class _EmptyCclStore(RuntimeError):
    pass


class _CclLease(_StoreBound):
    _store: "TwicCclStore"
    _slot: Any
    _revision: Any
    _published: ffi.c_uint64
    _received: ffi.c_uint64

    def __init__(self, *args: Any) -> None:
        raise TypeError("obtain CCL handles through store.prepare() or store.acquire()")


class PreparedCcl(_CclLease):
    """Publish once. Leaving the block discards an unpublished update."""

    def publish(self, expected_revision: int) -> None:
        """Activate this update at the expected revision.

        A revision mismatch raises StaleRevisionError. A list older than the active one
        raises StaleCclError.
        """
        with self._store._lock:
            if self._slot is None:
                raise RuntimeError("CCL update already published or discarded")
            self._store._call("twic_ccl_store_publish", self._slot, _ccl_size(expected_revision))
            self._slot = None


class TwicCclReader(_CclLease):
    """The metadata belongs to this revision. Repeat a stale lookup on a new reader."""

    @property
    def slot(self) -> int:
        """Return the pinned storage slot. Access after release raises RuntimeError."""
        with self._store._lock:
            if self._slot is None:
                raise RuntimeError("CCL reader released")
            return self._slot.value

    @property
    def revision(self) -> int:
        """Return the publication revision to compare when replacing this list."""
        return self._revision.value

    @property
    def published_at(self) -> int:
        """Return the publication time supplied with this image, in Unix seconds."""
        return self._published.value

    @property
    def received_at(self) -> int:
        """Return the local receipt time supplied with this image, in Unix seconds."""
        return self._received.value

    def contains(self, fascn: bytes, max_reads: int) -> bool:
        """Look up a binary FASC-N within max_reads. Reacquire on StaleCclError."""
        with self._store._lock:
            if self._slot is None:
                raise RuntimeError("CCL reader released")
            return self._store._contains("twic_ccl_snapshot_contains", fascn, max_reads, self._slot)


class TwicCclStore(_CclWorkspace):
    """Bounded publication storage. Serialize transitions while allowing overlapping readers."""

    def __init__(self, crypto: "_CryptoBase", slots: int, records_per_slot: int) -> None:
        slots, capacity = _ccl_size(slots), _ccl_size(records_per_slot)
        self._create(crypto, crypto._ops["twic_ccl_store_size"](slots, capacity),
                     crypto._ops["twic_ccl_store_alignment"]())
        self._active = 0
        self._call("twic_ccl_store_init", slots, capacity)

    def close(self) -> None:
        """Clear the store. Release all readers and prepared updates first or RuntimeError is
        raised.
        """
        with self._lock:
            if self._active:
                raise RuntimeError("release CCL readers and updates before closing")
            super().close()

    @contextmanager
    def prepare(self, slot: int, image: bytes, *, published_at: int,
                received_at: int) -> Iterator[PreparedCcl]:
        """Stage a sorted image and the trusted Unix timestamps bound to that image."""
        update = object.__new__(PreparedCcl)
        update._store, update._slot = self, _ccl_size(slot)
        with self._lock:
            self._call("twic_ccl_store_prepare", update._slot, _Span.borrow(image),
                       _unsigned(published_at, (1 << 64) - 1), _unsigned(received_at, (1 << 64) - 1))
            self._active += 1
        try:
            yield update
        finally:
            with self._lock:
                if update._slot is not None:
                    self._call("twic_ccl_store_discard", update._slot)
                    update._slot = None
                self._active -= 1

    @contextmanager
    def acquire(self) -> Iterator[Optional[TwicCclReader]]:
        """Yield None before the first publication. Release the reader on block exit."""
        reader = object.__new__(TwicCclReader)
        reader._store = self
        reader._slot, reader._revision = ffi.c_size_t(), ffi.c_size_t()
        reader._published, reader._received = ffi.c_uint64(), ffi.c_uint64()
        try:
            with self._lock:
                self._call("twic_ccl_store_acquire", ffi.byref(reader._slot),
                           ffi.byref(reader._revision), ffi.byref(reader._published),
                           ffi.byref(reader._received))
                self._active += 1
        except _EmptyCclStore:
            yield None
            return
        try:
            yield reader
        finally:
            with self._lock:
                self._call("twic_ccl_store_release", reader._slot)
                reader._slot = None
                self._active -= 1


@_strict_enums
class _TwicCclMethods(_CryptoBase):
    """Crypto methods for tWIC cancelled card lists."""

    def twic_ccl_read(self, line: bytes) -> TwicCclRecord:
        """Decode one cancellation record without a line ending."""
        with _temporary_output(_Host.TWIC_CCL_RECORD_BYTES) as out:
            status = self._ops["twic_ccl_read"](_Span.borrow(line), _Workspace(ffi.addressof(out), len(out)))
            _check_encoding(status, "CCL record")
            return TwicCclRecord._decode(bytes(out))

    def twic_ccl_stream(self, max_bytes: int, max_records: int, visit: Callable[..., object]) -> TwicCclStream:
        """Import bounded chunks. The visitor receives one TwicCclRecord per complete row."""
        return TwicCclStream(self, max_bytes, max_records, visit)

    def twic_ccl_index(self, image: bytes, max_records: int) -> TwicCclIndex:
        """Validate and own a packed image of sorted FASC-Ns."""
        length = bytes.__len__(_bytes(image))
        return TwicCclIndex(self, length // _Native.TWIC_CCL_FASCN_BYTES, max_records, image=image)

    def twic_ccl_index_from_source(self, count: int, max_records: int, source: Any) -> TwicCclIndex:
        """Read each key once from source(position), starting at zero."""
        return TwicCclIndex(self, count, max_records, source=source)

    def twic_ccl_store(self, slots: int, records_per_slot: int) -> TwicCclStore:
        """Allocate fixed storage for a current list and staged replacements."""
        return TwicCclStore(self, slots, records_per_slot)

    def twic_ccl_contains(self, csv: bytes, fascn: bytes, max_records: int) -> bool:
        """Check a complete list for a binary FASC-N. False means absent from this list."""
        limit = _unsigned(max_records, ffi.c_size_t(-1).value)
        listed = ffi.c_uint32()
        status = self._ops["twic_ccl_contains"](
            *_input(csv), *_input(fascn), limit, ffi.byref(listed))
        if status == Status.ARGUMENT:
            raise ValueError("expected a 25-byte binary FASC-N")
        if status == Status.LIMIT:
            raise OverflowError("TWIC list exceeds max_records")
        if status == Status.INVALID:
            raise ValueError("invalid or incomplete TWIC canceled card list")
        _check(status)
        return bool(listed.value)

    def twic_ccl_is_fresh(self, *, published_at: int, received_at: int, now: int,
                          max_age: int, minimum_publication: int) -> bool:
        """Check trusted Unix timestamps against an inclusive age in seconds and a floor."""
        values = (published_at, received_at, now, max_age, minimum_publication)
        status = self._ops["twic_ccl_check_freshness"](
            *(_unsigned(value, (1 << 64) - 1) for value in values))
        if status == Status.STALE:
            return False
        if status == Status.INVALID:
            raise ValueError("expected published_at <= received_at <= now")
        _check(status)
        return True
