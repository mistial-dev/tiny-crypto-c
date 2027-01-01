# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Trust stores with revision control."""
import ctypes as ffi
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from threading import Lock
from typing import Optional, Union, Any

from tiny_crypto_constants import Host as _Host
from ._session import _strict_enums, _Self, Status, _Span, _Trust, _aligned_workspace, _unsigned
from ._core import (
    ParseLimits, StaleRevisionError, _CryptoBase, _StoreBound, _check, _check_encoding, _parse_limits,
)
from .trust import Trust, TrustRecords
from .x509 import X509TrustAnchor


class PreparedTrust(_StoreBound):
    """A single update. Leaving the prepare block discards unpublished records."""

    def __init__(self, store: Any) -> None:
        self._store = store
        self._slot: Optional[ffi.c_size_t] = None

    def publish(self, expected_revision: int) -> None:
        """Publish at revision zero initially. A stale revision leaves the update pending."""
        expected = _unsigned(expected_revision, ffi.c_size_t(-1).value)
        with self._store._lock:
            if self._slot is None:
                raise RuntimeError("trust update already published or discarded")
            status = self._store._store_call("publish", self._slot, expected)
            if status == Status.STALE:
                raise StaleRevisionError("trust store revision changed")
            _check(status, "trust publication")
            self._slot = None


class TrustReader(_StoreBound):
    """One pinned publication. Access the records inside the acquire block."""

    def __init__(self, store: Any) -> None:
        self._store = store
        self._revision = ffi.c_size_t()
        self._records = _Trust()
        self._owned: Optional[TrustRecords] = None
        self._trust: Optional[Trust] = None

    @property
    def revision(self) -> int:
        """Return the revision pinned by acquire(), for use as the next expected_revision."""
        return self._revision.value

    def _owned_records(self) -> TrustRecords:
        # Call under the store lock so release cannot invalidate a span mid-copy.
        def copy_records(spans, count):
            return tuple(ffi.string_at(spans[i].data, spans[i].length) for i in range(count))

        records = self._records
        if records is None:
            raise RuntimeError("trust reader released")
        if self._owned is None:
            self._owned = TrustRecords(copy_records(records.anchors, records.anchor_count),
                                       copy_records(records.candidates, records.candidate_count),
                                       copy_records(records.crls, records.crl_count))
        return self._owned

    @property
    def records(self) -> TrustRecords:
        """Copy every list on first access, including candidates and CRLs without anchors."""
        with self._store._lock:
            return self._owned_records()

    @property
    def trust(self) -> Optional[Trust]:
        """Return validation inputs sharing the copied DER, or None when no anchors remain."""
        with self._store._lock:
            records = self._owned_records()
            if self._trust is None and records.anchors:
                self._trust = Trust(records.anchors, records.candidates, records.crls)
            return self._trust


class X509Store(_StoreBound):
    """Thread-safe, bounded publications. Only the application can authorize trust changes."""

    def __init__(self, crypto: "_StoreMethods", slots: int, bytes_per_slot: int) -> None:
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace storage used by trust readers")
        size = crypto.x509_store_size(slots, bytes_per_slot)
        self._ops = crypto._ops
        alignment = self._ops["x509_store_alignment"]()
        if not alignment:
            raise NotImplementedError("X.509 store unavailable in this build")
        if not size or size > sys.maxsize - alignment + 1:
            raise ValueError("invalid X.509 store capacity")
        self._lock = Lock()
        self._leases, self._closed = 0, False
        self._storage, self._workspace = _aligned_workspace(size, alignment)
        _check(self._store_call("init", slots, bytes_per_slot), "trust store initialization")

    def close(self) -> None:
        """Wipe the store. Leave every prepare() and acquire() block first."""
        with self._lock:
            if self._leases:
                raise RuntimeError("release trust readers and updates before closing")
            ffi.memset(self._storage, 0, ffi.sizeof(self._storage))
            self._closed = True

    def __enter__(self: _Self) -> _Self:
        return self

    def __exit__(self, *unused: object) -> None:
        self.close()

    def _store_call(self, name, *args):
        if self._closed:
            raise RuntimeError("trust store is closed")
        return self._ops[f"x509_store_{name}"](ffi.byref(self._workspace), *args)

    @contextmanager
    def prepare(self, trust: Optional[TrustRecords]) -> Iterator[PreparedTrust]:
        """Stage a copy of the records, or None to remove trust. Discard on exit unless published."""
        if trust is not None and not isinstance(trust, TrustRecords):
            raise TypeError("expected TrustRecords, Trust or None")
        records = None if trust is None else trust._records()
        update = PreparedTrust(self)
        slot = ffi.c_size_t()
        with self._lock:
            _check(self._store_call("prepare", records, ffi.byref(slot)), "trust preparation")
            update._slot = slot
            self._leases += 1
        try:
            yield update
        finally:
            with self._lock:
                if update._slot is not None:
                    _check(self._store_call("discard", update._slot), "trust discard")
                    update._slot = None
                self._leases -= 1

    @contextmanager
    def acquire(self) -> Iterator[Optional[TrustReader]]:
        """Pin the current revision until block exit. Yield None before the first publication."""
        slot = ffi.c_size_t()
        reader = TrustReader(self)
        with self._lock:
            status = self._store_call("acquire", ffi.byref(slot), ffi.byref(reader._revision),
                                ffi.byref(reader._records))
            if status == Status.OK:
                self._leases += 1
        if status == Status.END:
            yield None
            return
        _check(status, "trust acquisition")
        try:
            yield reader
        finally:
            with self._lock:
                reader._records = None  # type: ignore[assignment]
                reader._owned = None
                reader._trust = None
                _check(self._store_call("release", slot), "trust release")
                self._leases -= 1


@_strict_enums
class _StoreMethods(_CryptoBase):
    """Crypto methods for trust stores with revision control."""

    def x509_trust_anchors(self, encoded: Union[bytes, memoryview], limits: ParseLimits, *,
                           max_anchors: int) -> tuple[X509TrustAnchor, ...]:
        """Read a complete DER TrustAnchorList. Supply a positive record limit.

        Fields borrow the original bytes. A record without certPath can expose a key while
        remaining unusable for an X.509 path. Choose trusted roots independently.
        """
        maximum = _unsigned(max_anchors, ffi.c_size_t(-1).value)
        if not maximum:
            raise ValueError("expected a positive trust anchor limit")
        bounds, _ = _parse_limits(limits)
        stride = _Host.X509_TRUST_ANCHOR_ENTRIES
        # Each DER entry needs at least a tag and length. Keep one slot for input errors.
        source = _Span.borrow(encoded)
        maximum = max(1, min(maximum, min(len(encoded), limits.max_input) // 2, limits.max_elements))
        rows = (ffi.c_size_t * (stride * maximum))()
        count = ffi.c_size_t()
        status = self._ops["x509_trust_anchors_read"](
            source, bounds, rows, len(rows), ffi.byref(count))
        _check_encoding(status, "X.509 trust anchor list")
        if not 1 <= count.value <= maximum:
            raise RuntimeError("invalid native trust anchor count")
        return tuple(X509TrustAnchor._from_layout(encoded, rows[i:i + stride])
                     for i in range(0, count.value * stride, stride))

    def x509_store_size(self, slots: int, bytes_per_slot: int) -> int:
        """Native storage in bytes, or zero for an invalid capacity or unavailable store."""
        return self._ops["x509_store_size"](_unsigned(slots, sys.maxsize),
                                            _unsigned(bytes_per_slot, sys.maxsize))

    def x509_store(self, slots: int, bytes_per_slot: int) -> X509Store:
        """Allocate a bounded trust store with independent publication slots.

        Stage a TrustRecords snapshot with prepare(), then publish it through
        the returned PreparedTrust handle. Each acquire() block pins one revision
        until the reader leaves its context.
        """
        return X509Store(self, slots, bytes_per_slot)
