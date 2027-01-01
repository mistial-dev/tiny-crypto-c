# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Base classes of the incremental hash and MAC streams."""

from ._session import Status, _input
from ._core import _NativeContext, _destination, _native_error


class _Stream(_NativeContext):
    """Shared consuming finalization for hashes and MACs."""

    _prefix = "mac_stream"
    _final_operation = "mac_stream_final"

    def _error(self, operation, status):
        # Native processing errors consume the state, including ISO 9797
        # finalization with incomplete, unpadded input. Preflight errors allow retry.
        if status == Status.ERROR and operation in (self._final_operation, f"{self._prefix}_update"):
            self._release()
        return _native_error(status, operation, output_limit=operation == self._final_operation)

    def update(self, data: bytes) -> None:
        """Append one chunk. Empty chunks are allowed."""
        self._call(f"{self._prefix}_update", *_input(data))


class _DigestStream(_Stream):
    """A stream with fixed-size output."""

    _digest_size: int

    @property
    def digest_size(self) -> int:
        """Return the required output size in bytes."""
        return self._digest_size

    def digest(self) -> bytes:
        """Finish the stream and return its digest."""
        return self._finish_bytes(self.digest_size)

    def hexdigest(self) -> str:
        """Finish the stream and return its digest in lowercase hexadecimal."""
        return self.digest().hex()

    def digest_into(self, output: bytearray) -> None:
        """Finish into the first digest_size bytes. A short buffer permits retry."""
        self._finish(_destination(output))
