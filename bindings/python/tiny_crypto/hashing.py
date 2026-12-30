# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Digests, checksums and bounded GZIP decoding."""
import ctypes as ffi
from enum import IntEnum

from ._session import Status, _BytesLike, _Span, _buffer_view, _input, _strict_enums, _temporary_output
from ._core import Digest, _CryptoBase, _WorkCounter, _check, _check_encoding, _destination, _digest_id
from ._stream import _DigestStream


class Blake2Algorithm(IntEnum):
    """BLAKE2b permits up to 64 output bytes and BLAKE2s up to 32."""

    BLAKE2B = 7
    BLAKE2S = 8


class GzipBudget(_WorkCounter):
    """Remaining size_t allowance shared across GZIP members and calls."""

    def __init__(self, remaining: int):
        super().__init__(remaining, ffi.c_size_t)


GZIP_CODE_BITS = 15


"""Maximum DEFLATE Huffman code length in bits."""


GZIP_LITERAL_CODES = 288


"""Number of slots for DEFLATE literal and length symbols."""


GZIP_DISTANCE_CODES = 32


"""Number of slots for DEFLATE distance symbols."""


@_strict_enums
class Hash(_DigestStream):
    """An incremental digest. Finalizing consumes the stream and wipes its workspace."""

    _protocol = _prefix = "hash"
    _final_operation = "hash_final"

    def __init__(self, crypto: "_HashingMethods", algorithm: Digest) -> None:
        self._digest_size = crypto.hash_size(algorithm)
        self._begin(crypto, algorithm.name, crypto.hash_workspace_size(algorithm),
                    "hash_init", algorithm)


class Blake2Hash(Hash):
    """A consuming BLAKE2 stream. The digest length is part of the computation."""

    def __init__(self, crypto: "_HashingMethods", algorithm: Blake2Algorithm, digest_size: int, key: bytes) -> None:
        size = crypto.blake2_workspace_size(algorithm)
        maximum = 64 if algorithm is Blake2Algorithm.BLAKE2B else 32
        data, length = _input(key)
        if type(digest_size) is not int or not 1 <= digest_size <= maximum or length > maximum:
            raise ValueError(f"expected 1..{maximum} digest bytes and 0..{maximum} key bytes")
        self._digest_size = digest_size
        self._begin(crypto, algorithm.name, size, "blake2_init", algorithm, digest_size, data, length)


@_strict_enums
class _HashingMethods(_CryptoBase):
    """Crypto methods for digests, checksums and bounded GZIP decoding."""

    def _crc(self, operation, register, value, data):
        data, length = _input(data)
        if type(value) is not int:
            raise TypeError("expected an integer CRC register")
        if not 0 <= value < 1 << (8 * ffi.sizeof(register)):
            raise ValueError("CRC register out of range")
        crc = register(value)
        _check(self._ops[operation](ffi.byref(crc), data, length))
        return crc.value

    def crc16_update(self, crc: int, data: bytes) -> int:
        """Return the updated raw 16-bit CRC register."""
        return self._crc("crc16_update", ffi.c_uint16, crc, data)

    def crc32_update(self, crc: int, data: bytes) -> int:
        """Return the updated raw 32-bit CRC register."""
        return self._crc("crc32_update", ffi.c_uint32, crc, data)

    def gzip_decode_into(self, encoded: _BytesLike, output: bytearray, work: GzipBudget) -> int:
        """Decode complete GZIP members and return the total bytes written.

        Keep input and output separate and exclusive. A decode failure clears
        output. Invalid arguments or a disabled build leave output unchanged.
        Check work.remaining after either success or failure.
        """
        if not isinstance(work, GzipBudget):
            raise TypeError("expected a GzipBudget")
        source = _Span.consume(encoded)
        destination = _destination(output, allow_empty=True)
        written = ffi.c_size_t()
        with work._lock:
            status = self._ops["gzip_decode"](source, ffi.byref(work._counter),
                                              _buffer_view(destination), ffi.byref(written))
        if status == Status.UNSUPPORTED:
            raise NotImplementedError("GZIP decoding or the requested compression method is unavailable")
        _check_encoding(status, "GZIP")
        return written.value

    def _digest_size(self, operation, algorithm):
        return self._ops[operation](_digest_id(algorithm))

    def digest_size(self, algorithm: Digest) -> int:
        """Return the one-shot digest size in bytes, or zero when unavailable."""
        return self._digest_size("digest_size", algorithm)

    def digest(self, algorithm: Digest, data: bytes) -> bytes:
        """Return the complete digest of data, including for empty input.

        Use digest_size() to check availability. For chunked input, open a hash()
        stream instead of joining the chunks.
        """
        data, length = _input(data)
        size = self.digest_size(algorithm)
        if not size:
            raise NotImplementedError(f"{algorithm.name} unavailable in this build")
        with _temporary_output(size) as output:
            _check(self._ops["digest"](algorithm, data, length, output, size))
            return bytes(output)

    def hash_size(self, algorithm: Digest) -> int:
        """Return the streaming digest size in bytes, or zero when unavailable."""
        return self._digest_size("hash_size", algorithm)

    def hash_workspace_size(self, algorithm: Digest) -> int:
        """Return bytes needed by a stream, or zero when unavailable."""
        return self._digest_size("hash_workspace_size", algorithm)

    def hash(self, algorithm: Digest) -> Hash:
        """Start a digest stream. A with block clears its workspace on exit.

        Example:
            With a binary input stream named source::

                with crypto.hash(Digest.SHA256) as stream:
                    for chunk in iter(lambda: source.read(65536), b""):
                        stream.update(chunk)
                    fingerprint = stream.digest()

        Finalization consumes the stream. Start a new stream for the next message.
        """
        return Hash(self, algorithm)

    def blake2_workspace_size(self, algorithm: Blake2Algorithm) -> int:
        """Return workspace bytes for BLAKE2, or zero when unavailable."""
        if not isinstance(algorithm, Blake2Algorithm):
            raise TypeError("expected a Blake2Algorithm")
        return self._ops["blake2_workspace_size"](algorithm)

    def blake2b(self, *, digest_size: int = 64, key: bytes = b"") -> Blake2Hash:
        """Start BLAKE2b with 1..64 digest bytes. An empty key selects unkeyed hashing."""
        return Blake2Hash(self, Blake2Algorithm.BLAKE2B, digest_size, key)

    def blake2s(self, *, digest_size: int = 32, key: bytes = b"") -> Blake2Hash:
        """Start BLAKE2s with 1..32 digest bytes. An empty key selects unkeyed hashing."""
        return Blake2Hash(self, Blake2Algorithm.BLAKE2S, digest_size, key)
