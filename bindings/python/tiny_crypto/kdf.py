# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Key derivation functions and LRP."""
import ctypes as ffi
from collections.abc import Sequence
from enum import IntEnum

from ._session import _strict_enums, Status, _BytesLike, _Span, _input, _temporary_output
from ._abi import KDF_MAX_PARTS
from ._core import (
    Digest, _check, _destination, _digest_id, _native_error, _result, _room, _uint32,
)
from .ciphers import CipherDirection
from .hashing import _HashingMethods
from .identity import _ordered_parts


class An10922Algorithm(IntEnum):
    """Cipher shared by the master key and the diversified card key."""

    AES128 = 1
    TDEA_2KEY = 2
    TDEA_3KEY = 3


class HkdfOperation(IntEnum):
    """HKDF stage to query. DERIVE combines extraction and expansion."""

    EXTRACT = 1
    EXPAND = 2
    DERIVE = 3


@_strict_enums
class _KdfMethods(_HashingMethods):
    """Crypto methods for key derivation functions and LRP."""

    def an10922_size(self, algorithm: An10922Algorithm) -> int:
        """Return the master and card key length in bytes, or zero when unavailable."""
        if not isinstance(algorithm, An10922Algorithm):
            raise TypeError("expected an An10922Algorithm")
        return self._ops["an10922_size"](algorithm)

    def an10922_diversify_into(self, algorithm: An10922Algorithm, master_key: bytes,
                               input_data: bytes, output: bytearray) -> int:
        """Write a card key and return its byte count. Keep output exclusive during use.

        Supply 1..31 input bytes for AES or 1..15 for TDEA. Failure leaves output unchanged.
        """
        size = self.an10922_size(algorithm)
        if not size:
            raise NotImplementedError(f"{algorithm.name} AN10922 unavailable")
        buffer = _destination(output, allow_empty=True)
        status = self._ops["an10922_diversify"](algorithm, *_input(master_key), *_input(input_data),
                                                buffer, ffi.sizeof(buffer))
        if status:
            raise _native_error(status, "AN10922", output_limit=True)
        return size

    def pbkdf2_size(self, algorithm: Digest) -> int:
        """Return the PBKDF2 digest length, or zero when unavailable."""
        return self._digest_size("pbkdf2_size", algorithm)

    def pbkdf2_into(self, algorithm: Digest, password: bytes, salt: bytes, iterations: int,
                    max_hmac_calls: int, output: bytearray) -> None:
        """Derive len(output) bytes using PBKDF2-HMAC.

        The cost is iterations times the number of digest-sized output blocks,
        rounded up to include a partial final block. For example, SHA-256 with
        a 48-byte output consumes two HMAC calls per iteration.

        Raises:
            OverflowError: The required work exceeds max_hmac_calls. Output is unchanged.
            ValueError: The iteration count or output length is invalid.
        """
        buffer = _destination(output, allow_empty=True)
        status = self._ops["pbkdf2_derive_bounded"](
            _digest_id(algorithm), *_input(password), *_input(salt), _uint32(iterations),
            _uint32(max_hmac_calls), buffer, ffi.sizeof(buffer))
        if status == Status.ARGUMENT:
            raise ValueError("invalid PBKDF2 iteration count or destination length")
        _check(status)

    def sskdf_size(self, algorithm: Digest) -> int:
        """Return the single-step digest length, or zero when unavailable."""
        return self._digest_size("sskdf_size", algorithm)

    def sskdf_into(self, algorithm: Digest, secret: bytes, info: bytes, output: bytearray) -> None:
        """Fill output from a shared secret and encoded FixedInfo. Keep it exclusive during use."""
        buffer = _destination(output, allow_empty=True)
        status = self._ops["sskdf_derive"](_digest_id(algorithm), *_input(secret), *_input(info),
                                           buffer, ffi.sizeof(buffer))
        _check(status, "SSKDF")

    def sskdf_parts_into(self, algorithm: Digest, secret: bytes, info: Sequence[bytes],
                         output: bytearray) -> None:
        """Derive into exclusive nonempty output using up to KDF_MAX_PARTS FixedInfo fragments.

        Each block reads the fragments in order without separators. An empty sequence
        supplies empty FixedInfo. The shared secret must be nonempty.
        """
        buffer = _destination(output, allow_empty=True)
        parts = _ordered_parts(info, KDF_MAX_PARTS)
        status = self._ops["sskdf_derive_parts"](_digest_id(algorithm), *_input(secret),
                                                parts, len(parts), buffer, ffi.sizeof(buffer))
        _check(status, "SSKDF")

    def lrp_eval(self, key: bytes, index: int, packed: bytes, nibbles: int,
                 *, finalize: bool = True) -> bytes:
        """Evaluate up to 32 high-first nibbles and return the 16-byte result.

        Raises:
            ValueError: The key, index, nibble count or packed length is invalid.
            NotImplementedError: This build lacks LRP.
            RuntimeError: AES failed.
        """
        if not 0 <= nibbles <= 32 or not isinstance(finalize, bool):
            raise ValueError("invalid LRP evaluation parameters")
        result = (ffi.c_uint8 * 16)()
        _check(self._ops["lrp_eval"](_Span.consume(key), _uint32(index), _Span.consume(packed),
                                     nibbles, finalize, result, len(result)), "LRP evaluation")
        return bytes(result)

    def lrp_crypt(self, key: bytes, index: int, counter: int, direction: CipherDirection,
                  data: bytearray) -> None:
        """Apply LRICB to whole blocks in place using the supplied starting counter.

        Raises:
            ValueError: The key, index, direction or data length is invalid. data is unchanged.
            OverflowError: A block would need a counter above 2**32 - 1. data is unchanged.
            NotImplementedError: This build lacks LRP.
            RuntimeError: AES failed. data is wiped.
        """
        output = _destination(data, allow_empty=True)
        _check(self._ops["lrp_crypt"](_Span.consume(key), _uint32(index), _uint32(counter),
                                      _uint32(direction), output, ffi.sizeof(output)), "LRICB")

    def lrp_cmac(self, key: bytes, index: int, data: bytes) -> bytes:
        """Return a full 16-byte AN12304 CMAC.

        Raises:
            ValueError: The key or index is invalid.
            NotImplementedError: This build lacks LRP.
            RuntimeError: AES failed.
        """
        result = (ffi.c_uint8 * 16)()
        _check(self._ops["lrp_cmac"](_Span.consume(key), _uint32(index), _Span.consume(data),
                                     result, len(result)), "LRP-CMAC")
        return bytes(result)

    def hkdf_size(self, algorithm: Digest, operation: HkdfOperation) -> int:
        """Return the digest length in bytes, or zero when the operation is unavailable."""
        if not isinstance(algorithm, Digest) or not isinstance(operation, HkdfOperation):
            raise TypeError("expected a Digest and an HkdfOperation")
        return self._ops["hkdf_size"](algorithm, operation)

    def _hkdf(self, algorithm, operation, length, first, second, info=None, *, multipart=False,
              output=None):
        args = [algorithm, *_input(first)]
        if multipart:
            parts = _ordered_parts(second, KDF_MAX_PARTS)
            args.extend((parts, len(parts)))
        else:
            args.extend(_input(second))
        if operation == HkdfOperation.DERIVE:
            args.extend(_input(info))
        size = self.hkdf_size(algorithm, operation)
        if not size:
            raise NotImplementedError(f"{algorithm.name} HKDF {operation.name} unavailable")
        if operation == HkdfOperation.EXTRACT:
            length = size
        destination = None
        if output is not None:
            # Extract writes one digest. The other operations fill the destination.
            if operation != HkdfOperation.EXTRACT:
                length = len(_destination(output))
            destination = _room(output, length)
        # Bound the allocation before entering ctypes (RFC 5869 section 2.3).
        if type(length) is not int:
            raise TypeError("expected an integer output length")
        if not 1 <= length <= 255 * size:
            raise ValueError("invalid HKDF output length")
        with _temporary_output(length) as result:
            if multipart:
                call = (self._ops["hkdf_extract_parts"] if operation == HkdfOperation.EXTRACT
                        else self._ops["hkdf_derive_parts"])
            else:
                call = self._ops[f"hkdf_{operation.name.lower()}"]
            status = call(*args, result, length)
            if status == Status.ARGUMENT:
                raise ValueError("invalid HKDF input length")
            _check(status)
            return _result(result, length, destination)

    def hkdf_extract(self, algorithm: Digest, salt: bytes, ikm: bytes) -> bytes:
        """Extract a digest-sized pseudorandom key. Use empty bytes for an omitted salt."""
        return self._hkdf(algorithm, HkdfOperation.EXTRACT, None, salt, ikm)

    def hkdf_extract_parts(self, algorithm: Digest, salt: bytes, ikm: Sequence[bytes]) -> bytes:
        """Extract from up to KDF_MAX_PARTS ordered fragments without joining them."""
        return self._hkdf(algorithm, HkdfOperation.EXTRACT, None, salt, ikm, multipart=True)

    def hkdf_derive_parts(self, algorithm: Digest, salt: bytes, ikm: Sequence[bytes],
                          info: bytes, length: int) -> bytes:
        """Derive from ordered fragments. An empty sequence supplies zero input bytes."""
        return self._hkdf(algorithm, HkdfOperation.DERIVE, length, salt, ikm, info, multipart=True)

    def hkdf_expand(self, algorithm: Digest, prk: bytes, info: bytes, length: int) -> bytes:
        """Expand a pseudorandom key at least one digest long to length bytes."""
        return self._hkdf(algorithm, HkdfOperation.EXPAND, length, prk, info)

    def hkdf_derive(self, algorithm: Digest, salt: bytes, ikm: bytes,
                    info: bytes, length: int) -> bytes:
        """Extract and expand in one call, keeping the intermediate key in native storage."""
        return self._hkdf(algorithm, HkdfOperation.DERIVE, length, salt, ikm, info)

    def hkdf_extract_into(self, algorithm: Digest, salt: bytes, ikm: _BytesLike,
                          output: bytearray) -> int:
        """Write the pseudorandom key at the start of output and return its length."""
        return self._hkdf(algorithm, HkdfOperation.EXTRACT, None, salt, ikm, output=output)

    def hkdf_extract_parts_into(self, algorithm: Digest, salt: bytes, ikm: Sequence[bytes],
                                output: bytearray) -> int:
        """Extract from ordered fragments into output and return the length written."""
        return self._hkdf(algorithm, HkdfOperation.EXTRACT, None, salt, ikm, multipart=True,
                          output=output)

    def hkdf_expand_into(self, algorithm: Digest, prk: _BytesLike, info: bytes,
                         output: bytearray) -> int:
        """Fill output with len(output) bytes of keying material. Errors leave it unchanged."""
        return self._hkdf(algorithm, HkdfOperation.EXPAND, None, prk, info, output=output)

    def hkdf_derive_into(self, algorithm: Digest, salt: bytes, ikm: _BytesLike, info: bytes,
                         output: bytearray) -> int:
        """Extract and expand into all of output. Errors leave it unchanged."""
        return self._hkdf(algorithm, HkdfOperation.DERIVE, None, salt, ikm, info, output=output)

    def hkdf_derive_parts_into(self, algorithm: Digest, salt: bytes, ikm: Sequence[bytes],
                               info: bytes, output: bytearray) -> int:
        """Derive from ordered fragments into all of output."""
        return self._hkdf(algorithm, HkdfOperation.DERIVE, None, salt, ikm, info, multipart=True,
                          output=output)
