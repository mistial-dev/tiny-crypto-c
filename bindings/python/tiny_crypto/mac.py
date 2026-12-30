# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Message authentication codes."""
import ctypes as ffi
import sys
from enum import IntEnum

from ._session import Status, _input, _strict_enums, _temporary_output, _unsigned
from ._abi import _KMAC_MAX_BYTES
from ._core import _CryptoBase, _check, _destination, _tag_inputs, _tag_length, _uint32, _verified
from ._stream import _DigestStream, _Stream


class KbkdfMode(IntEnum):
    """SP 800-108 iteration rule. Select the mode required by the consuming protocol."""

    COUNTER = 1
    FEEDBACK = 2
    PIPELINE = 3


class CounterLocation(IntEnum):
    """Position of the optional counter relative to the iteration value and fixed input."""

    NONE = 0
    BEFORE_ITERATION = 1
    AFTER_ITERATION = 2
    AFTER_FIXED = 3


class Mac(IntEnum):
    """MAC primitive and key family. Query generation and verification support separately."""

    HMAC_SHA1 = 1
    HMAC_SHA224 = 2
    HMAC_SHA256 = 3
    HMAC_SHA384 = 4
    HMAC_SHA512 = 5
    AES_CMAC = 6
    DES_CMAC = 7
    AES_DYNAMIC_CMAC = 8  # Stream generation and one-shot verification of full tags.


def _mac_id(algorithm):
    if not isinstance(algorithm, Mac):
        raise TypeError("expected a Mac")
    return algorithm


class MacOperation(IntEnum):
    """Select one-shot generation, one-shot verification or incremental processing."""

    GENERATE = 1
    VERIFY = 2
    STREAM = 3


class Iso9797Algorithm(IntEnum):
    """Choose CBC-MAC, retail MAC or its three-key extension as specified by the protocol."""

    ALG1 = 1
    ALG3 = 3
    ALG3_3KEY_EXTENSION = 0x103


class Iso9797Padding(IntEnum):
    """Block completion rule. PAD1 uses zero bits. PAD2 starts with a set bit."""

    NONE = 0
    PAD1 = 1
    PAD2 = 2


def _iso9797_selection(algorithm, padding):
    if not isinstance(algorithm, Iso9797Algorithm) or not isinstance(padding, Iso9797Padding):
        raise TypeError("expected an Iso9797Algorithm and Iso9797Padding")
    return algorithm, padding


@_strict_enums
class MacStream(_DigestStream):
    """Generate a full MAC tag. Finalizing consumes the stream and wipes its workspace."""

    _protocol = "MAC"

    def __init__(self, crypto: "_MacMethods", algorithm: Mac, key: bytes) -> None:
        self._digest_size = crypto.mac_stream_size(algorithm)
        self._begin(crypto, algorithm.name, crypto.mac_stream_workspace_size(algorithm),
                    "mac_stream_init", algorithm, *_input(key))

    def _error(self, operation, status):
        if operation == "mac_stream_init" and status == Status.ARGUMENT:
            return ValueError("invalid MAC key length for this build")
        if operation == "mac_stream_set_iv":
            if status == Status.ARGUMENT:
                return ValueError("CMAC IV must be one complete block")
            if status == Status.ERROR:
                return RuntimeError("cannot set a CMAC IV after processing input")
        return super()._error(operation, status)

    def set_iv(self, iv: bytes) -> None:
        """Set an AES_CMAC (16 bytes) or DES_CMAC (8 bytes) IV before the first nonempty update."""
        self._call("mac_stream_set_iv", *_input(iv))


@_strict_enums
class Iso9797Stream(_DigestStream):
    """An eight-byte MAC. Invalid unpadded input consumes the stream at finalization."""

    _protocol = "ISO 9797"
    _digest_size = 8

    def __init__(self, crypto: "_MacMethods", algorithm: Iso9797Algorithm, padding: Iso9797Padding, key: bytes) -> None:
        selection = _iso9797_selection(algorithm, padding)
        self._begin(crypto, f"iso9797_{algorithm.name}", crypto.iso9797_workspace_size(),
                    "iso9797_init", *selection, *_input(key))


class Kmac256Stream(_Stream):
    """KMAC256 incorporates the requested byte length into the tag."""

    _protocol = "KMAC256"
    _final_operation = "kmac256_final"

    def __init__(self, crypto: "_MacMethods", key: bytes, *, custom: bytes = b"") -> None:
        self._begin(crypto, "kmac256", crypto.kmac256_workspace_size(),
                    "kmac256_init", *_input(key), *_input(custom))

    def _error(self, operation, status):
        if operation == self._final_operation and status == Status.ARGUMENT:
            return ValueError("tag length outside selected policy")
        return super()._error(operation, status)

    def digest(self, length: int, *, short_tag: bool = False) -> bytes:
        """Finish with the protocol's exact tag length in bytes."""
        _tag_length(length, short_tag, _KMAC_MAX_BYTES)
        return self._finish_bytes(length, short_tag)

    def hexdigest(self, length: int, *, short_tag: bool = False) -> str:
        """Finish with a tag of length bytes and return lowercase hexadecimal."""
        return self.digest(length, short_tag=short_tag).hex()

    def digest_into(self, output: bytearray, *, short_tag: bool = False) -> None:
        """Finish using the entire destination. A rejected length permits retry."""
        buffer = _destination(output)
        _tag_length(ffi.sizeof(buffer), short_tag, _KMAC_MAX_BYTES)
        self._finish(buffer, short_tag)


@_strict_enums
class _MacMethods(_CryptoBase):
    """Crypto methods for message authentication codes."""

    def _mac_size(self, direction, algorithm):
        return self._ops[f"mac_{direction}_size"](_mac_id(algorithm))

    def kbkdf_available(self, algorithm: Mac, mode: KbkdfMode) -> bool:
        """Check the selected PRF and mode independently of one-shot MAC support."""
        if not isinstance(mode, KbkdfMode):
            raise TypeError("expected a KbkdfMode")
        return bool(self._ops["kbkdf_available"](_mac_id(algorithm), mode))

    def kbkdf_fixed_input(self, label: bytes, context: bytes, derived_bytes: int) -> bytes:
        """Encode Label, Context and the requested derived length for SP 800-108r1."""
        label, label_length = _input(label)
        context, context_length = _input(context)
        if type(derived_bytes) is not int:
            raise TypeError("expected a derived length in bytes")
        _unsigned(derived_bytes, ffi.c_size_t(-1).value)
        size = label_length + context_length + 5
        with _temporary_output(size) as output:
            status = self._ops["kbkdf_fixed_input"](label, label_length, context,
                                                     context_length, derived_bytes, output, size)
            if status == Status.ARGUMENT:
                raise ValueError("invalid fixed input label or derived length")
            _check(status)
            return bytes(output)

    def _kbkdf(self, algorithm, mode, bits, location, key, first, fixed, output):
        if type(bits) is not int or not isinstance(location, CounterLocation):
            raise TypeError("expected integer counter width and CounterLocation")
        destination = _destination(output, allow_empty=True)
        status = self._ops["kbkdf_derive"](
            _mac_id(algorithm), mode, _uint32(bits), location,
            *_input(key), *_input(first), *_input(fixed), destination, ffi.sizeof(destination))
        _check(status, "KBKDF derivation")

    def kbkdf_counter_into(self, algorithm: Mac, key: bytes, bits: int, before: bytes,
                           after: bytes, output: bytearray) -> None:
        """Fill output using before || counter || after. Keep output exclusive."""
        self._kbkdf(algorithm, KbkdfMode.COUNTER, bits, CounterLocation.NONE,
                    key, before, after, output)

    def kbkdf_feedback_into(self, algorithm: Mac, key: bytes, iv: bytes, fixed: bytes,
                            output: bytearray, *, bits: int = 0,
                            location: CounterLocation = CounterLocation.NONE) -> None:
        """Derive into exclusive output with feedback and an optional counter."""
        self._kbkdf(algorithm, KbkdfMode.FEEDBACK, bits, location, key, iv, fixed, output)

    def kbkdf_pipeline_into(self, algorithm: Mac, key: bytes, fixed: bytes,
                            output: bytearray, *, bits: int = 0,
                            location: CounterLocation = CounterLocation.NONE) -> None:
        """Derive into exclusive output with double-pipeline iteration."""
        self._kbkdf(algorithm, KbkdfMode.PIPELINE, bits, location, key, b"", fixed, output)

    def mac_minimum_size(self, algorithm: Mac, *, short_tag: bool = False) -> int:
        """Minimum one-shot tag bytes, or zero if neither direction supports this policy."""
        if type(short_tag) is not bool:
            raise TypeError("expected boolean short_tag")
        return self._ops["mac_minimum_size"](_mac_id(algorithm), short_tag)

    def mac_generate_size(self, algorithm: Mac) -> int:
        """Return the full tag size in bytes, or zero when generation is unavailable."""
        return self._mac_size("generate", algorithm)

    def mac_verify_size(self, algorithm: Mac) -> int:
        """Return the full tag size in bytes, or zero when verification is unavailable."""
        return self._mac_size("verify", algorithm)

    def mac_stream_size(self, algorithm: Mac) -> int:
        """Return the full streaming tag size in bytes, or zero when unavailable."""
        return self._mac_size("stream", algorithm)

    def mac_stream_workspace_size(self, algorithm: Mac) -> int:
        """Return bytes needed by a MAC stream, or zero when unavailable."""
        return self._mac_size("stream_workspace", algorithm)

    def mac_stream(self, algorithm: Mac, key: bytes) -> MacStream:
        """Start a full-tag MAC stream. Use a with block for cleanup on early exit."""
        return MacStream(self, algorithm, key)

    def _generate_tag(self, operation, length, short_tag, maximum, selection, *inputs):
        if not maximum:
            raise NotImplementedError("MAC generation unavailable in this build")
        _tag_length(length, short_tag, maximum)
        args = _tag_inputs(selection, short_tag, inputs)
        with _temporary_output(length) as output:
            status = self._ops[operation](*args, output, length)
            if status == Status.ARGUMENT:
                raise ValueError("tag length outside selected policy")
            _check(status)
            return bytes(output)

    def _verify_tag(self, operation, tag, short_tag, maximum, selection, *inputs):
        if not maximum:
            raise NotImplementedError("MAC verification unavailable in this build")
        tag, length = _input(tag)
        _tag_length(length, short_tag, maximum)
        args = _tag_inputs(selection, short_tag, inputs)
        status = self._ops[operation](*args, tag, length)
        if status == Status.ARGUMENT:
            raise ValueError("key or tag length outside selected policy")
        return _verified(status, operation)

    def mac(self, algorithm: Mac, key: bytes, data: bytes, length: int, *,
            short_tag: bool = False) -> bytes:
        """Compute the protocol's fixed-length tag. Short tags require explicit selection."""
        return self._generate_tag("mac_generate", length, short_tag,
                                  self.mac_generate_size(algorithm), (algorithm,), key, data)

    def verify_mac(self, algorithm: Mac, key: bytes, data: bytes, tag: bytes, *,
                   short_tag: bool = False) -> bool:
        """Check a tag after enforcing the protocol's fixed length. False means mismatch."""
        return self._verify_tag("mac_verify", tag, short_tag,
                                self.mac_verify_size(algorithm), (algorithm,), key, data)

    def kmac256_minimum_size(self, *, short_tag: bool = False) -> int:
        """Minimum KMAC256 tag bytes for the selected policy, or zero if disabled."""
        if type(short_tag) is not bool:
            raise TypeError("expected boolean short_tag")
        return self._ops["kmac256_minimum_size"](short_tag)

    def kmac256_available(self, operation: MacOperation) -> bool:
        """Check the selected KMAC256 operation independently."""
        if not isinstance(operation, MacOperation):
            raise TypeError("expected a MacOperation")
        return bool(self._ops["kmac256_available"](operation))

    def kmac256_workspace_size(self) -> int:
        """Return bytes needed by a KMAC256 stream, or zero when unavailable."""
        return self._ops["kmac256_workspace_size"]()

    def kmac256_stream(self, key: bytes, *, custom: bytes = b"") -> Kmac256Stream:
        """Start a KMAC256 stream with an optional customization string."""
        return Kmac256Stream(self, key, custom=custom)

    def kmac256(self, key: bytes, data: bytes, length: int, *, custom: bytes = b"",
                short_tag: bool = False) -> bytes:
        """Generate a KMAC256 tag with the exact requested length in bytes."""
        maximum = _KMAC_MAX_BYTES if self.kmac256_available(MacOperation.GENERATE) else 0
        return self._generate_tag("kmac256_generate", length, short_tag, maximum,
                                  (), key, data, custom)

    def verify_kmac256(self, key: bytes, data: bytes, tag: bytes, *, custom: bytes = b"",
                       short_tag: bool = False) -> bool:
        """Check a KMAC256 tag of the protocol's fixed length. False means mismatch."""
        return self._verify_tag("kmac256_verify", tag, short_tag, _KMAC_MAX_BYTES,
                                (), key, data, custom)

    def iso9797_available(self, operation: MacOperation, algorithm: Iso9797Algorithm,
                          padding: Iso9797Padding, key_length: int) -> bool:
        """Check the operation, algorithm, padding and key length in bytes."""
        if not isinstance(operation, MacOperation) or type(key_length) is not int:
            raise TypeError("expected a MacOperation and integer key length")
        if not 0 <= key_length <= sys.maxsize:
            raise ValueError("invalid key length")
        selection = _iso9797_selection(algorithm, padding)
        return bool(self._ops["iso9797_available"](operation, *selection, key_length))

    def iso9797_workspace_size(self) -> int:
        """Return bytes needed by an ISO 9797 stream, or zero when unavailable."""
        return self._ops["iso9797_workspace_size"]()

    def iso9797_stream(self, algorithm: Iso9797Algorithm, padding: Iso9797Padding,
                       key: bytes) -> Iso9797Stream:
        """Start an ISO 9797 stream for a full eight-byte tag."""
        return Iso9797Stream(self, algorithm, padding, key)

    def iso9797(self, algorithm: Iso9797Algorithm, padding: Iso9797Padding, key: bytes,
                data: bytes, length: int = 8, *, short_tag: bool = False) -> bytes:
        """Generate an ISO 9797 tag. A short tag requires explicit selection."""
        return self._generate_tag("iso9797_generate", length, short_tag, 8,
                                  _iso9797_selection(algorithm, padding), key, data)

    def verify_iso9797(self, algorithm: Iso9797Algorithm, padding: Iso9797Padding, key: bytes,
                       data: bytes, tag: bytes, *, short_tag: bool = False) -> bool:
        """Check an ISO 9797 tag of the protocol's fixed length. False means mismatch."""
        return self._verify_tag("iso9797_verify", tag, short_tag, 8,
                                _iso9797_selection(algorithm, padding), key, data)
