# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Block and stream ciphers, AEAD, SIV and key wrap."""
import ctypes as ffi
import sys
from collections.abc import Sequence
from enum import IntEnum
from typing import Optional

from ._session import Status, _BytesLike, _Span, _input, _strict_enums, _temporary_output, _unsigned
from ._abi import _SIV_MAX_AD, _SIV_TAG_LENGTH
from ._core import (
    _CryptoBase, _NativeContext, _check, _check_lengths, _destination, _key_refused, _native_error,
    _result, _room, _tag_length,
)
from .identity import _ordered_parts


class KeyWrap(IntEnum):
    """KW takes at least two 64-bit blocks. KWP accepts arbitrary nonempty key material."""

    KW = 1
    """RFC 3394 key wrap for multiples of eight bytes, with a minimum of 16 bytes."""
    KWP = 2
    """RFC 5649 padded key wrap for nonempty inputs."""


class Aead(IntEnum):
    """Authenticated encryption mode agreed by both peers. EAX_PRIME is a separate profile."""

    GCM = 1
    CCM = 2
    EAX = 3
    EAX_PRIME = 4
    """EAX prime profile with a four-byte tag. Distinct from conventional EAX.

    The nonce is the C12.22 cleartext header and must be longer than 16 bytes.
    A shorter one raises ValueError.
    """


class StreamCipherAlgorithm(IntEnum):
    """Select ChaCha20 or Salsa20/20. These streams supply confidentiality only."""

    CHACHA20 = 1
    SALSA20 = 2


class CipherMode(IntEnum):
    """Block operation, chaining mode and feedback width. CFB suffixes count bits."""

    AES_ECB = 1
    AES_CBC = 2
    AES_CTR = 3
    AES_OFB = 4
    AES_DYNAMIC_BLOCK = 5
    """Encrypt or decrypt a single block with the selected runtime key width."""
    AES_DYNAMIC_CBC = 6
    DES_ECB = 7
    DES_CBC = 8
    DES_CBC_INVERSE = 9
    """CBC with the underlying block operation reversed."""
    DES_CTR = 10
    DES_OFB = 11
    DES_CFB1 = 12
    """One-bit feedback. Pass bit_length for an incomplete final byte."""
    DES_CFB8 = 13
    DES_CFB64 = 14
    BLOWFISH_ECB = 15
    BLOWFISH_CBC = 16


class CipherDirection(IntEnum):
    """Select the operation on the message, including for modes that reuse one block primitive."""

    ENCRYPT = 1
    DECRYPT = 2


_AES_KEY_LENGTHS = (16, 24, 32)


_SIV_KEY_LENGTHS = (32, 48, 64)


@_strict_enums
class _Cipher(_NativeContext):
    _protocol = _prefix = "cipher"

    def _transform(self, buffer, bit_length):
        size = ffi.sizeof(buffer)
        if bit_length is None:
            self._call(f"{self._prefix}_update", buffer, size)
            return
        if type(bit_length) is not int:
            raise TypeError("expected an integer bit length")
        if not 0 <= bit_length <= min(size * 8, ffi.c_size_t(-1).value):
            raise ValueError("invalid bit length for buffer")
        self._call("cipher_update_bits", buffer, size, bit_length)

    def _updated(self, data, bit_length):
        data, length = _input(data)
        with _temporary_output(length) as output:
            ffi.memmove(output, data, length)
            self._transform(output, bit_length)
            return bytes(output)


def _refuse_eax_prime(mode):
    if mode is Aead.EAX_PRIME:
        raise ValueError("EAX' is a footgun operation: use tiny_crypto.footguns")


class GcmSealer(_Cipher):
    """Encrypt one GCM message with a fresh nonce.

    Supply all associated data with update_aad() before encrypting plaintext
    with update() or update_in_place(). Call finish() for the detached tag.
    Discard partial ciphertext if the operation fails. A with block releases
    the native workspace even when processing stops early.
    """

    _prefix = "gcm"
    _protocol = "AES-GCM"
    _final_operation = "gcm_finish"

    def __init__(self, crypto: "_CiphersMethods", key: bytes, nonce: bytes, *, tag_length: int = 16,
                 _short_tag: bool = False) -> None:
        _tag_length(tag_length, _short_tag, 16)
        secret = _Span.consume(key)
        if secret.length not in _AES_KEY_LENGTHS:
            raise ValueError(f"invalid GCM key length {secret.length}")
        self._tag_length = tag_length
        self._begin(crypto, "GCM", crypto.gcm_workspace_size(secret.length), "gcm_init",
                    _short_tag, secret, _Span.consume(nonce), tag_length)

    def _error(self, operation, status):
        if status == Status.ERROR:
            if operation == "gcm_init":
                return ValueError("invalid GCM key, nonce or tag length")
            self._release()
        return _native_error(status, operation, output_limit=operation == self._final_operation)

    def update_aad(self, aad: bytes) -> None:
        """Authenticate associated data before the first plaintext update."""
        self._call("gcm_aad_update", *_input(aad))

    def update(self, data: bytes) -> bytes:
        """Encrypt a plaintext chunk and return its ciphertext."""
        return self._updated(data, None)

    def update_in_place(self, data: bytearray) -> None:
        """Encrypt an exclusive plaintext buffer in place."""
        self._transform(_destination(data, allow_empty=True), None)

    def finish(self) -> bytes:
        """Return the authentication tag and consume the stream."""
        return self._finish_bytes(self._tag_length)

    def finish_into(self, output: bytearray) -> None:
        """Write the configured tag at the start of output and consume the stream."""
        self._finish(_destination(output))


@_strict_enums
class StreamCipher(_Cipher):
    """Use one unique nonce per key and message. This stream provides no authentication."""

    def __init__(self, crypto: "_CiphersMethods", algorithm: StreamCipherAlgorithm, key: bytes, nonce: bytes,
                 counter: int) -> None:
        size = crypto.stream_cipher_workspace_size(algorithm)
        self._begin(crypto, algorithm.name, size, "stream_cipher_init", algorithm,
                    _Span.consume(key), _Span.consume(nonce), _unsigned(counter, (1 << 64) - 1))

    @staticmethod
    def _error(operation, status):
        if operation == "cipher_update" and status == Status.LIMIT:
            return OverflowError("stream cipher counter exhausted")
        return _native_error(status, operation)

    def update_in_place(self, data: bytearray) -> None:
        """XOR in place. OverflowError leaves both the buffer and stream unchanged."""
        self._transform(_destination(data, allow_empty=True), None)

    def update(self, data: bytes) -> bytes:
        """Return transformed bytes, retaining unused keystream for the next call."""
        return self._updated(data, None)


@_strict_enums
class Cipher(_Cipher):
    """One cipher mode and direction. These operations provide no authentication."""

    def __init__(self, crypto: "_CiphersMethods", mode: CipherMode, direction: CipherDirection, key: bytes, *,
                 iv: Optional[bytes] = None) -> None:
        key, length = _input(key)
        size = crypto.cipher_workspace_size(mode, direction, length)
        if not size and mode.name.startswith("AES_") and length not in _AES_KEY_LENGTHS:
            raise ValueError(f"invalid {mode.name} key length {length}")
        self._begin(crypto, mode.name, size, "cipher_init", mode, direction, key, length)
        if iv is not None:
            try:
                self.set_iv(iv)
            except BaseException:
                self.close()
                raise

    @staticmethod
    def _error(operation, status):
        return _native_error(status, operation)

    def set_iv(self, iv: bytes) -> None:
        """Start another message and reset chaining or counter state."""
        self._call("cipher_set_iv", *_input(iv))

    def update_in_place(self, data: bytearray, *, bit_length: Optional[int] = None) -> None:
        """Transform an exclusive bytearray. CFB1 accepts an optional MSB-first bit count."""
        self._transform(_destination(data, allow_empty=True), bit_length)

    def update(self, data: bytes, *, bit_length: Optional[int] = None) -> bytes:
        """Return transformed bytes, preserving unused bits and bytes for CFB1."""
        return self._updated(data, bit_length)


@_strict_enums
class _CiphersMethods(_CryptoBase):
    """Crypto methods for block and stream ciphers, AEAD, SIV and key wrap."""

    def _key_operation(self, mode, direction, kek, data, destination=None):
        if not isinstance(mode, KeyWrap):
            raise TypeError("expected a KeyWrap mode")
        kek, width = _input(kek)
        data, length = _input(data)
        if not self._ops[f"key_can_{direction}"](mode, width):
            raise _key_refused(f"{mode.name} {direction}", width, _AES_KEY_LENGTHS)
        capacity = self._ops[f"key_{direction}_size"](mode, length)
        if not capacity:
            raise ValueError("invalid key wrap input length")
        target = None if destination is None else _room(destination, capacity)
        with _temporary_output(capacity) as output:
            args = mode, kek, width, data, length, output, capacity
            if direction == "wrap":
                _check(self._ops["key_wrap"](*args))
                return bytes(output)
            written = ffi.c_size_t()
            status = self._ops["key_unwrap"](*args, ffi.byref(written))
            if status == Status.INVALID:
                raise ValueError("key unwrap failed")
            _check(status)
            return _result(output, written.value, target)

    def wrap_key(self, mode: KeyWrap, kek: bytes, data: bytes) -> bytes:
        """Wrap key material with an AES key-encryption key.

        KW takes at least 16 bytes in multiples of eight. KWP accepts a nonempty
        input and includes padding. The receiving side must select the same mode.

        Raises:
            ValueError: The selected mode cannot wrap the input length.
            NotImplementedError: This build lacks the mode or key width.
        """
        return self._key_operation(mode, "wrap", kek, data)

    def unwrap_key(self, mode: KeyWrap, kek: bytes, wrapped: bytes) -> bytes:
        """Return key bytes only after the wrapper's integrity checks pass.

        Use the original wrapping mode and key-encryption key. Invalid lengths
        and failed integrity checks raise ValueError. The returned bytes are
        immutable and remain in Python-managed memory.
        """
        return self._key_operation(mode, "unwrap", kek, wrapped)

    def unwrap_key_into(self, mode: KeyWrap, kek: _BytesLike, wrapped: bytes,
                        output: bytearray) -> int:
        """Unwrap into output and return the key length.

        output needs the padded key length, at least len(wrapped) - 8 bytes. A
        failed check leaves it unchanged.
        """
        return self._key_operation(mode, "unwrap", kek, wrapped, output)

    def gcm_workspace_size(self, key_length: int) -> int:
        """Return streaming GCM workspace bytes or zero for an unsupported key width."""
        return self._ops["gcm_workspace_size"](_unsigned(key_length, sys.maxsize))

    def gcm_sealer(self, key: bytes, nonce: bytes, *, tag_length: int = 16) -> GcmSealer:
        """Begin incremental GCM encryption with a fresh nonce.

        Choose an 8 or 12–16 byte tag. An 8-byte tag carries the packet and
        key-use limits of SP 800-38D Appendix C. Call finish() once after the
        final plaintext chunk.
        """
        return GcmSealer(self, key, nonce, tag_length=tag_length)

    def stream_cipher_workspace_size(self, algorithm: StreamCipherAlgorithm) -> int:
        """Return the byte count required for this stream, or zero if unavailable."""
        if not isinstance(algorithm, StreamCipherAlgorithm):
            raise TypeError("expected a StreamCipherAlgorithm")
        return self._ops["stream_cipher_workspace_size"](algorithm)

    def stream_cipher(self, algorithm: StreamCipherAlgorithm, key: bytes, nonce: bytes,
                      counter: int) -> StreamCipher:
        """Start a stream with a 32-byte key and an initial block counter.

        ChaCha20 takes a 12-byte nonce and a 32-bit counter. Salsa20/20 takes
        an 8-byte nonce and a 64-bit counter. Never reuse a nonce under the same key.
        """
        return StreamCipher(self, algorithm, key, nonce, counter)

    def cipher_workspace_size(self, mode: CipherMode, direction: CipherDirection,
                              key_length: int) -> int:
        """Return workspace bytes for this key width and direction, or zero if unavailable."""
        if not isinstance(mode, CipherMode) or not isinstance(direction, CipherDirection):
            raise TypeError("expected a CipherMode and CipherDirection")
        if type(key_length) is not int:
            raise TypeError("expected an integer key length")
        if not 0 <= key_length <= sys.maxsize:
            raise ValueError("invalid key length")
        return self._ops["cipher_workspace_size"](mode, direction, key_length)

    def cipher(self, mode: CipherMode, direction: CipherDirection, key: bytes, *,
               iv: Optional[bytes] = None) -> Cipher:
        """Create a stateful cipher for one direction and key.

        For IV modes, supply iv here or call set_iv() before processing data.
        Each update continues the current message. ECB and CBC require whole
        blocks. For authenticated messages use seal() and open() with an AEAD mode.
        """
        return Cipher(self, mode, direction, key, iv=iv)

    def _can(self, direction, mode, key_length):
        if not isinstance(mode, Aead) or type(key_length) is not int:
            raise TypeError("expected an Aead mode and integer key length")
        if not 0 <= key_length <= sys.maxsize:
            raise ValueError("invalid byte count")
        return bool(self._ops[f"aead_can_{direction}"](mode, key_length))

    def can_seal(self, mode: Aead, key_length: int) -> bool:
        """Check encryption support for a key length in bytes."""
        return self._can("seal", mode, key_length)

    def can_open(self, mode: Aead, key_length: int) -> bool:
        """Check decryption support for a key length in bytes."""
        return self._can("open", mode, key_length)

    def _packet(self, direction, mode, key, nonce, aad, text, short_tag):
        if type(short_tag) is not bool:
            raise TypeError("expected boolean short_tag")
        key, nonce, aad, text = map(_input, (key, nonce, aad, text))
        if not self._can(direction, mode, key[1]):
            raise _key_refused(f"{mode.name} {direction}", key[1], _AES_KEY_LENGTHS)
        return (mode, short_tag, *key, *nonce, *aad, *text)

    def seal(self, mode: Aead, key: bytes, nonce: bytes, aad: bytes, plaintext: bytes,
             *, tag_length: int = 16) -> tuple[bytes, bytes]:
        """Return a pair of bytes objects containing the ciphertext and detached tag.

        Use a unique nonce per message under the key. Additional authenticated
        data (aad) is authenticated but stays outside the ciphertext. Supply
        identical aad to open(). Tag length is in bytes and depends on the mode.

        Example:
            For a fresh AES-GCM key and an unused nonce::

                ciphertext, tag = crypto.seal(Aead.GCM, key, nonce, header, message)
                assert crypto.open(Aead.GCM, key, nonce, header, ciphertext, tag) == message
        """
        _refuse_eax_prime(mode)
        return self._seal(mode, key, nonce, aad, plaintext, tag_length, False)

    def _seal(self, mode, key, nonce, aad, plaintext, tag_length, short_tag):
        args = self._packet("seal", mode, key, nonce, aad, plaintext, short_tag)
        if type(tag_length) is not int:
            raise TypeError("expected an integer tag length")
        if not 1 <= tag_length <= 16:
            raise ValueError("invalid tag length")
        return self._seal_packet("aead_seal", args, tag_length)

    def open(self, mode: Aead, key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes,
             tag: bytes) -> bytes:
        """Authenticate the ciphertext and associated data, then return the plaintext.

        Enforce the protocol's expected tag length before this call. Pass the
        detached tag separately from ciphertext. A failed check raises ValueError.
        An unsupported mode or key width raises NotImplementedError.
        """
        _refuse_eax_prime(mode)
        return self._open(mode, key, nonce, aad, ciphertext, tag, False)

    def _open(self, mode, key, nonce, aad, ciphertext, tag, short_tag, output=None):
        args = self._packet("open", mode, key, nonce, aad, ciphertext, short_tag)
        if output is not None:
            return self._open_packet("aead_open", args, tag, output)
        return self._open_packet("aead_open", args, tag)

    def open_into(self, mode: Aead, key: _BytesLike, nonce: _BytesLike, aad: _BytesLike,
                  ciphertext: _BytesLike, tag: _BytesLike, output: bytearray) -> int:
        """Like open(), writing len(ciphertext) plaintext bytes into output.

        A failed check raises ValueError and leaves output unchanged.
        """
        _refuse_eax_prime(mode)
        return self._open(mode, key, nonce, aad, ciphertext, tag, False, output)

    def siv_can_seal(self, key_length: int) -> bool:
        """Check AES-SIV encryption support for a combined key length in bytes."""
        return bool(self._ops["siv_can_seal"](_unsigned(key_length, sys.maxsize)))

    def siv_can_open(self, key_length: int) -> bool:
        """Check AES-SIV decryption support for a combined key length in bytes."""
        return bool(self._ops["siv_can_open"](_unsigned(key_length, sys.maxsize)))

    def _siv_packet(self, direction, key, associated_data, text):
        key, length = _input(key)
        if not self._ops[f"siv_can_{direction}"](length):
            raise _key_refused(f"AES-SIV {direction}", length, _SIV_KEY_LENGTHS)
        parts = _ordered_parts(associated_data, _SIV_MAX_AD)
        count = len(parts)
        return key, length, parts, count, *_input(text)

    def siv_seal(self, key: bytes, associated_data: Sequence[bytes],
                 plaintext: bytes) -> tuple[bytes, bytes]:
        """Return ciphertext and the detached 16-byte IV. Empty components count."""
        args = self._siv_packet("seal", key, associated_data, plaintext)
        return self._seal_packet("siv_seal", args, _SIV_TAG_LENGTH)

    def siv_open(self, key: bytes, associated_data: Sequence[bytes], ciphertext: bytes,
                 tag: bytes) -> bytes:
        """Authenticate ordered components and ciphertext. A mismatch raises ValueError."""
        return self._siv_open(key, associated_data, ciphertext, tag)

    def siv_open_into(self, key: _BytesLike, associated_data: Sequence[_BytesLike],
                      ciphertext: _BytesLike, tag: _BytesLike, output: bytearray) -> int:
        """Like siv_open(), writing the plaintext into output and returning its length."""
        return self._siv_open(key, associated_data, ciphertext, tag, output)

    def _siv_open(self, key, associated_data, ciphertext, tag, destination=None):
        args = self._siv_packet("open", key, associated_data, ciphertext)
        if _input(tag)[1] != _SIV_TAG_LENGTH:
            raise ValueError("AES-SIV requires a 16-byte tag")
        return self._open_packet("siv_open", args, tag, destination)

    def _seal_packet(self, operation, args, tag_length):
        size = args[-1]  # Both packet forms end in the text span.
        with _temporary_output(size) as output, _temporary_output(tag_length) as tag:
            _check_lengths(self._ops[operation](*args, output, size, tag, tag_length), operation)
            return bytes(output), bytes(tag)

    def _open_packet(self, operation, args, tag, destination=None):
        tag, tag_length = _input(tag)
        size = args[-1]
        target = None if destination is None else _room(destination, size)
        with _temporary_output(size) as output:
            status = self._ops[operation](*args, tag, tag_length, output, size)
            if status == Status.INVALID:
                raise ValueError("authentication failed")
            _check_lengths(status, operation)
            return _result(output, size, target)
