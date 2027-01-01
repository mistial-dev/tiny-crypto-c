# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""PIV secure messaging."""
from collections.abc import Callable
import ctypes as ffi
import os
from enum import IntEnum
from typing import Any, NamedTuple

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import (
    Status, TinyCryptoError, _CallbackGuard, _NativeSession, _Span, _Workspace, _output_bytes,
    _strict_enums, _temporary_output, _unsigned, EntropySource,
)
from ._core import ParseLimits, _CryptoBase, _check, _entropy_source, _native_error, _parse_limits
from .piv import PivObjectProfile, PivPinPolicy, PivPinPreference


class PivSmSuite(IntEnum):
    """Secure messaging cipher suite negotiated for this PIV connection."""

    CS2 = _Host.PIV_SM_CS2
    CS7 = _Host.PIV_SM_CS7


class PivSmState(IntEnum):
    """Session phase. A PENDING session expects a response to its last protected command."""

    IDLE = _Host.PIV_SM_IDLE
    ESTABLISHING = _Host.PIV_SM_ESTABLISHING
    READY = _Host.PIV_SM_READY
    PENDING = _Host.PIV_SM_PENDING
    """Complete the outstanding protected exchange before starting another command."""


class PivSmAuthenticationError(TinyCryptoError, ValueError):
    """Key confirmation or response authentication failed. Start a new session."""


class PivSmPeer(NamedTuple):
    """Original card response. Authenticate it before trusting the certificate."""

    certificate: bytes
    nonce: bytes
    cryptogram: bytes
    card_control: int


class PivLinkDiscovery(NamedTuple):
    """Discovery fields and whether the exchange used secure messaging."""

    aid: bytes
    policy: PivPinPolicy
    preference: PivPinPreference
    secured: bool


class PivVciMode(IntEnum):
    """Select paired access or the card's explicitly supported pairing-free virtual contact mode."""

    PAIRED = _Native.PIV_VCI_PAIRED
    WITHOUT_PAIRING = _Native.PIV_VCI_WITHOUT_PAIRING


@_strict_enums
class _PivSecureMixin:
    _guard: _CallbackGuard
    _call: Callable[..., Any]

    def sm_key_request(self, suite: PivSmSuite, host_id: bytes, *, entropy: EntropySource = os.urandom) -> PivSmPeer:
        """Send the host point. The link retains the response for authentication."""
        if not isinstance(suite, PivSmSuite) or not callable(entropy):
            raise TypeError("expected a PivSmSuite and a callable entropy source")
        source = _entropy_source(entropy, self._guard)
        written = ffi.c_size_t()
        peer = (ffi.c_ubyte * _Host.PIV_PEER_BYTES)()
        self._call("piv_sm_key_request", suite, _Span.borrow(host_id), ffi.byref(source),
                   _sm_output(peer), ffi.byref(written))
        data = bytes(peer[:written.value])
        tag = 17 if suite == PivSmSuite.CS2 else 25
        return PivSmPeer(data[tag + 16:], data[1:tag], data[tag:tag + 16], data[0])

    def sm_authenticate_response(self, signer: bytes, limits: ParseLimits, *,
                                 intermediate: bytes = b"", expected_uuid: bytes = b"") -> int:
        """Confirm the retained peer under a validated signing certificate. Return remaining work."""
        bounds, work = _parse_limits(limits)
        self._call("piv_sm_authenticate_response", _Span.borrow(signer), _Span.borrow(intermediate),
                   _Span.borrow(expected_uuid), bounds, ffi.byref(work))
        return work.value

    def secure(self) -> None:
        """Enable protected commands after successful key confirmation."""
        self._call("piv_link_secure")

    def unsecure(self) -> None:
        """End the session and explicitly return to plain commands."""
        self._call("piv_link_unsecure")

    def sm_peer_matches(self, certificate: bytes) -> bool:
        """Check the complete card CVC against the secured link.

        A link without secure messaging has no peer and returns False."""
        return self._call("piv_link_sm_peer_matches", _Span.borrow(certificate), allow_invalid=True,
                          no_match=Status.STATE)

    def discovery_get(self, profile: PivObjectProfile) -> PivLinkDiscovery:
        """Read policy on the selected application. Check secured before relying on it."""
        if not isinstance(profile, PivObjectProfile):
            raise TypeError("expected a PivObjectProfile")
        row = (ffi.c_ubyte * _Host.PIV_POLICY_BYTES)()
        self._call("piv_discovery_get", profile, _sm_output(row))
        return PivLinkDiscovery(bytes(row[:11]), PivPinPolicy(row[11]),
                                PivPinPreference(row[12]), bool(row[13]))

    def vci_establish(self, pairing_code: bytes = b"") -> PivVciMode:
        """Use the secured Discovery Object from this session. Supply eight digits if required."""
        mode = ffi.c_uint32()
        self._call("piv_vci_establish", _Span.consume(pairing_code), ffi.byref(mode))
        return PivVciMode(mode.value)


class PivSmMessage(NamedTuple):
    """Protected data and its detached authentication tag for one secure messaging exchange."""

    ciphertext: bytes
    tag: bytes


def _sm_output(buffer):
    return _Workspace(ffi.addressof(buffer), len(buffer))


@_strict_enums
class PivSmSession(_NativeSession):
    """Own one PIV session. The caller supplies authenticated keys and protocol framing."""

    _protocol = "PIV secure messaging"
    _clear_operation = "piv_sm_clear"

    def __init__(self, crypto: "_CryptoBase") -> None:
        size = crypto._ops["piv_sm_workspace_size"]()
        alignment = crypto._ops["piv_sm_workspace_alignment"]()
        if not size or not alignment:
            raise NotImplementedError("PIV secure messaging unavailable in this build")
        self._allocate(crypto._ops, size, alignment)

    def _error(self, operation, status):
        if status == Status.AUTH:
            return PivSmAuthenticationError("PIV authentication failed")
        if status == Status.INVALID:
            return ValueError("invalid PIV secure messaging data")
        if status == Status.ENTROPY:
            return RuntimeError("PIV entropy source failed")
        if status == Status.STATE:
            return RuntimeError(f"wrong session state for {operation}")
        return _native_error(status, operation)

    @property
    def state(self) -> PivSmState:
        """Read the current session phase before continuing the exchange."""
        value = ffi.c_uint32()
        self._call("piv_sm_get_state", ffi.byref(value))
        return PivSmState(value.value)

    def clear(self) -> None:
        """Wipe keys and return to IDLE, retaining storage for a new exchange."""
        self._call("piv_sm_clear")

    def begin(self, suite: PivSmSuite, host_id: bytes, *, entropy: EntropySource = os.urandom) -> bytes:
        """Generate a fresh ephemeral public point for this eight-byte host ID."""
        if not isinstance(suite, PivSmSuite) or not callable(entropy):
            raise TypeError("expected a PivSmSuite and a callable entropy source")
        source = _entropy_source(entropy, self._guard)
        with _temporary_output(65 if suite == PivSmSuite.CS2 else 97) as output:
            self._call("piv_sm_begin", suite, _Span.consume(host_id), ffi.byref(source),
                       _sm_output(output))
            return bytes(output)

    def finish(self, certificate: bytes, nonce: bytes, cryptogram: bytes, *,
               card_control: int, authenticated_key: bytes) -> None:
        """Confirm the received fields using the public key already verified for this CVC."""
        self._call("piv_sm_finish", _Span.consume(certificate), _Span.consume(nonce),
                   _Span.consume(cryptogram), _unsigned(card_control, 255),
                   _Span.consume(authenticated_key))

    def peer_matches(self, certificate: bytes) -> bool:
        """Check for the exact CVC bound into a live exchange. Without one the result is False."""
        return self._call("piv_sm_peer_matches", _Span.consume(certificate), allow_invalid=True,
                          no_match=Status.STATE)

    def ciphertext_size(self, length: int) -> int:
        """Return the padded length, including a full padding block for nonempty aligned data."""
        size = ffi.c_size_t()
        length = _unsigned(length, ffi.c_size_t(-1).value)
        _check(self._operations["piv_sm_ciphertext_size"](length, ffi.byref(size)), "PIV ciphertext")
        return size.value

    def protect(self, plaintext: bytes, *, prefix: bytes, suffix: bytes) -> PivSmMessage:
        """Authenticate prefix, generated ciphertext and suffix in that order."""
        data = _Span.consume(plaintext)
        with _temporary_output(self.ciphertext_size(data.length)) as output, _temporary_output(8) as tag:
            self._call("piv_sm_protect", data, _Span.consume(prefix), _Span.consume(suffix),
                       _sm_output(output), _sm_output(tag))
            return PivSmMessage(bytes(output), bytes(tag))

    def unprotect(self, ciphertext: bytes, tag: bytes, *, prefix: bytes, suffix: bytes) -> bytes:
        """Verify the protected response and return only authenticated plaintext."""
        data = _Span.consume(ciphertext)
        written = ffi.c_size_t()
        with _temporary_output(data.length) as output:
            self._call("piv_sm_unprotect", data, _Span.consume(prefix), _Span.consume(suffix),
                       _Span.consume(tag), _sm_output(output), ffi.byref(written))
            return _output_bytes(output, written.value)


@_strict_enums
class _PivSmMethods(_CryptoBase):
    """Crypto methods for pIV secure messaging."""

    def piv_sm(self) -> PivSmSession:
        """Allocate a PIV secure messaging session. Use it as a context manager."""
        return PivSmSession(self)
