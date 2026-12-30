# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run GlobalPlatform SCP01 or SCP02 with an installed ABI 4 library.

For explicit initiation, use the challenges from one INITIALIZE UPDATE
exchange. Implicit SCP02 initiation uses the sequence counter and application
AID. Keep each Host or Card in a with block and close it on transport failure.
"""
from typing import Any
import ctypes as ffi
from dataclasses import dataclass, field
from enum import IntEnum

from ._session import (
    _strict_enums, Command, Proof, _NativeSession, _StatusError, _Span, _Workspace, _bind_library,
    _buffer_view, _input, _check_layouts, _output_bytes, _temporary_output, _unsigned, StrPath,
)

__all__ = [
    "Card",
    "Challenges",
    "Command",
    "Configuration",
    "Host",
    "Proof",
    "Protocol",
    "ScpTdea",
    "ScpTdeaError",
    "SessionKeys",
]


class Protocol(IntEnum):
    """The protocol selected by the card."""

    SCP01 = 1
    SCP02 = 2


@dataclass(frozen=True)
class Configuration:
    """Implementation option and static keys. SCP02 uses the data encryption key."""

    protocol: Protocol
    implementation: int
    """Implementation option byte reported by the card for the selected protocol."""
    encryption: bytes = field(repr=False)
    mac: bytes = field(repr=False)
    data_encryption: bytes = field(default=b"", repr=False)
    """Static SCP02 data encryption key. Leave empty for SCP01."""

    def __post_init__(self) -> None:
        if not isinstance(self.protocol, Protocol):
            raise TypeError("expected a Protocol")
        _unsigned(self.implementation, 255)
        for key in (self.encryption, self.mac, self.data_encryption):
            _input(key)


@dataclass(frozen=True)
class Challenges:
    """Explicit host and card challenges, with the SCP02 sequence counter."""

    host: bytes
    card: bytes
    sequence_counter: bytes = b""
    """SCP02 sequence counter from the same exchange as the card challenge."""

    def __post_init__(self) -> None:
        for value in (self.host, self.card, self.sequence_counter):
            _input(value)


class ScpTdeaError(_StatusError):
    """A native failure with its operation name and host ABI status."""

    _label = "SCP TDEA"


class _Configuration(ffi.Structure):
    _fields_ = [
        ("protocol", ffi.c_uint32), ("role", ffi.c_uint32), ("implementation", ffi.c_uint8),
        ("encryption_key", _Span), ("mac_key", _Span), ("data_encryption_key", _Span),
    ]


class _Challenges(ffi.Structure):
    _fields_ = [("host", _Span), ("card", _Span), ("sequence_counter", _Span),
                ("application_aid", _Span)]


class _Command(ffi.Structure):
    _fields_ = [("cla", ffi.c_uint8), ("ins", ffi.c_uint8), ("p1", ffi.c_uint8),
                ("p2", ffi.c_uint8), ("data", _Span)]

    @classmethod
    def borrow(cls, command):
        if not isinstance(command, Command):
            raise TypeError("expected a Command")
        return cls(command.cla, command.instruction, command.p1, command.p2,
                   _Span.consume(command.data))

    def read(self, output):
        # The native command borrows the output until this method returns.
        length = self.data.length
        if length and ffi.cast(self.data.data, ffi.c_void_p).value != ffi.addressof(output):
            raise RuntimeError("unexpected native command data address")
        return Command(self.cla, self.ins, self.p1, self.p2, _output_bytes(output, length))


def _signatures():
    size = ffi.c_size_t
    identifier = ffi.c_uint32
    status = ffi.c_int32
    workspace = ffi.POINTER(_Workspace)
    command = ffi.POINTER(_Command)
    short = ffi.c_uint16
    byte = ffi.c_uint8
    written = ffi.POINTER(size)
    return {
        "scp_tdea_implementation_check": (status, [identifier, byte]),
        "scp_tdea_session_size": (size, [identifier]),
        "scp_tdea_session_alignment": (size, [identifier]),
        "scp_tdea_session_clear": (status, [workspace]),
        "scp_tdea_session_abort": (status, [workspace]),
        "scp02_derive_card_challenge": (status, [workspace, _Span, _Span, _Workspace]),
        "scp_tdea_derive_keys": (
            status, [workspace, ffi.POINTER(_Configuration), ffi.POINTER(_Challenges)],
        ),
        "scp_tdea_cryptogram": (status, [workspace, identifier, ffi.POINTER(_Challenges), _Workspace]),
        "scp_tdea_verify_cryptogram": (status, [workspace, identifier, ffi.POINTER(_Challenges), _Span]),
        "scp_tdea_session_init": (
            status, [workspace, ffi.POINTER(_Configuration), ffi.POINTER(_Challenges)],
        ),
        "scp_tdea_card_cryptogram": (status, [workspace, _Workspace]),
        "scp_tdea_host_verify": (status, [workspace, _Span]),
        "scp_tdea_host_external_command": (
            status, [workspace, byte, byte, _Workspace, command],
        ),
        "scp_tdea_host_external_finish": (status, [workspace, short]),
        "scp_tdea_card_external_accept": (status, [workspace, command]),
        "scp_tdea_command_protect": (status, [workspace, command, _Workspace, written]),
        "scp_tdea_command_unprotect": (status, [workspace, _Span, _Workspace, command]),
        "scp02_response_protect": (status, [workspace, command, _Span, short, _Workspace, written]),
        "scp02_response_unprotect": (
            status, [workspace, command, _Span, _Workspace, written, ffi.POINTER(short)],
        ),
        "scp02_begin_rmac": (status, [workspace, command]),
        "scp02_card_end_rmac": (status, [workspace, command, _Workspace]),
        "scp02_host_end_rmac": (status, [workspace, command, short, _Span]),
    }


_SIGNATURES = _signatures()


@_strict_enums
class ScpTdea:
    """Load a trusted ABI 4 library for SCP01 and SCP02 exchanges."""

    def __init__(self, path: StrPath) -> None:
        bind = _bind_library(path)
        _check_layouts(bind, [(9, _Configuration), (10, _Challenges), (11, _Command)])
        self._operations = {
            name.removeprefix("scp_tdea_").removeprefix("scp02_"): bind(name, result, *args)
            for name, (result, args) in _SIGNATURES.items()
        }
        self._size = self._operations.pop("session_size")
        self._alignment = self._operations.pop("session_alignment")

    def supports_implementation(self, protocol: Protocol, implementation: int) -> bool:
        """Check the card's implementation byte for this protocol."""
        if not isinstance(protocol, Protocol):
            raise TypeError("expected a Protocol")
        return not self._operations["implementation_check"](protocol, _unsigned(implementation, 255))

    def supports(self, protocol: Protocol) -> bool:
        """Check whether the library provides storage for the protocol."""
        if not isinstance(protocol, Protocol):
            raise TypeError("expected a Protocol")
        return bool(self._size(protocol))

    def derive_card_challenge(self, command_mac_key: bytes, application_aid: bytes) -> bytes:
        """Derive a six-byte SCP02 pseudorandom card challenge."""
        with _Storage(self, Protocol.SCP02) as scratch:
            return scratch._fixed("derive_card_challenge", 6, _Span.consume(command_mac_key),
                                  _Span.consume(application_aid))

    def derive_keys(self, configuration: Configuration, challenges: Challenges) -> "SessionKeys":
        """Return SessionKeys for the given implementation and challenge pair.

        Use a with block to wipe the derived keys when the proof checks finish.
        """
        return SessionKeys(self, configuration, challenges)

    def begin_host(self, configuration: Configuration, challenges: Challenges, card_cryptogram: bytes) -> "Host":
        """Check the INITIALIZE UPDATE cryptogram and return a Host.

        Use the card's reported implementation option and the challenges from
        the same exchange. On success call external_authenticate() and pass
        the response status to finish_external_authentication().
        """
        return Host(self, configuration, _explicit(challenges), _Span.consume(card_cryptogram))

    def begin_card(self, configuration: Configuration, challenges: Challenges) -> "tuple[Card, bytes]":
        """Return (card, cryptogram) for an explicit INITIALIZE UPDATE exchange.

        Send the eight-byte cryptogram and verify the next command with
        card.accept_external_authentication() before processing protected data.
        """
        card = Card(self, configuration, _explicit(challenges))
        try:
            return card, card._fixed("card_cryptogram", 8)
        except BaseException:
            card.close()
            raise

    def begin_implicit_host(self, configuration: Configuration, sequence_counter: bytes,
                            application_aid: bytes) -> "Host":
        """Return a Host for implicit SCP02 initiation with the counter and application AID."""
        return Host(self, configuration, _implicit(configuration, sequence_counter, application_aid), None)

    def begin_implicit_card(self, configuration: Configuration, sequence_counter: bytes,
                            application_aid: bytes) -> "Card":
        """Return a Card for implicit SCP02 initiation with the counter and application AID."""
        return Card(self, configuration, _implicit(configuration, sequence_counter, application_aid))


def _explicit(challenges):
    if not isinstance(challenges, Challenges):
        raise TypeError("expected Challenges")
    return _Challenges(_Span.consume(challenges.host), _Span.consume(challenges.card),
                       _Span.consume(challenges.sequence_counter), _Span())


def _implicit(configuration, sequence_counter, application_aid):
    if not isinstance(configuration, Configuration):
        raise TypeError("expected a Configuration")
    if configuration.protocol != Protocol.SCP02:
        raise ValueError("implicit initiation requires SCP02")
    return _Challenges(_Span(), _Span(), _Span.consume(sequence_counter), _Span.consume(application_aid))


class _Storage(_NativeSession):
    _protocol = "SCP01/SCP02"
    _error = ScpTdeaError

    def __init__(self, library: "ScpTdea", protocol: "Protocol") -> None:
        self._open(library, protocol)

    def _fixed(self, operation, size, *args):
        with _temporary_output(size) as output:
            self._call(operation, *args, _buffer_view(output))
            return bytes(output)


def _configuration(configuration, role):
    return _Configuration(configuration.protocol, role, configuration.implementation,
                          _Span.consume(configuration.encryption), _Span.consume(configuration.mac),
                          _Span.consume(configuration.data_encryption))


@_strict_enums
class SessionKeys(_Storage):
    """Standalone session keys for explicit authentication proofs."""

    def __init__(self, library: "ScpTdea", configuration: "Configuration", challenges: "Challenges") -> None:
        if not isinstance(configuration, Configuration):
            raise TypeError("expected a Configuration")
        super().__init__(library, configuration.protocol)
        try:
            self._call("derive_keys", ffi.byref(_configuration(configuration, 0)), ffi.byref(_explicit(challenges)))
        except BaseException:
            self.close()
            raise

    def cryptogram(self, sender: Proof, challenges: Challenges) -> bytes:
        """Compute the eight-byte proof for the specified sender."""
        if not isinstance(sender, Proof):
            raise TypeError("expected a Proof sender")
        return self._fixed("cryptogram", 8, sender, ffi.byref(_explicit(challenges)))

    def verify(self, sender: Proof, challenges: Challenges, proof: bytes) -> bool:
        """Return False for a mismatched proof. Invalid inputs raise an exception."""
        if not isinstance(sender, Proof):
            raise TypeError("expected a Proof sender")
        return self._call("verify_cryptogram", sender, ffi.byref(_explicit(challenges)),
                          _Span.consume(proof), allow_invalid=True)


class _Session(_Storage):
    _role: int

    def abort(self) -> None:
        """Wipe session keys and reject further messages."""
        self._call("session_abort")

    def __init__(self, library: "ScpTdea", configuration: "Configuration", challenges: Any, peer: Any = None) -> None:
        if not isinstance(configuration, Configuration):
            raise TypeError("expected a Configuration")
        native = _configuration(configuration, self._role)
        super().__init__(library, configuration.protocol)
        try:
            self._call("session_init", ffi.byref(native), ffi.byref(challenges))
            if peer is not None:
                self._call("host_verify", peer)
        except BaseException:
            self.close()
            raise

    def _command(self, operation, capacity, *args):
        command = _Command()
        with _temporary_output(capacity) as output:
            self._call(operation, *args, _buffer_view(output), ffi.byref(command))
            return command.read(output)

    def _protect(self, operation, capacity, *args):
        written = ffi.c_size_t()
        with _temporary_output(capacity) as output:
            self._call(operation, *args, _buffer_view(output), ffi.byref(written))
            return _output_bytes(output, written.value)

    def begin_rmac(self, command: Command) -> None:
        """Apply the unprotected SCP02 BEGIN R-MAC command once it has completed with 9000.

        Its response carries no R-MAC, so response protection starts with the next command.
        """
        self._call("begin_rmac", ffi.byref(_Command.borrow(command)))


@_strict_enums
class Host(_Session):
    """Host session returned by ScpTdea. Use a with block for cleanup."""

    _role = 1

    def external_authenticate(self, cla: int, security_level: int) -> Command:
        """Build EXTERNAL AUTHENTICATE for an explicit session."""
        return self._command("host_external_command", 16, _unsigned(cla, 255),
                             _unsigned(security_level, 255))

    def finish_external_authentication(self, status_word: int) -> None:
        """Process the card's EXTERNAL AUTHENTICATE status word."""
        self._call("host_external_finish", _unsigned(status_word, 65535))

    def protect_command(self, command: Command) -> bytes:
        """Return the protected short APDU up to and including its data field.

        Append Le separately when required. Keep the original command for response
        authentication and send the protected bytes only once.
        """
        return self._protect("command_protect", 260, ffi.byref(_Command.borrow(command)))

    def unprotect_response(self, command: Command, response: bytes) -> "tuple[bytes, int]":
        """Return (data, status_word) after verifying the complete SCP02 response.

        Supply the corresponding command and the received response including SW1
        and SW2. The returned data excludes the status bytes.
        """
        received = _Span.consume(response)
        written, status = ffi.c_size_t(), ffi.c_uint16()
        with _temporary_output(received.length) as output:
            self._call("response_unprotect", ffi.byref(_Command.borrow(command)), received,
                       _buffer_view(output), ffi.byref(written), ffi.byref(status))
            return _output_bytes(output, written.value), status.value

    def finish_rmac(self, command: Command, status_word: int, received_mac: bytes) -> None:
        """Verify the SCP02 END R-MAC response before ending protection."""
        self._call("host_end_rmac", ffi.byref(_Command.borrow(command)),
                   _unsigned(status_word, 65535), _Span.consume(received_mac))


@_strict_enums
class Card(_Session):
    """Card session returned by ScpTdea. Use a with block for cleanup."""

    _role = 2

    def accept_external_authentication(self, command: Command) -> None:
        """Verify the explicit EXTERNAL AUTHENTICATE command."""
        self._call("card_external_accept", ffi.byref(_Command.borrow(command)))

    def unprotect_command(self, apdu: bytes) -> Command:
        """Authenticate and decode the short APDU without Le."""
        received = _Span.consume(apdu)
        return self._command("command_unprotect", received.length, received)

    def protect_response(self, command: Command, status_word: int, data: bytes) -> bytes:
        """Protect an SCP02 response and append its status word."""
        payload = _Span.consume(data)
        # Allow for the optional eight-byte R-MAC and two-byte status word.
        return self._protect("response_protect", payload.length + 10,
                             ffi.byref(_Command.borrow(command)), payload,
                             _unsigned(status_word, 65535))

    def end_rmac(self, command: Command) -> bytes:
        """End SCP02 response protection and return the current R-MAC."""
        return self._fixed("card_end_rmac", 8, ffi.byref(_Command.borrow(command)))
