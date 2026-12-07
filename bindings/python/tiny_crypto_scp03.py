# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""GlobalPlatform SCP03 sessions over the installed tiny-crypto-c host ABI."""

import ctypes as ffi
from dataclasses import dataclass

from _tiny_crypto_session import (
    Command, _SecureSession, _Span, _Workspace, _bind_library, _buffer_view, _bytes, _check_layouts,
    _messaging_operations, _unsigned,
)


@dataclass(frozen=True)
class Configuration:
    """Reusable SCP03 parameters and provisioned keys."""

    implementation: int
    encryption: bytes
    mac: bytes

    def __post_init__(self):
        _unsigned(self.implementation, 255)
        if len(_bytes(self.encryption)) != len(_bytes(self.mac)):
            raise ValueError("SCP03 keys must have matching widths")


class _Configuration(ffi.Structure):
    _fields_ = [
        ("implementation", ffi.c_uint8), ("static_encryption", _Span), ("static_mac", _Span),
    ]


class _Challenges(ffi.Structure):
    _fields_ = [("host", _Span), ("card", _Span)]


class Scp03Error(RuntimeError):
    """A status returned by the native SCP03 implementation."""

    def __init__(self, operation, status):
        self.operation = operation
        self.status = status
        super().__init__(f"SCP03 {operation} failed with ABI status {status}")


class Scp03:
    """Load one installed host library for use by SCP03 sessions."""

    def __init__(self, library_path):
        bind = _bind_library(library_path)
        size, pointer = ffi.c_size_t, ffi.c_void_p
        status, byte, short = ffi.c_int32, ffi.c_uint8, ffi.c_uint16
        workspace, count = ffi.POINTER(_Workspace), ffi.POINTER(size)
        configuration, challenges = ffi.POINTER(_Configuration), ffi.POINTER(_Challenges)
        _check_layouts(bind, ((1, _Span), (7, _Configuration), (8, _Challenges)))

        self._size = bind("scp03_session_size", size, size)
        self._alignment = bind("scp03_session_alignment", size, size)
        self._operations = {
            "host_begin": bind(
                "scp03_host_begin", status, workspace, configuration, challenges, ffi.POINTER(_Span),
            ),
            "card_begin": bind(
                "scp03_card_begin", status, workspace, configuration, challenges, workspace, count,
            ),
            "session_clear": bind("scp03_session_clear", status, workspace),
            "session_abort": bind("scp03_session_abort", status, workspace),
            "begin_rmac": bind("scp03_session_begin_rmac", status, workspace, byte),
            "end_rmac": bind("scp03_session_end_rmac", status, workspace),
            "external_command": bind(
                "scp03_host_external_command", status, workspace, byte, byte, workspace, count,
            ),
            "external_accept": bind(
                "scp03_card_external_accept", status, workspace, byte, byte, byte, byte,
                pointer, size,
            ),
            "external_finish": bind("scp03_host_external_finish", status, workspace, short),
        }
        self._operations.update(_messaging_operations(bind, "scp03"))

    @staticmethod
    def _inputs(configuration, host, card):
        native = _Configuration(configuration.implementation, _Span.borrow(configuration.encryption),
                                _Span.borrow(configuration.mac))
        challenges = _Challenges(_Span.borrow(host), _Span.borrow(card))
        if len(host) != len(card) or len(host) not in (8, 16):
            raise ValueError("SCP03 challenges must have matching widths of 8 or 16 bytes")
        return native, challenges

    def begin_host(self, configuration, host_challenge, card_challenge, card_cryptogram):
        """Verify INITIALIZE UPDATE and prepare the host for EXTERNAL AUTHENTICATE."""
        native, challenges = self._inputs(configuration, host_challenge, card_challenge)
        peer = _Span.borrow(card_cryptogram)
        return Session(self, "host_begin", native, challenges, ffi.byref(peer))

    def begin_card(self, configuration, host_challenge, card_challenge):
        """Return a session and its INITIALIZE UPDATE cryptogram."""
        configuration, challenges = self._inputs(configuration, host_challenge, card_challenge)
        output = ffi.create_string_buffer(challenges.card.length)
        written = ffi.c_size_t()
        session = Session(self, "card_begin", configuration, challenges,
                          ffi.byref(_buffer_view(output)), ffi.byref(written))
        return session, bytes(output[:written.value])


class Session(_SecureSession):
    """An SCP03 session. Use a with block to wipe its storage on exit."""

    _protocol = "SCP03"
    _error = Scp03Error

    def __init__(self, library, operation, configuration, challenges, *args):
        self._challenge_length = challenges.host.length
        self._open(library, configuration.static_encryption.length)
        try:
            self._call(operation, ffi.byref(configuration), ffi.byref(challenges), *args)
        except BaseException:
            self.close()
            raise

    def external_authenticate(self, cla, security_level):
        """Return the host's EXTERNAL AUTHENTICATE command."""
        cla, security_level = _unsigned(cla, 255), _unsigned(security_level, 255)
        output = ffi.create_string_buffer(2 * self._challenge_length)
        written = ffi.c_size_t()
        self._call("external_command", cla, security_level, ffi.byref(_buffer_view(output)),
                   ffi.byref(written))
        return Command(cla, 0x82, security_level, 0, bytes(output[:written.value]))

    def accept_external_authentication(self, command):
        """Verify EXTERNAL AUTHENTICATE and activate the card session."""
        self._call("external_accept", command.cla, command.instruction, command.p1, command.p2,
                   command.data, len(command.data))

    def finish_external_authentication(self, status_word):
        """Activate the host session after the card's empty response."""
        self._call("external_finish", _unsigned(status_word, 65535))


    def begin_rmac(self, response_security):
        """Enable local response MAC (0x10) or response encryption and MAC (0x30)."""
        self._call("begin_rmac", _unsigned(response_security, 255))

    def end_rmac(self):
        """Restore the response security from EXTERNAL AUTHENTICATE."""
        self._call("end_rmac")
