# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the installed C ABI from Python, Rust, and .NET."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

SHA256, P192, P256, P384 = 3, 192, 256, 384
OK, ARGUMENT, LIMIT, UNSUPPORTED, INVALID = range(5)
LIBRARY_NAME = "tiny-crypto-c-ffi"
CLIENTS = Path(__file__).resolve().parent

# RFC 6979 A.2.5, P-256 and SHA-256, message "sample". The point has the
# SEC 1 uncompressed prefix and the signature is the concatenation of r and s.
PUBLIC_KEY = (
    "04"
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
)
DIGEST = "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf"
SIGNATURE = (
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
)
EMPTY_DIGEST = bytes.fromhex(
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)


class Workspace(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("capacity", ctypes.c_size_t)]


SCP11_AUTHORIZE = ctypes.CFUNCTYPE(
    ctypes.c_int32, ctypes.c_void_p, *([ctypes.c_uint8] * 4),
    ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
)


class Scp11Policy(ctypes.Structure):
    _fields_ = [("authorize", SCP11_AUTHORIZE), ("context", ctypes.c_void_p)]


class ByteSpan(ctypes.Structure):
    _fields_ = [("data", ctypes.POINTER(ctypes.c_uint8)), ("length", ctypes.c_size_t)]


class Scp11AuthCommand(ctypes.Structure):
    _fields_ = [
        ("curve", ctypes.c_uint32), ("variant", ctypes.c_uint32), ("key_version", ctypes.c_uint8),
        ("key_usage", ctypes.c_uint8), ("key_length", ctypes.c_uint8), ("host_id", ByteSpan),
        ("ca_klcc_id", ByteSpan), ("ephemeral_public", ByteSpan),
    ]


class Scp11Configuration(ctypes.Structure):
    _fields_ = [
        ("curve", ctypes.c_uint32), ("mode", ctypes.c_uint32), ("work_units", ctypes.c_uint32),
        ("key_version", ctypes.c_uint8), ("sin_or_group", ByteSpan), ("sdin", ByteSpan),
    ]


class Scp11HostRequest(ctypes.Structure):
    _fields_ = [
        ("status_word", ctypes.c_uint16), ("command", ByteSpan), ("response", ByteSpan),
        ("trusted_card", ByteSpan), ("static_private", ByteSpan), ("ephemeral_private", ByteSpan),
    ]


class Scp11CardRequest(ctypes.Structure):
    _fields_ = [
        ("command", ByteSpan), ("trusted_host", ByteSpan), ("static_private", ByteSpan),
        ("ephemeral_private", ByteSpan), ("card_public", ByteSpan),
    ]


class Scp03Configuration(ctypes.Structure):
    _fields_ = [
        ("implementation", ctypes.c_uint8), ("static_encryption", ByteSpan), ("static_mac", ByteSpan),
    ]


class Scp03Challenges(ctypes.Structure):
    _fields_ = [("host", ByteSpan), ("card", ByteSpan)]


class TdeaConfiguration(ctypes.Structure):
    _fields_ = [
        ("protocol", ctypes.c_uint32), ("role", ctypes.c_uint32), ("implementation", ctypes.c_uint8),
        ("encryption_key", ByteSpan), ("mac_key", ByteSpan), ("data_encryption_key", ByteSpan),
    ]


class TdeaChallenges(ctypes.Structure):
    _fields_ = [("host", ByteSpan), ("card", ByteSpan), ("sequence_counter", ByteSpan),
                ("application_aid", ByteSpan)]


class TdeaCommand(ctypes.Structure):
    _fields_ = [("cla", ctypes.c_uint8), ("ins", ctypes.c_uint8), ("p1", ctypes.c_uint8),
                ("p2", ctypes.c_uint8), ("data", ByteSpan)]


def span(buffer):
    return ByteSpan(buffer, len(buffer))


def workspace_view(buffer):
    return Workspace(ctypes.addressof(buffer), ctypes.sizeof(buffer))


def check_scp_layouts(library):
    records = (ByteSpan, Scp11AuthCommand, Scp11Configuration, Scp11HostRequest,
               Scp11CardRequest, Scp11Policy, Scp03Configuration, Scp03Challenges, TdeaConfiguration, TdeaChallenges,
               TdeaCommand)
    layout = library.TC_FFI_scp_layout_matches
    for record, struct in enumerate(records, start=1):
        offsets = (ctypes.c_size_t * len(struct._fields_))(
            *(getattr(struct, field).offset for field, _ in struct._fields_)
        )
        expect(f"secure channel {struct.__name__} layout",
               layout(record, ctypes.sizeof(struct), offsets, len(offsets)), 1)
        expect(f"secure channel {struct.__name__} size mismatch",
               layout(record, ctypes.sizeof(struct) + 1, offsets, len(offsets)), 0)
        expect(f"secure channel {struct.__name__} missing offsets",
               layout(record, ctypes.sizeof(struct), offsets, len(offsets) - 1), 0)
        offsets[-1] += 1
        expect(f"secure channel {struct.__name__} offset mismatch",
               layout(record, ctypes.sizeof(struct), offsets, len(offsets)), 0)
    expect("unknown secure channel layout", layout(999, 0, None, 0), 0)


def configure_abi(library):
    byte_pointer = ctypes.POINTER(ctypes.c_uint8)
    size = ctypes.c_size_t
    identifier = ctypes.c_uint32
    status = ctypes.c_int32
    workspace = ctypes.POINTER(Workspace)
    command = ctypes.POINTER(TdeaCommand)
    short = ctypes.c_uint16
    byte = ctypes.c_uint8
    written = ctypes.POINTER(size)
    signatures = {
        "TC_FFI_scp_tdea_session_size": (size, [identifier]),
        "TC_FFI_scp_tdea_session_alignment": (size, [identifier]),
        "TC_FFI_scp_tdea_session_clear": (status, [workspace]),
        "TC_FFI_scp02_derive_card_challenge": (status, [workspace, ByteSpan, ByteSpan, Workspace]),
        "TC_FFI_scp_tdea_session_init": (
            status, [workspace, ctypes.POINTER(TdeaConfiguration), ctypes.POINTER(TdeaChallenges)],
        ),
        "TC_FFI_scp_tdea_card_cryptogram": (status, [workspace, Workspace]),
        "TC_FFI_scp_tdea_host_verify": (status, [workspace, ByteSpan]),
        "TC_FFI_scp_tdea_host_external_command": (
            status, [workspace, byte, byte, Workspace, command],
        ),
        "TC_FFI_scp_tdea_host_external_finish": (status, [workspace, short]),
        "TC_FFI_scp_tdea_card_external_accept": (status, [workspace, command]),
        "TC_FFI_scp_tdea_command_protect": (status, [workspace, command, Workspace, written]),
        "TC_FFI_scp_tdea_command_unprotect": (status, [workspace, ByteSpan, Workspace, command]),
        "TC_FFI_scp02_response_protect": (status, [workspace, command, ByteSpan, short, Workspace, written]),
        "TC_FFI_scp02_response_unprotect": (
            status, [workspace, command, ByteSpan, Workspace, written, ctypes.POINTER(short)],
        ),
        "TC_FFI_scp02_begin_rmac": (status, [workspace, command]),
        "TC_FFI_scp02_card_end_rmac": (status, [workspace, command, Workspace]),
        "TC_FFI_scp02_host_end_rmac": (status, [workspace, command, short, ByteSpan]),
        "TC_FFI_scp11_message_capacity": (
            status, [ctypes.POINTER(Workspace), identifier, ctypes.c_uint16, size, ctypes.POINTER(size)],
        ),
        "TC_FFI_scp03_message_capacity": (
            status, [ctypes.POINTER(Workspace), identifier, ctypes.c_uint16, size, ctypes.POINTER(size)],
        ),

        "TC_FFI_abi_version": (identifier, []),
        "TC_FFI_workspace_layout_matches": (identifier, [size, size]),
        "TC_FFI_digest_size": (size, [identifier]),
        "TC_FFI_digest": (status, [identifier, byte_pointer, size, byte_pointer, size]),
        "TC_FFI_ecdsa_workspace_size": (size, [identifier]),
        "TC_FFI_ecdsa_workspace_alignment": (size, [identifier]),
        "TC_FFI_ecdsa_verify": (
            status, [identifier, byte_pointer, size, byte_pointer, size, byte_pointer, size,
                     ctypes.POINTER(Workspace)],
        ),
        "TC_FFI_scp11_auth_command": (
            status, [ctypes.POINTER(Scp11AuthCommand), ctypes.POINTER(Workspace),
                     ctypes.POINTER(size)],
        ),
        "TC_FFI_scp_layout_matches": (identifier, [identifier, size, ctypes.POINTER(size), size]),
        "TC_FFI_scp11_card_reply": (
            status, [ctypes.POINTER(Workspace), ctypes.POINTER(Workspace),
                     ctypes.POINTER(Scp11Configuration), ctypes.POINTER(Scp11CardRequest),
                     ctypes.POINTER(Scp11Policy), ctypes.POINTER(Workspace),
                     ctypes.POINTER(Workspace), ctypes.POINTER(size)],
        ),
        "TC_FFI_scp11_handshake_requirements": (
            status, [ctypes.POINTER(Scp11Configuration), ctypes.POINTER(ByteSpan),
                     ctypes.POINTER(size), ctypes.POINTER(size), ctypes.POINTER(size)],
        ),
        "TC_FFI_scp11_host_confirm": (
            status, [ctypes.POINTER(Workspace), ctypes.POINTER(Workspace),
                     ctypes.POINTER(Scp11Configuration), ctypes.POINTER(Scp11HostRequest),
                     ctypes.POINTER(Workspace)],
        ),
        "TC_FFI_osdp_sc_session_size": (size, []),
        "TC_FFI_osdp_sc_session_alignment": (size, []),
        "TC_FFI_osdp_sc_ciphertext_size": (status, [size, ctypes.POINTER(size)]),
        "TC_FFI_osdp_sc_clear": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_osdp_sc_uses_installation_key": (
            status, [ctypes.POINTER(Workspace), ctypes.POINTER(ctypes.c_uint8)],
        ),
        "TC_FFI_osdp_sc_acu_start": (
            status, [ctypes.POINTER(Workspace), identifier, ByteSpan, ByteSpan],
        ),
        "TC_FFI_osdp_sc_pd_start": (
            status, [ctypes.POINTER(Workspace), identifier, ByteSpan, ByteSpan, ByteSpan, Workspace],
        ),
        "TC_FFI_osdp_sc_acu_verify": (
            status, [ctypes.POINTER(Workspace), ByteSpan, ByteSpan, Workspace],
        ),
        "TC_FFI_osdp_sc_pd_complete": (
            status, [ctypes.POINTER(Workspace), ByteSpan, Workspace],
        ),
        "TC_FFI_osdp_sc_acu_complete": (status, [ctypes.POINTER(Workspace), ByteSpan]),
        "TC_FFI_osdp_sc_seal": (
            status, [ctypes.POINTER(Workspace), ByteSpan, ByteSpan, Workspace, Workspace],
        ),
        "TC_FFI_osdp_sc_open": (
            status, [ctypes.POINTER(Workspace), ByteSpan, ByteSpan, ByteSpan, Workspace,
                     ctypes.POINTER(size)],
        ),
        "TC_FFI_scp11_session_size": (size, [size]),
        "TC_FFI_scp11_session_alignment": (size, [size]),
        "TC_FFI_scp11_ec_workspace_size": (size, [identifier]),
        "TC_FFI_scp11_ec_workspace_alignment": (size, [identifier]),
        "TC_FFI_scp11_session_clear": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp03_session_size": (size, [size]),
        "TC_FFI_scp03_session_alignment": (size, [size]),
        "TC_FFI_scp03_host_begin": (
            status, [ctypes.POINTER(Workspace), ctypes.POINTER(Scp03Configuration),
                     ctypes.POINTER(Scp03Challenges), ctypes.POINTER(ByteSpan)],
        ),
        "TC_FFI_scp03_card_begin": (
            status, [ctypes.POINTER(Workspace), ctypes.POINTER(Scp03Configuration),
                     ctypes.POINTER(Scp03Challenges), ctypes.POINTER(Workspace),
                     ctypes.POINTER(size)],
        ),
        "TC_FFI_scp03_session_clear": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp03_session_begin_rmac": (status, [ctypes.POINTER(Workspace), ctypes.c_uint8]),
        "TC_FFI_scp03_session_end_rmac": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp03_session_abort": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp11_session_abort": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp03_host_external_command": (
            status, [ctypes.POINTER(Workspace), ctypes.c_uint8, ctypes.c_uint8,
                     ctypes.POINTER(Workspace), ctypes.POINTER(size)],
        ),
        "TC_FFI_scp03_card_external_accept": (
            status, [ctypes.POINTER(Workspace), ctypes.c_uint8, ctypes.c_uint8,
                     ctypes.c_uint8, ctypes.c_uint8, byte_pointer, size],
        ),
        "TC_FFI_scp03_host_external_finish": (
            status, [ctypes.POINTER(Workspace), ctypes.c_uint16],
        ),
        **{
            f"TC_FFI_{protocol}_command_{operation}": (
                status, [ctypes.POINTER(Workspace), byte_pointer, ctypes.c_uint8, ctypes.c_uint8,
                         ctypes.c_uint8, byte_pointer, size, byte_pointer, size,
                         ctypes.POINTER(size)],
            )
            for protocol in ("scp03", "scp11")
            for operation in ("protect", "unprotect")
        },
        **{
            f"TC_FFI_{protocol}_response_{operation}": (
                status, [ctypes.POINTER(Workspace), ctypes.c_uint16, byte_pointer, size,
                         byte_pointer, size, ctypes.POINTER(size)],
            )
            for protocol in ("scp03", "scp11")
            for operation in ("protect", "unprotect")
        },
    }
    for name, (result, arguments) in signatures.items():
        function = getattr(library, name)
        function.restype = result
        function.argtypes = arguments
    return set(signatures)


def expect(label, actual, expected):
    if actual != expected:
        raise AssertionError(f"{label}: got {actual!r}, expected {expected!r}")


def check_exports(library, path, expected):
    for name in ("TC_SHA256_digest", "TC_ECDSA_verify_digest", "tc_internal_writes_disjoint"):
        expect(f"native symbol {name} visible through ctypes", hasattr(library, name), False)

    nm = shutil.which("nm")
    if nm and sys.platform == "darwin":
        result = subprocess.check_output([nm, "-gUj", str(path)], text=True)
        exports = {name[1:] for name in result.splitlines() if name.startswith("_")}
    elif nm and sys.platform.startswith("linux"):
        result = subprocess.check_output([nm, "-D", "-g", "--defined-only", str(path)], text=True)
        exports = {line.split()[-1] for line in result.splitlines() if line.strip()}
    else:
        return
    expect("shared library exports", exports, expected)


def check_scp11_storage(library, enabled):
    size = library.TC_FFI_scp11_session_size(16)
    alignment = library.TC_FFI_scp11_session_alignment(16)
    ec_size = library.TC_FFI_scp11_ec_workspace_size(P256)
    ec_alignment = library.TC_FFI_scp11_ec_workspace_alignment(P256)
    for label, value in (
        ("session size", size), ("session alignment", alignment),
        ("EC size", ec_size), ("EC alignment", ec_alignment),
    ):
        expect(f"SCP11 {label} available", bool(value), enabled)
    expect("SCP11 unknown key width", library.TC_FFI_scp11_session_size(15), 0)
    expect("SCP11 unknown EC curve", library.TC_FFI_scp11_ec_workspace_size(0), 0)
    expect("SCP11 P-192 EC workspace", library.TC_FFI_scp11_ec_workspace_alignment(192), 0)
    clear = library.TC_FFI_scp11_session_clear
    if not enabled:
        expect("SCP11 disabled storage cleanup", clear(None), UNSUPPORTED)
        return

    expect("SCP11 null workspace", clear(None), ARGUMENT)
    data = ctypes.create_string_buffer(size + alignment)
    address = ctypes.addressof(data)
    aligned_address = address + (-address % alignment)
    workspace = Workspace(aligned_address, size)
    ctypes.memset(aligned_address, 0xa5, size)
    if alignment > 1:
        misaligned = Workspace(aligned_address + 1, size)
        expect("SCP11 misaligned workspace", clear(ctypes.byref(misaligned)), ARGUMENT)
    overlapping = Workspace()
    overlapping.data = ctypes.addressof(overlapping)
    overlapping.capacity = ctypes.sizeof(overlapping)
    expect("SCP11 overlapping descriptor", clear(ctypes.byref(overlapping)), ARGUMENT)
    expect("SCP11 storage cleanup", clear(ctypes.byref(workspace)), OK)
    expect("SCP11 storage wiped", ctypes.string_at(aligned_address, size), bytes(size))


def check_scp11_host(library, enabled):
    encode = library.TC_FFI_scp11_auth_command
    confirm = library.TC_FFI_scp11_host_confirm
    if not enabled:
        expect("SCP11 disabled command encoding", encode(None, None, None), UNSUPPORTED)
        expect("SCP11 disabled handshake sizing",
               library.TC_FFI_scp11_handshake_requirements(None, None, None, None, None),
               UNSUPPORTED)
        expect("SCP11 disabled host confirmation",
               confirm(None, None, None, None, None), UNSUPPORTED)
        return

    def native_bytes(value):
        data = bytes.fromhex(value)
        return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)

    def aligned_workspace(size, alignment):
        data = ctypes.create_string_buffer(size + alignment - 1)
        address = ctypes.addressof(data)
        return data, Workspace(address + (-address % alignment), size)

    # Samsung OpenSCP-Java fixture, b9876fc36a5b18fb90ce03d0894f39edb08a905b.
    # Vector provenance is recorded in tests/scp/scp11_test.c.
    oce_ephemeral_public = native_bytes(
        "0470b0bd7863e90e32da5401188354d1f41999442fdfdcba7472b7f1e5dbbf8a32f92d9d4f9d55c60d57d39bd6d7973306cea55f7a86884096651a9ccac8239c92"
    )
    sd_ephemeral_public = native_bytes(
        "0492cafd79d7e39ea433611e9aad9742d85b3bd06f3d6055d7cde28fc44d0ab556bc0f94d2100d87727fdfa2b49033c78f07a30aa8d5a6a505e59f99fcdfb25266"
    )
    expected_receipt = native_bytes(
        "0b63c42c2d5138936ff5894f10c1234f"
    )
    oce_static_private = native_bytes(
        "a5116b848d41bd93737f187abc03886bf7a80422d150025109c6749f45bb9b6d"
    )
    oce_ephemeral_private = native_bytes(
        "b69d2d4a2544b5938ed3c4f6319810837e4dbbeff115bd9955607e8cdbbbace5"
    )
    sd_static_public = native_bytes(
        "044f92a07d168c309959eed99e288381dd192979cd452d8fbe1f163447979207c5e6cd1f4dd11609e2100c033bbd723be78b71477e64883eb41ec366713e44af1e"
    )
    command = (ctypes.c_uint8 * 83)()
    written = ctypes.c_size_t()
    encoding = Scp11AuthCommand(P256, 0x11, 0x11, 0x3c, 16,
                                ephemeral_public=span(oce_ephemeral_public))
    output_view = workspace_view(command)
    for curve, expected in ((P192, UNSUPPORTED), (P384, INVALID)):
        encoding.curve = curve
        expect(f"SCP11 rejects an incompatible preparation curve {curve}", encode(
            ctypes.byref(encoding), ctypes.byref(output_view), ctypes.byref(written)), expected)
        expect("SCP11 incompatible curve leaves the command untouched", bytes(command),
               bytes(len(command)))
        expect("SCP11 incompatible curve leaves the written size untouched", written.value, 0)
    encoding.curve = P256
    measured = ctypes.c_size_t()
    expect("SCP11 exact command size", encode(ctypes.byref(encoding), None,
                                             ctypes.byref(measured)), OK)
    expect("SCP11 exact command size matches published fixture", measured.value, len(command))
    overlap = workspace_view(encoding)
    encoded_fields = bytes(encoding)
    expect("SCP11 rejects output overlapping the command request", encode(
        ctypes.byref(encoding), ctypes.byref(overlap), ctypes.byref(written)), ARGUMENT)
    expect("SCP11 rejected overlap leaves the command request untouched",
           bytes(encoding), encoded_fields)
    expect("SCP11 rejected overlap leaves the written size untouched", written.value, 0)
    expect("SCP11 host authentication command", encode(
        ctypes.byref(encoding), ctypes.byref(output_view), ctypes.byref(written)), OK)
    expect("SCP11 command length", written.value, len(command))
    expect("SCP11 command CRT", bytes(command[:15]), bytes.fromhex("a60d9002110195013c800188810110"))
    wire = (bytes.fromhex("5f4941") + bytes(sd_ephemeral_public) +
            bytes.fromhex("8610") + bytes(expected_receipt))
    response = (ctypes.c_uint8 * len(wire)).from_buffer_copy(wire)

    session_data, session = aligned_workspace(library.TC_FFI_scp11_session_size(16),
                                               library.TC_FFI_scp11_session_alignment(16))
    ec_data, ec = aligned_workspace(library.TC_FFI_scp11_ec_workspace_size(P256),
                                    library.TC_FFI_scp11_ec_workspace_alignment(P256))
    scratch = (ctypes.c_uint8 * 67)()
    scratch_view = workspace_view(scratch)
    configuration = Scp11Configuration(P256, 8, 0xffffffff, 0x11)
    command_span = span(command)
    key_bytes, scratch_bytes, reply_bytes = (ctypes.c_size_t() for _ in range(3))
    requirements = library.TC_FFI_scp11_handshake_requirements
    expect("SCP11 exact handshake requirements", requirements(
        ctypes.byref(configuration), ctypes.byref(command_span), ctypes.byref(key_bytes),
        ctypes.byref(scratch_bytes), ctypes.byref(reply_bytes)), OK)
    expect("SCP11 exact handshake key width", key_bytes.value, 16)
    expect("SCP11 exact handshake scratch", scratch_bytes.value, len(scratch))
    expect("SCP11 exact handshake reply", reply_bytes.value, len(response))
    expect("SCP11 requirements reject aliased outputs", requirements(
        ctypes.byref(configuration), ctypes.byref(command_span), ctypes.byref(key_bytes),
        ctypes.byref(key_bytes), ctypes.byref(reply_bytes)), ARGUMENT)
    expect("SCP11 requirements preserve outputs on error", key_bytes.value, 16)
    host_request = Scp11HostRequest(0x9000, span(command), span(response), span(sd_static_public),
                                   span(oce_static_private), span(oce_ephemeral_private))
    expect("SCP11 overlapping EC and session storage", confirm(
        ctypes.byref(ec), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(host_request),
        ctypes.byref(scratch_view)), ARGUMENT)
    for record in (configuration, host_request):
        overlap = workspace_view(record)
        fields = bytes(record)
        expect("SCP11 rejects scratch overlapping a host handshake record", confirm(
            ctypes.byref(session), ctypes.byref(ec), ctypes.byref(configuration),
            ctypes.byref(host_request), ctypes.byref(overlap)), ARGUMENT)
        expect("SCP11 rejected overlap leaves the host handshake record untouched",
               bytes(record), fields)
    scratch_view.capacity -= 1
    expect("SCP11 short SharedInfo scratch", confirm(
        ctypes.byref(session), ctypes.byref(ec), ctypes.byref(configuration),
        ctypes.byref(host_request), ctypes.byref(scratch_view)), LIMIT)
    scratch_view.capacity += 1
    expect("SCP11 successful receipt", confirm(
        ctypes.byref(session), ctypes.byref(ec), ctypes.byref(configuration),
        ctypes.byref(host_request), ctypes.byref(scratch_view)), OK)
    expect("SCP11 session initialized", bool(any(ctypes.string_at(session.data, session.capacity))),
           True)
    response[-1] ^= 1
    for sw in (0x9000, 0x6982):
        ctypes.memset(ec.data, 0xa5, ec.capacity)
        ctypes.memset(scratch, 0xa5, len(scratch))
        host_request.status_word = sw
        expect("SCP11 rejected authentication", confirm(
            ctypes.byref(session), ctypes.byref(ec), ctypes.byref(configuration),
            ctypes.byref(host_request), ctypes.byref(scratch_view)), INVALID)
        expect("SCP11 rejected session wiped", ctypes.string_at(session.data, session.capacity),
               bytes(session.capacity))
        expect("SCP11 EC scratch wiped", ctypes.string_at(ec.data, ec.capacity), bytes(ec.capacity))
        expect("SCP11 SharedInfo scratch wiped", bytes(scratch), bytes(len(scratch)))


def check_scp11_card(library, enabled):
    reply = library.TC_FFI_scp11_card_reply
    if not enabled:
        expect("SCP11 disabled card reply",
               reply(None, None, None, None, None, None, None, None), UNSUPPORTED)
        expect("SCP11 disabled command protection", library.TC_FFI_scp11_command_protect(
            None, None, 0, 0, 0, None, 0, None, 0, None), UNSUPPORTED)
        expect("SCP11 disabled response unprotection", library.TC_FFI_scp11_response_unprotect(
            None, 0x9000, None, 0, None, 0, None), UNSUPPORTED)
        return

    def native(hex_bytes):
        data = bytes.fromhex(hex_bytes)
        return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)

    p256_generator = native(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    )
    p256_double = native(
        "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
    )
    command = (ctypes.c_uint8 * 83)()
    written = ctypes.c_size_t()
    command_view = workspace_view(command)
    encoding = Scp11AuthCommand(P256, 0x12, 0x11, 0x3c, 16,
                                ephemeral_public=span(p256_generator))
    expect("SCP11b authentication command", library.TC_FFI_scp11_auth_command(
        ctypes.byref(encoding), ctypes.byref(command_view), ctypes.byref(written)), OK)
    one = native("00" * 31 + "01")
    two = native("00" * 31 + "02")

    def workspace(size, alignment):
        owner = ctypes.create_string_buffer(size + alignment - 1)
        address = ctypes.addressof(owner)
        return owner, Workspace(address + (-address % alignment), size)

    session_size = library.TC_FFI_scp11_session_size(16)
    session_alignment = library.TC_FFI_scp11_session_alignment(16)
    card_storage, card = workspace(session_size, session_alignment)
    host_storage, host = workspace(session_size, session_alignment)
    ec_storage, ec = workspace(library.TC_FFI_scp11_ec_workspace_size(P256),
                               library.TC_FFI_scp11_ec_workspace_alignment(P256))
    scratch = (ctypes.c_uint8 * 67)()
    output = (ctypes.c_uint8 * 86)()
    written = ctypes.c_size_t()
    configuration = Scp11Configuration(P256, 8, 0xffffffff, 0x11)
    card_request = Scp11CardRequest(span(command), ByteSpan(), span(one), span(two),
                                    span(p256_double))
    scratch_view, output_view = workspace_view(scratch), workspace_view(output)
    for record in (configuration, card_request):
        overlap = workspace_view(record)
        fields = bytes(record)
        expect("SCP11 rejects response overlapping a card handshake record", reply(
            ctypes.byref(card), ctypes.byref(ec), ctypes.byref(configuration),
            ctypes.byref(card_request), None, ctypes.byref(scratch_view), ctypes.byref(overlap),
            ctypes.byref(written)), ARGUMENT)
        expect("SCP11 rejected overlap leaves the card handshake record untouched",
               bytes(record), fields)
        expect("SCP11 rejected overlap leaves response size untouched", written.value, 0)
    expect("SCP11b card reply", reply(
        ctypes.byref(card), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(card_request),
        None, ctypes.byref(scratch_view), ctypes.byref(output_view), ctypes.byref(written)), OK)
    expect("SCP11b response length", written.value, 86)
    expect("SCP11b card point", bytes(output[3:68]), bytes(p256_double))
    host_request = Scp11HostRequest(0x9000, span(command), span(output), span(p256_generator),
                                   ByteSpan(), span(one))
    expect("SCP11b host verifies card reply", library.TC_FFI_scp11_host_confirm(
        ctypes.byref(host), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(host_request),
        ctypes.byref(scratch_view)), OK)
    expect("SCP11 card scratch wiped", bytes(scratch), bytes(len(scratch)))

    command[5] = 3
    ctypes.memset(output, 0xa5, len(output))
    written.value = 0
    card_request.trusted_host = span(p256_double)
    card_request.ephemeral_private = ByteSpan()
    card_request.card_public = span(p256_generator)
    output_arguments = (ctypes.byref(scratch_view), ctypes.byref(output_view), ctypes.byref(written))
    expect("SCP11c missing card policy", reply(
        ctypes.byref(card), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(card_request),
        None, *output_arguments), ARGUMENT)
    expect("SCP11c reply not published", written.value, 0)
    expect("SCP11c session invalidated", ctypes.string_at(card.data, card.capacity),
           bytes(card.capacity))
    expect("SCP11c unmodified output", bytes(output), bytes([0xa5]) * len(output))
    calls = []

    @SCP11_AUTHORIZE
    def authorize(context, cla, ins, p1, p2, data, length):
        value = ctypes.string_at(data, length)
        calls.append((context, cla, ins, p1, p2, value))
        return OK if value == b"query" else INVALID

    policy = Scp11Policy(authorize, 23)
    expect("SCP11c card reply with policy", reply(
        ctypes.byref(card), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(card_request),
        ctypes.byref(policy), *output_arguments), OK)
    host_request.static_private = span(two)
    expect("SCP11c host verifies card reply", library.TC_FFI_scp11_host_confirm(
        ctypes.byref(host), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(host_request),
        ctypes.byref(scratch_view)), OK)
    protected = (ctypes.c_uint8 * 40)()
    clear = (ctypes.c_uint8 * 40)()
    for request, result in ((b"query", OK), (b"deny", INVALID)):
        cla = ctypes.c_uint8(0x80)
        plaintext = (ctypes.c_uint8 * len(request)).from_buffer_copy(request)
        expect("SCP11c command protection", library.TC_FFI_scp11_command_protect(
            ctypes.byref(host), ctypes.byref(cla), 0xca, 1, 2, plaintext, len(plaintext),
            protected, len(protected), ctypes.byref(written)), OK)
        expect("SCP11c protected command CLA", cla.value, 0x84)
        expect("SCP11c command policy decision", library.TC_FFI_scp11_command_unprotect(
            ctypes.byref(card), ctypes.byref(cla), 0xca, 1, 2, protected, written.value,
            clear, len(clear), ctypes.byref(written)), result)
        if result != OK:
            expect("SCP11c rejected command plaintext cleared", bytes(clear[:16]), bytes(16))
            expect("SCP11c terminal card session", library.TC_FFI_scp11_response_protect(
                ctypes.byref(card), 0x9000, None, 0, protected, len(protected),
                ctypes.byref(written)), INVALID)
            continue
        expect("SCP11c recovered command", bytes(clear[:written.value]), request)
        answer = (ctypes.c_uint8 * 6).from_buffer_copy(b"answer")
        expect("SCP11c response protection", library.TC_FFI_scp11_response_protect(
            ctypes.byref(card), 0x9000, answer, len(answer), protected, len(protected),
            ctypes.byref(written)), OK)
        expect("SCP11c response unprotection", library.TC_FFI_scp11_response_unprotect(
            ctypes.byref(host), 0x9000, protected, written.value, clear, len(clear),
            ctypes.byref(written)), OK)
        expect("SCP11c recovered response", bytes(clear[:written.value]), b"answer")
    expect("SCP11c policy sees authenticated commands", calls,
           [(23, 0x80, 0xca, 1, 2, b"query"), (23, 0x80, 0xca, 1, 2, b"deny")])
    expect("SCP11 card session clear", library.TC_FFI_scp11_session_clear(ctypes.byref(card)), OK)
    expect("SCP11 host session abort", library.TC_FFI_scp11_session_abort(ctypes.byref(host)), OK)
    expect("SCP11 aborted host rejects command protection", library.TC_FFI_scp11_command_protect(
        ctypes.byref(host), ctypes.byref(cla), 0xca, 0, 0, None, 0, None, 0,
        ctypes.byref(written)), INVALID)
    expect("SCP11 host session clear", library.TC_FFI_scp11_session_clear(ctypes.byref(host)), OK)


def check_scp03_storage(library, enabled):
    size = library.TC_FFI_scp03_session_size(16)
    alignment = library.TC_FFI_scp03_session_alignment(16)
    expect("SCP03 availability", bool(size), enabled)
    if not enabled:
        for measure in (library.TC_FFI_scp03_message_capacity,
                        library.TC_FFI_scp11_message_capacity):
            expect("disabled secure messaging capacity", measure(None, 1, 0, 0, None), UNSUPPORTED)
        expect("disabled SCP03 alignment", alignment, 0)
        expect("disabled SCP03 host begin", library.TC_FFI_scp03_host_begin(
            None, None, None, None), UNSUPPORTED)
        expect("disabled SCP03 card begin", library.TC_FFI_scp03_card_begin(
            None, None, None, None, None), UNSUPPORTED)
        expect("disabled SCP03 storage cleanup", library.TC_FFI_scp03_session_clear(None),
               UNSUPPORTED)
        expect("disabled SCP03 finish", library.TC_FFI_scp03_host_external_finish(None, 0x9000),
               UNSUPPORTED)
        expect("disabled SCP03 command protection", library.TC_FFI_scp03_command_protect(
            None, None, 0, 0, 0, None, 0, None, 0, None), UNSUPPORTED)
        for operation in (library.TC_FFI_scp03_session_end_rmac,
                          library.TC_FFI_scp03_session_abort,
                          library.TC_FFI_scp11_session_abort):
            expect("disabled SCP session control", operation(None), UNSUPPORTED)
        expect("disabled SCP03 R-MAC begin", library.TC_FFI_scp03_session_begin_rmac(None, 0x30),
               UNSUPPORTED)
        return
    expect("SCP03 unknown key width", library.TC_FFI_scp03_session_size(15), 0)
    storage = (ctypes.c_ubyte * (size + alignment))()
    address = (ctypes.addressof(storage) + alignment - 1) // alignment * alignment
    workspace = Workspace(address, size)
    key = (ctypes.c_ubyte * 16)(*range(16))
    host = (ctypes.c_ubyte * 8)(*range(8))
    card = (ctypes.c_ubyte * 8)(*range(8, 16))
    mac = (ctypes.c_ubyte * 16)(*range(16, 32))
    configuration = Scp03Configuration(0x60, span(key), span(mac))
    challenges = Scp03Challenges(span(host), span(card))
    companion = (ctypes.c_ubyte * (size + alignment))()
    card_address = (ctypes.addressof(companion) + alignment - 1) // alignment * alignment
    card_workspace = Workspace(card_address, size)
    cryptogram = (ctypes.c_ubyte * 8)()
    cryptogram_output = workspace_view(cryptogram)
    written = ctypes.c_size_t()

    card_begin = library.TC_FFI_scp03_card_begin
    short = Workspace(card_address, size - 1)
    expect("SCP03 short storage", card_begin(
        ctypes.byref(short), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(cryptogram_output), ctypes.byref(written)), LIMIT)
    overlap = workspace_view(configuration)
    fields = bytes(configuration)
    expect("SCP03 rejects cryptogram output overlapping configuration", card_begin(
        ctypes.byref(card_workspace), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(overlap), ctypes.byref(written)), ARGUMENT)
    expect("SCP03 rejected overlap leaves configuration untouched", bytes(configuration), fields)
    expect("SCP03 rejected overlap leaves cryptogram length untouched", written.value, 0)
    expect("SCP03 card begins and writes its cryptogram", card_begin(
        ctypes.byref(card_workspace), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(cryptogram_output), ctypes.byref(written)), OK)
    expect("SCP03 card cryptogram length", written.value, len(cryptogram))
    expect("SCP03 card cryptogram bytes", bytes(cryptogram), bytes.fromhex("6e3e560916763faa"))

    peer = span(cryptogram)
    host_begin = library.TC_FFI_scp03_host_begin
    cryptogram[-1] ^= 1
    expect("SCP03 rejects an incorrect card cryptogram at host begin", host_begin(
        ctypes.byref(workspace), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(peer)), INVALID)
    cryptogram[-1] ^= 1
    expect("SCP03 host begins with the authenticated card cryptogram", host_begin(
        ctypes.byref(workspace), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(peer)), OK)
    auth = (ctypes.c_ubyte * 16)()
    auth_output = workspace_view(auth)
    expect("SCP03 EXTERNAL AUTHENTICATE", library.TC_FFI_scp03_host_external_command(
        ctypes.byref(workspace), 0x84, 0x03, ctypes.byref(auth_output), ctypes.byref(written)), OK)
    expect("SCP03 host cryptogram bytes", bytes(auth[:8]), bytes.fromhex("c44d56ded351f5a4"))
    expect("SCP03 card authorization", library.TC_FFI_scp03_card_external_accept(
        ctypes.byref(card_workspace), 0x84, 0x82, 0x03, 0, auth, written.value), OK)
    expect("SCP03 host authorization", library.TC_FFI_scp03_host_external_finish(
        ctypes.byref(workspace), 0x9000), OK)
    expect("SCP03 invalid response security", library.TC_FFI_scp03_session_begin_rmac(
        ctypes.byref(workspace), 0x01), ARGUMENT)
    for session in (workspace, card_workspace):
        expect("SCP03 R-MAC begin", library.TC_FFI_scp03_session_begin_rmac(
            ctypes.byref(session), 0x30), OK)
    command = (ctypes.c_ubyte * 3)(4, 5, 6)
    wire = (ctypes.c_ubyte * 32)()
    plain = (ctypes.c_ubyte * 32)()
    cla = ctypes.c_uint8(0xc7)
    capacity = ctypes.c_size_t()
    measure = library.TC_FFI_scp03_message_capacity
    expect("SCP03 command protection capacity", measure(
        ctypes.byref(workspace), 1, 0, len(command), ctypes.byref(capacity)), OK)
    expect("SCP03 protected command requires padding and MAC", capacity.value, 24)
    expect("SCP03 command overlap", library.TC_FFI_scp03_command_protect(
        ctypes.byref(workspace), ctypes.byref(cla), 0xca, 0, 0, command, len(command), command,
        len(command), ctypes.byref(written)), ARGUMENT)
    expect("SCP03 class on rejection", cla.value, 0xc7)
    expect("SCP03 command protection", library.TC_FFI_scp03_command_protect(
        ctypes.byref(workspace), ctypes.byref(cla), 0xca, 0, 0, command, len(command), wire,
        len(wire), ctypes.byref(written)), OK)
    expect("SCP03 wire class", cla.value, 0xe7)
    expect("SCP03 command unprotection capacity", measure(
        ctypes.byref(card_workspace), 2, 0, written.value, ctypes.byref(capacity)), OK)
    expect("SCP03 decrypt buffer excludes the command MAC", capacity.value, 16)
    expect("SCP03 command unprotection", library.TC_FFI_scp03_command_unprotect(
        ctypes.byref(card_workspace), ctypes.byref(cla), 0xca, 0, 0, wire, written.value,
        plain, len(plain), ctypes.byref(written)), OK)
    expect("SCP03 clear class", cla.value, 0xc7)
    expect("SCP03 command plaintext", bytes(plain[:written.value]), bytes(command))
    expect("SCP03 response protection capacity", measure(
        ctypes.byref(card_workspace), 3, 0x9000, len(command), ctypes.byref(capacity)), OK)
    expect("SCP03 protected response requires padding and MAC", capacity.value, 24)
    expect("SCP03 response protection", library.TC_FFI_scp03_response_protect(
        ctypes.byref(card_workspace), 0x9000, command, len(command), wire, len(wire),
        ctypes.byref(written)), OK)
    expect("SCP03 response unprotection capacity", measure(
        ctypes.byref(workspace), 4, 0x9000, written.value, ctypes.byref(capacity)), OK)
    expect("SCP03 decrypt buffer excludes the response MAC", capacity.value, 16)
    expect("SCP03 response unprotection", library.TC_FFI_scp03_response_unprotect(
        ctypes.byref(workspace), 0x9000, wire, written.value, plain, len(plain),
        ctypes.byref(written)), OK)
    expect("SCP03 response plaintext", bytes(plain[:written.value]), bytes(command))
    for session in (workspace, card_workspace):
        expect("SCP03 R-MAC end", library.TC_FFI_scp03_session_end_rmac(ctypes.byref(session)), OK)
        expect("SCP03 session abort", library.TC_FFI_scp03_session_abort(ctypes.byref(session)), OK)
    expect("SCP03 aborted session rejects R-MAC begin", library.TC_FFI_scp03_session_begin_rmac(
        ctypes.byref(workspace), 0x30), INVALID)
    expect("SCP03 card clear", library.TC_FFI_scp03_session_clear(
        ctypes.byref(card_workspace)), OK)
    expect("SCP03 card storage wiped", ctypes.string_at(card_address, size), bytes(size))
    expect("SCP03 clear", library.TC_FFI_scp03_session_clear(ctypes.byref(workspace)), OK)
    expect("SCP03 storage wiped", ctypes.string_at(address, size), bytes(size))


def check_python_buffers():
    from _tiny_crypto_session import Command, _SecureSession
    from tiny_crypto_scp03 import Scp03Error

    from threading import RLock

    class DecryptSession(_SecureSession):
        _lock = RLock()

        def _message_capacity(self, operation, status_word, length):
            return length

        def _call(self, operation, *args):
            self.output = args[-3]
            self.output[:3] = b"abc"
            ctypes.cast(args[-1], ctypes.POINTER(ctypes.c_size_t))[0] = 3
            if self.fail:
                raise RuntimeError("native result rejected")

    session = DecryptSession()
    session._protocol = "test"
    protected = Command(0x84, 0xca, 0, 0, b"ciphertext")
    for unprotect in (
        lambda: session.unprotect_command(protected).data,
        lambda: session.unprotect_response(0x9000, protected.data),
    ):
        for session.fail in (False, True):
            try:
                result = unprotect()
            except RuntimeError as error:
                if not session.fail:
                    raise
                expect("decryption failed", str(error), "native result rejected")
            else:
                expect("decryption succeeds", session.fail, False)
                expect("decryption returns plaintext", result, b"abc")
            expect("temporary output is wiped", bytes(session.output), bytes(len(protected.data)))

    class FailingClearLibrary:
        _size = staticmethod(lambda _: 32)
        _alignment = staticmethod(lambda _: 8)
        _operations = {"session_clear": lambda _: INVALID}

    class ClearSession(_SecureSession):
        _protocol = "test"
        _error = Scp03Error

    session = ClearSession()
    session._open(FailingClearLibrary(), 16)
    storage = session._storage
    ctypes.memset(storage, 0xa5, len(storage))
    try:
        session.close()
    except Scp03Error as error:
        expect("native clear error is reported", error.status, INVALID)
    else:
        raise AssertionError("failed native clear returned success")
    expect("session storage wiped after failed native clear", bytes(storage), bytes(len(storage)))
    session.close()

    try:
        Command(True, 0xca, 0, 0)
    except ValueError:
        pass
    else:
        raise AssertionError("Boolean APDU header byte was accepted")


def check_scp03_python(path, enabled):
    sys.path.insert(0, str(CLIENTS.parent.parent / "bindings" / "python"))
    from tiny_crypto_scp03 import Command, Configuration, Scp03, Scp03Error

    encryption = bytes(range(16))
    mac = bytes(range(16, 32))
    challenges = bytes(range(8)), bytes(range(8, 16))
    library = Scp03(path)
    if not enabled:
        try:
            library.begin_host(Configuration(0, encryption, mac), *challenges, bytes(8))
        except Scp03Error as error:
            expect("Python disabled SCP03", error.status, UNSUPPORTED)
        else:
            raise AssertionError("disabled Python SCP03 initialization succeeded")
        return
    configuration = Configuration(0x60, encryption, mac)
    card, cryptogram = library.begin_card(configuration, *challenges)
    with card, library.begin_host(configuration, *challenges, cryptogram) as host:
        authentication = host.external_authenticate(0x84, 0x03)
        card.accept_external_authentication(authentication)
        host.finish_external_authentication(0x9000)
        host.begin_rmac(0x30)
        card.begin_rmac(0x30)
        clear = Command(0xc7, 0xca, 0, 0, b"query")
        protected = host.protect_command(clear)
        expect("Python SCP03 decrypted command", card.unprotect_command(protected), clear)
        response = card.protect_response(0x9000, b"answer")
        expect("Python SCP03 decrypted response", host.unprotect_response(0x9000, response),
               b"answer")
        host.end_rmac()
        card.end_rmac()
        host.abort()
        try:
            host.begin_rmac(0x30)
        except Scp03Error as error:
            expect("Python SCP03 aborted session", error.status, INVALID)
        else:
            raise AssertionError("aborted Python SCP03 session was usable")
    try:
        host.protect_command(clear)
    except RuntimeError:
        pass
    else:
        raise AssertionError("closed Python SCP03 session was usable")

    configuration = Configuration(0x61, encryption, mac)
    challenges = bytes(range(16)), bytes(range(16, 32))
    card, cryptogram = library.begin_card(configuration, *challenges)
    with card, library.begin_host(configuration, *challenges, cryptogram) as host:
        expect("SCP03 S16 card cryptogram length", len(cryptogram), 16)
        authentication = host.external_authenticate(0x84, 0x03)
        expect("SCP03 S16 external authentication length", len(authentication.data), 32)
        card.accept_external_authentication(authentication)
        host.finish_external_authentication(0x9000)
        protected = host.protect_command(clear)
        expect("SCP03 S16 command ciphertext and tag length", len(protected.data), 32)
        tampered = Command(protected.cla, protected.instruction, protected.p1, protected.p2,
                           bytes([protected.data[0] ^ 1]) + protected.data[1:])
        for label, command in (("tampered ciphertext", tampered), ("retry after abort", protected)):
            try:
                card.unprotect_command(command)
            except Scp03Error as error:
                expect(f"SCP03 S16 rejects {label}", error.status, INVALID)
            else:
                raise AssertionError(f"SCP03 S16 accepted {label}")


def check_scp11_python(path, enabled):
    from tiny_crypto_scp11 import Command, Curve, Parameters, Scp11, Scp11Error, Variant

    library = Scp11(path)
    one = bytes(31) + b"\x01"
    two = bytes(31) + b"\x02"
    generator = bytes.fromhex(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    )
    doubled = bytes.fromhex(
        "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
    )
    parameters = Parameters(Variant.C, 0x11, 0x3c, 16)
    if not enabled:
        try:
            library.prepare_host(Curve.P256, parameters, generator)
        except Scp11Error as error:
            expect("Python disabled SCP11", error.status, UNSUPPORTED)
        else:
            raise AssertionError("disabled Python SCP11 prepared a command")
        return

    try:
        library.prepare_host(Curve.P384, parameters, generator)
    except Scp11Error as error:
        expect("Python SCP11 preparation rejects a mismatched point width", error.status, INVALID)
    else:
        raise AssertionError("Python SCP11 prepared a command using a mismatched point width")

    calls = []
    def authorize(command):
        calls.append(command)
        if command.data == b"deny":
            card.close()
        return True

    pending = library.prepare_host(Curve.P256, parameters, generator)
    card, reply = library.card_reply(
        Curve.P256, parameters.key_version, pending.command_data,
        trusted_host=doubled, static_private=one, ephemeral_private=b"", public_point=generator,
        authorize=authorize,
    )
    with card, pending.confirm(
        reply, 0x9000, trusted_card=generator, static_private=two, ephemeral_private=one,
    ) as host:
        command = Command(0x80, 0xca, 1, 2, b"query")
        expect("Python SCP11 recovered command", card.unprotect_command(host.protect_command(command)),
               command)
        expect("Python SCP11 recovered response",
               host.unprotect_response(0x9000, card.protect_response(0x9000, b"answer")), b"answer")
        try:
            card.unprotect_command(host.protect_command(Command(0x80, 0xca, 1, 2, b"deny")))
        except Scp11Error as error:
            expect("Python SCP11 policy aborts command", error.status, INVALID)
            expect("Python SCP11 rejects callback reentry",
                   isinstance(error.__cause__, RuntimeError), True)
        else:
            raise AssertionError("denied Python SCP11 command was dispatched")
        host.abort()
        try:
            host.protect_command(command)
        except Scp11Error as error:
            expect("Python SCP11 aborted session", error.status, INVALID)
        else:
            raise AssertionError("aborted Python SCP11 session was usable")
    expect("Python SCP11 callback requests", [command.data for command in calls],
           [b"query", b"deny"])
    try:
        host.protect_command(command)
    except RuntimeError:
        pass
    else:
        raise AssertionError("closed Python SCP11 session was usable")


def check_digest(library, enabled):
    sample = (ctypes.c_uint8 * 6).from_buffer_copy(b"sample")
    sentinel = b"\xa5" * 32
    output = (ctypes.c_uint8 * len(sentinel)).from_buffer_copy(sentinel)
    digest = library.TC_FFI_digest
    expect("unknown digest size", library.TC_FFI_digest_size(0), 0)
    expect("unknown digest", digest(0, sample, len(sample), output, len(output)), UNSUPPORTED)
    expect("unknown digest output unchanged", bytes(output), sentinel)
    expect("SHA-256 digest size", library.TC_FFI_digest_size(SHA256), 32 if enabled else 0)
    if not enabled:
        expect("disabled SHA-256", digest(SHA256, sample, len(sample), output, len(output)),
               UNSUPPORTED)
        expect("disabled digest output unchanged", bytes(output), sentinel)
        return

    expect("short digest output", digest(SHA256, sample, len(sample), output, len(output) - 1),
           LIMIT)
    expect("short digest output unchanged", bytes(output), sentinel)
    expect("NULL digest input with nonzero length",
           digest(SHA256, None, 1, output, len(output)), ARGUMENT)
    expect("bad digest input leaves output unchanged", bytes(output), sentinel)
    expect("sample SHA-256", digest(SHA256, sample, len(sample), output, len(output)), OK)
    expect("sample digest", bytes(output), bytes.fromhex(DIGEST))
    expect("empty SHA-256", digest(SHA256, None, 0, output, len(output)), OK)
    expect("empty digest", bytes(output), EMPTY_DIGEST)


def check_ecdsa(library, enabled):
    key = (ctypes.c_uint8 * 65).from_buffer_copy(bytes.fromhex(PUBLIC_KEY))
    digest = (ctypes.c_uint8 * 32).from_buffer_copy(bytes.fromhex(DIGEST))
    signature = (ctypes.c_uint8 * 64).from_buffer_copy(bytes.fromhex(SIGNATURE))
    size = library.TC_FFI_ecdsa_workspace_size(P256)
    alignment = library.TC_FFI_ecdsa_workspace_alignment(P256)

    def verify(workspace, curve=P256, key_length=len(key)):
        return library.TC_FFI_ecdsa_verify(
            curve, key, key_length, digest, len(digest), signature, len(signature),
            ctypes.byref(workspace) if workspace is not None else None,
        )

    expect("unknown EC workspace size", library.TC_FFI_ecdsa_workspace_size(0), 0)
    expect("unknown EC workspace alignment", library.TC_FFI_ecdsa_workspace_alignment(0), 0)
    if not enabled:
        expect("disabled EC workspace", (size, alignment), (0, 0))
        scratch = (ctypes.c_uint8 * 1)(0xa5)
        expect("disabled ECDSA", verify(Workspace(ctypes.addressof(scratch), 1)), UNSUPPORTED)
        expect("disabled EC workspace unchanged", bytes(scratch), b"\xa5")
        return

    expect("EC workspace size is positive", size > 0, True)
    expect("EC workspace alignment is a power of two",
           alignment > 0 and (alignment & (alignment - 1)) == 0, True)
    scratch = ctypes.create_string_buffer(size + alignment)
    address = (ctypes.addressof(scratch) + alignment - 1) // alignment * alignment
    workspace = Workspace(address, size)
    ctypes.memset(address, 0xa5, size)
    expect("unknown curve", verify(workspace, curve=0), UNSUPPORTED)
    expect("NULL EC workspace", verify(None), ARGUMENT)
    expect("short EC workspace", verify(Workspace(address, size - 1)), LIMIT)
    if alignment > 1:
        expect("misaligned EC workspace", verify(Workspace(address + 1, size)), ARGUMENT)
    expect("rejected EC work leaves workspace unchanged", ctypes.string_at(address, size),
           b"\xa5" * size)
    expect("short EC point", verify(workspace, key_length=len(key) - 1), INVALID)
    key[0] = 0x02
    expect("malformed SEC 1 point", verify(workspace), INVALID)
    key[0] = 0x04
    expect("RFC 6979 P-256 signature", verify(workspace), OK)
    signature[-1] ^= 1
    expect("wrong P-256 signature", verify(workspace), INVALID)


def check_osdp_storage(library):
    size = library.TC_FFI_osdp_sc_session_size()
    alignment = library.TC_FFI_osdp_sc_session_alignment()
    output = ctypes.c_size_t(99)
    if not size:
        expect("disabled OSDP alignment", alignment, 0)
        expect("disabled OSDP clear", library.TC_FFI_osdp_sc_clear(None), UNSUPPORTED)
        expect("disabled OSDP length", library.TC_FFI_osdp_sc_ciphertext_size(1, output),
               UNSUPPORTED)
        expect("disabled OSDP leaves length unchanged", output.value, 99)
        return

    expect("native OSDP ciphertext size", library.TC_FFI_osdp_sc_ciphertext_size(16, output), OK)
    expect("OSDP aligned plaintext takes an extra block", output.value, 32)
    backing = ctypes.create_string_buffer(size + alignment)
    address = (ctypes.addressof(backing) + alignment - 1) // alignment * alignment
    workspace = Workspace(address, size)
    ctypes.memset(address, 0x5a, size)
    expect("short OSDP storage", library.TC_FFI_osdp_sc_clear(Workspace(address, size - 1)),
           ARGUMENT)
    expect("short storage remains untouched", ctypes.string_at(address, size), b"\x5a" * size)
    expect("clear OSDP storage", library.TC_FFI_osdp_sc_clear(workspace), OK)
    expect("cleared OSDP storage", ctypes.string_at(address, size), bytes(size))


def check_tdea_sessions(library):
    def data(hex_value):
        value = bytes.fromhex(hex_value)
        return (ctypes.c_uint8 * len(value)).from_buffer_copy(value)

    def allocate(size, alignment):
        backing = ctypes.create_string_buffer(size + alignment - 1)
        address = (ctypes.addressof(backing) + alignment - 1) // alignment * alignment
        return backing, Workspace(address, size)

    key = data("404142434445464748494a4b4c4d4e4f")
    host_nonce = data("1122334455667788")
    for protocol, implementation, card_nonce, expected_card, expected_auth in (
        (1, 0x15, "aabbccddee112233", "d9060a3c0d229b55",
         "059649b49ddcea9728a6820ff9c447e4"),
        (2, 0x35, "aabbccddee11", "9fb4a9227081e1d0", "774051b32e61e04622bf4e93d8c18334"),
    ):
        size = library.TC_FFI_scp_tdea_session_size(protocol)
        alignment = library.TC_FFI_scp_tdea_session_alignment(protocol)
        if size == 0:
            expect("disabled TDEA alignment", alignment, 0)
            if protocol == 2:
                expect("disabled SCP02 card challenge", library.TC_FFI_scp02_derive_card_challenge(
                    Workspace(), ByteSpan(), ByteSpan(), Workspace()), UNSUPPORTED)
            continue
        host_backing, host = allocate(size, alignment)
        card_backing, card = allocate(size, alignment)
        if protocol == 2:
            aid = data("a000000003000000")
            challenge = data("a5a5a5a5a5a5")
            derive = library.TC_FFI_scp02_derive_card_challenge
            expect("short SCP02 challenge buffer", derive(
                card, span(key), span(aid), Workspace(ctypes.addressof(challenge), 5)), LIMIT)
            expect("short SCP02 challenge remains untouched", bytes(challenge), b"\xa5" * 6)
            expect("derive SCP02 card challenge", derive(
                card, span(key), span(aid), workspace_view(challenge)), OK)
            expect("SCP02 card challenge bytes", bytes(challenge), bytes.fromhex("b6ad9a63972f"))
        card_random = data(card_nonce)
        counter = data("0001")
        extra_key = span(key) if protocol == 2 else ByteSpan()
        sequence = span(counter) if protocol == 2 else ByteSpan()
        nonces = TdeaChallenges(span(host_nonce), span(card_random), sequence, ByteSpan())
        for role, workspace in ((1, host), (2, card)):
            config = TdeaConfiguration(protocol, role, implementation, span(key), span(key), extra_key)
            expect("init TDEA session", library.TC_FFI_scp_tdea_session_init(
                workspace, config, nonces), OK)
        proof = (ctypes.c_uint8 * 8)()
        expect("read TDEA card cryptogram", library.TC_FFI_scp_tdea_card_cryptogram(
            card, workspace_view(proof)), OK)
        expect("TDEA card cryptogram bytes", bytes(proof), bytes.fromhex(expected_card))
        expect("verify TDEA card cryptogram", library.TC_FFI_scp_tdea_host_verify(host, span(proof)), OK)
        auth = (ctypes.c_uint8 * 16)()
        external = TdeaCommand()
        expect("short external authenticate output", library.TC_FFI_scp_tdea_host_external_command(
            host, 0x84, 3, Workspace(ctypes.addressof(auth), 15), external), LIMIT)
        expect("build TDEA EXTERNAL AUTHENTICATE", library.TC_FFI_scp_tdea_host_external_command(
            host, 0x84, 3, workspace_view(auth), external), OK)
        expect("TDEA EXTERNAL AUTHENTICATE bytes", bytes(auth), bytes.fromhex(expected_auth))
        expect("accept TDEA EXTERNAL AUTHENTICATE",
               library.TC_FFI_scp_tdea_card_external_accept(card, external), OK)
        expect("finish TDEA authentication", library.TC_FFI_scp_tdea_host_external_finish(host, 0x9000), OK)

        wire = (ctypes.c_uint8 * 64)()
        clear = (ctypes.c_uint8 * 32)()
        length = ctypes.c_size_t()
        decoded = TdeaCommand()

        def exchange(command):
            expect("protect TDEA command", library.TC_FFI_scp_tdea_command_protect(
                host, command, workspace_view(wire), length), OK)
            expect("unprotect TDEA command", library.TC_FFI_scp_tdea_command_unprotect(
                card, ByteSpan(wire, length.value), workspace_view(clear), decoded), OK)
            expect("TDEA command data", ctypes.string_at(decoded.data.data, decoded.data.length),
                   ctypes.string_at(command.data.data, command.data.length))

        payload = data("deadbeef")
        exchange(TdeaCommand(0x80, 0xCA, 0, 0, span(payload)))
        if protocol == 2:
            rmac_data = data("00")
            begin = TdeaCommand(0x80, 0x7A, 0x10, 1, span(rmac_data))
            exchange(begin)
            expect("begin host R-MAC", library.TC_FFI_scp02_begin_rmac(host, begin), OK)
            expect("begin card R-MAC", library.TC_FFI_scp02_begin_rmac(card, decoded), OK)
            expect("protect SCP02 R-MAC response", library.TC_FFI_scp02_response_protect(
                card, decoded, span(payload), 0x9000, workspace_view(wire), length), OK)
            received = ByteSpan(wire, length.value)
            status_word = ctypes.c_uint16()
            expect("verify SCP02 R-MAC response", library.TC_FFI_scp02_response_unprotect(
                host, begin, received, workspace_view(clear), length, status_word), OK)
            expect("SCP02 response status", status_word.value, 0x9000)
            expect("SCP02 response bytes", bytes(clear[:length.value]), bytes(payload))
            end = TdeaCommand(0x80, 0x78, 0, 3, ByteSpan())
            exchange(end)
            card_mac = (ctypes.c_uint8 * 8)()
            expect("end card R-MAC", library.TC_FFI_scp02_card_end_rmac(
                card, decoded, workspace_view(card_mac)), OK)
            expect("verify and end host R-MAC", library.TC_FFI_scp02_host_end_rmac(
                host, end, 0x9000, ByteSpan(card_mac, len(card_mac))), OK)
        for workspace in (host, card):
            expect("clear TDEA session", library.TC_FFI_scp_tdea_session_clear(workspace), OK)
            expect("TDEA session wiped", ctypes.string_at(workspace.data, size), bytes(size))
        del host_backing, card_backing


def check_ctypes(path, enabled):
    library = ctypes.CDLL(str(path))
    check_exports(library, path, configure_abi(library))
    expect("ABI version", library.TC_FFI_abi_version(), 1)
    size = ctypes.sizeof(Workspace)
    capacity_offset = Workspace.capacity.offset
    layout = library.TC_FFI_workspace_layout_matches
    expect("matching workspace layout", layout(size, capacity_offset), 1)
    expect("wrong workspace size", layout(size + 1, capacity_offset), 0)
    expect("wrong workspace field offset", layout(size, capacity_offset + 1), 0)
    check_scp_layouts(library)
    check_scp11_storage(library, enabled)
    check_scp11_host(library, enabled)
    check_scp11_card(library, enabled)
    check_scp03_storage(library, enabled)
    check_digest(library, enabled)
    check_ecdsa(library, enabled)
    check_osdp_storage(library)
    check_tdea_sessions(library)


def installed_file(prefix, name):
    paths = sorted(path for path in prefix.rglob(name) if path.is_file())
    if len(paths) != 1:
        raise ValueError(f"expected one {name} below {prefix}, found {paths}")
    return paths[0]


def select_dotnet_sdk(scratch, environment):
    installed = subprocess.run(
        ["dotnet", "--list-sdks"], cwd=scratch, env=environment, check=True,
        capture_output=True, text=True,
    ).stdout
    patches = re.findall(r"^8\.0\.([0-9]+) \[", installed, flags=re.MULTILINE)
    if not patches:
        raise RuntimeError("The .NET 8 SDK must be installed for the FFI smoke client")
    # The offline restore uses the SDK's bundled .NET 8 targeting packs.
    version = f"8.0.{max(map(int, patches))}"
    config = {"sdk": {"version": version, "rollForward": "disable"}}
    (scratch / "global.json").write_text(json.dumps(config) + "\n", encoding="utf-8")


def check_external_clients(path, link_dir, mode, loader_variable, dotnet_output):
    environment = dict(os.environ)
    existing = environment.get(loader_variable)
    paths = [str(path.parent)]
    if existing:
        paths.append(existing)
    environment[loader_variable] = os.pathsep.join(paths)
    arguments = [str(path), mode, PUBLIC_KEY, DIGEST, SIGNATURE]

    with tempfile.TemporaryDirectory(prefix="tc-ffi-smoke-") as directory:
        scratch = Path(directory)
        rust = scratch / ("rust-smoke.exe" if sys.platform == "win32" else "rust-smoke")
        subprocess.run(
            ["rustc", "--edition=2021", "-D", "warnings", "-L", f"native={link_dir}",
             "-l", f"dylib={LIBRARY_NAME}", "-o", str(rust), str(CLIENTS / "smoke.rs")],
            cwd=scratch, check=True,
        )
        subprocess.run([str(rust), *arguments], cwd=scratch, env=environment, check=True)

        if dotnet_output is None:
            return
        dotnet_source = scratch / "tests" / "ffi" / "dotnet"
        ignore_build = shutil.ignore_patterns("bin", "obj")
        shutil.copytree(CLIENTS / "dotnet", dotnet_source, ignore=ignore_build)
        root = CLIENTS.parents[1]
        shutil.copytree(root / "bindings" / "dotnet", scratch / "bindings" / "dotnet",
                        ignore=ignore_build)
        project = dotnet_source / "FfiSmoke.csproj"
        packages = scratch / "packages"
        packages.mkdir()
        select_dotnet_sdk(scratch, environment)
        subprocess.run(
            ["dotnet", "restore", str(project), "--source", str(packages)],
            cwd=scratch, env=environment, check=True,
        )
        output = scratch / "dotnet-out"
        subprocess.run(
            ["dotnet", "build", str(project), "--no-restore", "--configuration", "Release",
             "--output", str(output)],
            cwd=scratch, env=environment, check=True,
        )
        # Exercise default native-library resolution from the app directory.
        native = output / path.name
        shutil.copy2(path, native)
        subprocess.run(
            ["dotnet", str(output / "FfiSmoke.dll"), str(native), *arguments[1:]],
            cwd=scratch, check=True,
        )
        dotnet_output.mkdir(parents=True, exist_ok=True)
        for artifact in ("TinyCrypto.dll", "TinyCrypto.xml"):
            shutil.copy2(output / artifact, dotnet_output)
        shutil.copy2(native, dotnet_output)
        for license_file in ("LICENSE", "LICENSES/Unicode-3.0.txt"):
            shutil.copy2(root / license_file, dotnet_output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--mode", choices=("enabled", "disabled"), required=True)
    parser.add_argument("--dotnet-output", type=Path,
                        help="test and stage assemblies for a full-profile native install")
    args = parser.parse_args()
    if args.dotnet_output is not None and args.mode != "enabled":
        parser.error("--dotnet-output requires the enabled ABI from the full native profile")
    prefix = args.prefix.resolve(strict=True)
    if sys.platform == "win32":
        path = installed_file(prefix, f"{LIBRARY_NAME}.dll")
        link_dir = installed_file(prefix, f"{LIBRARY_NAME}.lib").parent
        loader_variable = "PATH"
    elif sys.platform == "darwin":
        path = installed_file(prefix, f"lib{LIBRARY_NAME}.dylib")
        link_dir = path.parent
        loader_variable = "DYLD_LIBRARY_PATH"
    elif sys.platform.startswith("linux"):
        path = installed_file(prefix, f"lib{LIBRARY_NAME}.so")
        link_dir = path.parent
        loader_variable = "LD_LIBRARY_PATH"
    else:
        parser.error(f"unsupported smoke-test platform: {sys.platform}")

    check_ctypes(path, args.mode == "enabled")
    check_scp03_python(path, args.mode == "enabled")
    check_python_buffers()
    check_scp11_python(path, args.mode == "enabled")
    check_external_clients(path, link_dir, args.mode, loader_variable, args.dotnet_output)
    clients = "Python, Rust, and .NET" if args.dotnet_output is not None else "Python and Rust"
    print(f"{clients} passed the {args.mode} installed ABI smoke test")


if __name__ == "__main__":
    main()
