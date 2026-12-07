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

SHA256, P256 = 3, 256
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


def configure_abi(library):
    byte_pointer = ctypes.POINTER(ctypes.c_uint8)
    size = ctypes.c_size_t
    identifier = ctypes.c_uint32
    status = ctypes.c_int32
    signatures = {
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
    check_digest(library, enabled)
    check_ecdsa(library, enabled)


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


def check_external_clients(path, link_dir, mode, loader_variable):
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

        dotnet_source = scratch / "dotnet"
        shutil.copytree(CLIENTS / "dotnet", dotnet_source,
                        ignore=shutil.ignore_patterns("bin", "obj"))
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
        subprocess.run(
            ["dotnet", str(output / "FfiSmoke.dll"), *arguments],
            cwd=scratch, env=environment, check=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--mode", choices=("enabled", "disabled"), required=True)
    args = parser.parse_args()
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
    check_external_clients(path, link_dir, args.mode, loader_variable)
    print(f"Python, Rust, and .NET passed the {args.mode} installed ABI smoke test")


if __name__ == "__main__":
    main()
