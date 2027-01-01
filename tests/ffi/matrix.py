# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build and exercise the same installed host libraries locally and in CI."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

# Tests import this file as a module, which leaves its directory off the path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_nupkg import FRAMEWORKS  # noqa: E402

FEATURES = {
    "enabled": (
        "ENABLE_EC=ON", "EC_ENABLE_KEYGEN=OFF", "ENABLE_SCP=ON", "SCP_ENABLE_01=OFF",
        "SCP_ENABLE_02=OFF", "SCP_ENABLE_03=ON", "SCP_ENABLE_11=ON", "ENABLE_TLV=ON",
        "TLV_ENCODE_PROFILES=iso7816",
        "AES_ENABLE_DYNAMIC=ON", "AES_SBOX_MODE=runtime-words",
    ),
    "disabled": (
        "ENABLE_EC=ON", "ENABLE_AES=OFF", "ENABLE_SHA256=OFF",
        "EC_ENABLE_KEYGEN=ON", "EC_ENABLE_USE=OFF",
    ),
    "card": (
        "ENABLE_AES=OFF", "ENABLE_TLV=ON", "TLV_ENABLE_BER=ON", "ENABLE_DER=ON",
        "ENABLE_RSA=ON", "ENABLE_SHA256=ON", "ENABLE_X509=ON", "ENABLE_X509_PATH=ON",
        "X509_NATIVE_OPERATIONS=message", "ENABLE_X509_REVOCATION=ON",
        "ENABLE_CMS=ON", "ENABLE_CMS_VALIDATION=ON", "ENABLE_FASCN=ON",
        "ENABLE_PIV_OIDS=ON", "ENABLE_PIV_CHUID=ON", "ENABLE_TWIC_UUID=ON",
        "PIV_CHUID_ENABLE_TWIC_SIGNED=ON",
        "ENABLE_PIV_CERTIFICATE_IDENTITY=ON", "ENABLE_TWIC_CERTIFICATE_IDENTITY=ON",
        "ENABLE_PIV_CARD_CERTIFICATE_VALIDATION=ON",
    ),
    "full": (
        "EC_ENABLE_POINT_OPS=ON",
        "ENABLE_PBKDF2=ON", "ENABLE_BLAKE2=ON", "ENABLE_CHACHA20=ON", "ENABLE_SALSA20=ON",
        "ENABLE_BLOWFISH=ON", "ENABLE_LRP=ON",
        "ENABLE_ED25519=ON", "ENABLE_ED448=ON",
        "TARGET=full", "AES_SBOX_MODE=constant-time", "TLV_ENCODE_PROFILES=all-enabled",
        # The clients exercise every footgun here. The other profiles check rejection.
        "FOOTGUN_SHORT_TAGS=ON", "FOOTGUN_SINGLE_DES=ON", "FOOTGUN_DES_WEAK_KEYS=ON",
        "FOOTGUN_RSA_RAW=ON", "FOOTGUN_EAX_PRIME=ON", "FOOTGUN_CITE_TEST_OIDS=ON",
        "FOOTGUN_UNSIGNED_CHUID=ON", "FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE=ON",
        "AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256",
        "AES_CMAC_GENERATE_WIDTHS=128-192-256", "AES_CMAC_VERIFY_WIDTHS=128-192-256",
        "AES_SIV_SEAL_WIDTHS=128-192-256", "AES_SIV_OPEN_WIDTHS=128-192-256",
        "AES_KW_WRAP_WIDTHS=128-192-256", "AES_KW_UNWRAP_WIDTHS=128-192-256",
        "AES_KWP_WRAP_WIDTHS=128-192-256", "AES_KWP_UNWRAP_WIDTHS=128-192-256",
        "AES_GCM_SEAL_ONESHOT_WIDTHS=128-192-256", "AES_GCM_OPEN_WIDTHS=128-192-256",
        "AES_CCM_SEAL_WIDTHS=128-192-256", "AES_CCM_OPEN_WIDTHS=128-192-256",
        "AES_EAX_SEAL_WIDTHS=128-192-256", "AES_EAX_OPEN_WIDTHS=128-192-256",
    ),
}


def configured(build, options):
    """CMake's build step tracks source changes. Reconfigure for changed options."""
    cache = build / "CMakeCache.txt"
    if not cache.is_file() or not (build / "cmake_install.cmake").is_file():
        return False
    values = {}
    for line in cache.read_text(encoding="utf-8", errors="replace").splitlines():
        key, separator, value = line.partition("=")
        if separator and not key.startswith(("#", "//")):
            values[key.partition(":")[0]] = value
    if Path(values.get("CMAKE_HOME_DIRECTORY", build)).resolve() != Path.cwd().resolve():
        return False
    return all(values.get(key) == value for key, value in
               (option[2:].split("=", 1) for option in options))


def sanitizer_environment(build):
    """Load the AddressSanitizer runtime ahead of the uninstrumented interpreter."""
    cache = (build / "CMakeCache.txt").read_text(encoding="utf-8", errors="replace")
    compiler = next(line.partition("=")[2] for line in cache.splitlines()
                    if line.startswith("CMAKE_C_COMPILER:"))
    runtime = Path(subprocess.check_output([compiler, "-print-file-name=libasan.so"],
                                           text=True).strip())
    if not runtime.is_absolute():
        raise SystemExit("--sanitize needs GCC and its libasan.so")
    return {**os.environ, "LD_PRELOAD": str(runtime), "ASAN_OPTIONS": "detect_leaks=0",
            "UBSAN_OPTIONS": "halt_on_error=1"}


def exercise(mode, directory, frameworks, dotnet_output, full, sanitize):
    build = directory / mode
    print(f"Checking installed {mode} ABI", flush=True)
    options = ["-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_COMPILE_WARNING_AS_ERROR=ON",
               "-DTINY_CRYPTO_BUILD_TESTS=OFF", "-DTINY_CRYPTO_BUILD_FFI=ON",
               *(f"-DTINY_CRYPTO_{feature}" for feature in FEATURES[mode])]
    if sanitize:
        options[0] = "-DCMAKE_BUILD_TYPE=Debug"
        options.append("-DTINY_CRYPTO_SANITIZE=address,undefined")
    configuration = "Debug" if sanitize else "Release"
    if not configured(build, options):
        subprocess.run(["cmake", "-S", ".", "-B", build, *options], check=True)
    subprocess.run(["cmake", "--build", build, "--config", configuration],
                   env={"CMAKE_BUILD_PARALLEL_LEVEL": "4", **os.environ}, check=True)
    # Reuse compiled objects, but keep obsolete installed files out of the test.
    with TemporaryDirectory(dir=build) as prefix:
        subprocess.run(["cmake", "--install", build, "--config", configuration, "--prefix",
                        Path(prefix).resolve()], check=True)
        command = [sys.executable, "tests/ffi/smoke.py", "--prefix", prefix, "--mode", mode]
        if frameworks:
            command.extend(["--dotnet-frameworks", *frameworks])
        if mode == "full" and full:
            command.append("--vectors")
        if mode == "full" and dotnet_output:
            command.extend(["--dotnet-output", dotnet_output])
        environment = None
        if sanitize:
            command.append("--python-only")
            environment = sanitizer_environment(build)
        subprocess.run(command, env=environment, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=Path("build-ffi-matrix"))
    parser.add_argument("--dotnet-output", type=Path, help="stage the full-profile .NET artifact")
    parser.add_argument("--dotnet-frameworks", nargs="+", choices=FRAMEWORKS,
                        help="require these .NET versions (default: every installed SDK)")
    parser.add_argument("--full", action="store_true", help="replay installed ABI vectors")
    parser.add_argument("--sanitize", action="store_true",
                        help="run the Python client against ASan and UBSan libraries (Linux, GCC)")
    args = parser.parse_args()
    if args.sanitize:
        if not sys.platform.startswith("linux"):
            parser.error("--sanitize needs Linux")
        if args.dotnet_output is not None:
            parser.error("--sanitize runs the Python client only")
        args.build_dir = args.build_dir.with_name(args.build_dir.name + "-sanitize")
    for profile in FEATURES:
        exercise(profile, args.build_dir, args.dotnet_frameworks, args.dotnet_output, args.full,
                 args.sanitize)
