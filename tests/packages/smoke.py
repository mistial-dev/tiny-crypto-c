#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Smoke test an installed tiny-crypto-python distribution.

Run it with the interpreter that holds the installed wheel or source archive
and pass the native library to load.
"""
import hashlib
import importlib
from pathlib import Path
import sys
import sysconfig

MODULES = ("_tiny_crypto_session", "tiny_crypto", "tiny_crypto_constants", "tiny_crypto_osdp",
           "tiny_crypto_scp03", "tiny_crypto_scp11", "tiny_crypto_scp_tdea")


def main(library):
    installed = Path(sysconfig.get_paths()["purelib"]).resolve()
    for name in MODULES:
        source = Path(importlib.import_module(name).__file__).resolve()
        if installed not in source.parents:
            raise SystemExit(f"{name} was imported from {source}, outside the installed package")
    bindings = sys.modules["tiny_crypto"]
    crypto = bindings.Crypto(library)
    if crypto.digest(bindings.Digest.SHA256, b"abc") != hashlib.sha256(b"abc").digest():
        raise SystemExit("The installed package computed a wrong SHA-256 digest")
    print("The installed package works")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke.py NATIVE_LIBRARY")
    main(sys.argv[1])
