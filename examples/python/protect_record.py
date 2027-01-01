# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Derive a record key with HKDF, then seal and open one record with AES-GCM.

    python protect_record.py /path/to/libtiny-crypto-c-ffi.so
"""
import os
import sys

from tiny_crypto import Aead, Crypto, Digest


def main(library):
    crypto = Crypto(library)
    master = os.urandom(32)  # Load a provisioned key from protected storage in an application.
    header = b"record 1"
    nonce = os.urandom(12)  # Unique for every message under one key.
    key = crypto.hkdf_derive(Digest.SHA256, b"", master, b"example records v1", 16)
    ciphertext, tag = crypto.seal(Aead.GCM, key, nonce, header, b"door 4 opened")
    record = crypto.open(Aead.GCM, key, nonce, header, ciphertext, tag)

    try:
        crypto.open(Aead.GCM, key, nonce, b"record 2", ciphertext, tag)
    except ValueError:
        print("a changed header is rejected")
    else:
        raise SystemExit("accepted a changed header")
    print(record.decode())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: protect_record.py LIBRARY")
    try:
        main(sys.argv[1])
    except NotImplementedError as error:
        raise SystemExit(f"this library build lacks HKDF or AES-GCM: {error}")
