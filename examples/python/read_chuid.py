# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Select the PIV application and read the CHUID data object.

    python read_chuid.py /path/to/libtiny-crypto-c-ffi.so

The stand-in card below lets the program run without a reader. Replace transmit() with
the transmit call of a PC/SC or NFC binding, and authenticate the object before use.
"""
import sys

from tiny_crypto import Crypto, PivApplication, PivCardStatusError

APT = bytes.fromhex("612A4F0BA00000030800001000010079074F05A000000308500A49442D4F6E6520504956"
                    "AC068001270601007F6608020203F802027FFF")
SUCCESS = bytes.fromhex("9000")


def transmit(command, capacity):
    """Answer one command APDU with response data followed by SW1 and SW2."""
    if command[1] == 0xA4:
        return APT + SUCCESS
    if command[1] == 0xCB:
        return bytes.fromhex("5303010203") + SUCCESS
    return bytes.fromhex("6D00")


def main(library):
    crypto = Crypto(library)
    with crypto.piv_link(transmit, exchanges=8) as link:
        link.select(PivApplication.PIV)
        chuid = link.get_data(bytes.fromhex("5fc102"))
    print(f"CHUID object: {chuid.hex()}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: read_chuid.py LIBRARY")
    try:
        main(sys.argv[1])
    except PivCardStatusError as error:
        raise SystemExit(f"the card refused: {error}")
    except NotImplementedError as error:
        raise SystemExit(f"this library build lacks the PIV card link: {error}")
