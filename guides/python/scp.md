<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# GlobalPlatform SCP03 in Python

Use `tiny_crypto_scp03` to establish a secure channel between a host and a
card. This example runs both roles locally. It rejects a modified card
cryptogram, authenticates the host, then verifies an encrypted command and
response. The fixed keys and challenges are public test data for comparing
the Tiny-Crypto implementations.

## Build SCP03 S8

Run these commands from the repository root in a Python 3.9+ virtual
environment. This build selects SCP03 with both roles, eight-byte challenges
and AES-128. Dynamic AES supplies the block encryption, CBC and CMAC
operations that SCP03 requires.

```sh
python -m pip install ./bindings/python
cmake -S . -B build-scp03 -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_AES_ENABLE_DYNAMIC=ON -DTINY_CRYPTO_AES_DYNAMIC_WIDTHS=128 \
  -DTINY_CRYPTO_ENABLE_SCP=ON -DTINY_CRYPTO_SCP_ENABLE_01=OFF \
  -DTINY_CRYPTO_SCP_ENABLE_02=OFF -DTINY_CRYPTO_SCP_ENABLE_03=ON \
  -DTINY_CRYPTO_SCP03_ENABLE_S16=OFF -DTINY_CRYPTO_SCP03_AES_WIDTHS=128
cmake --build build-scp03 --config Release
export LIB="$PWD/build-scp03/libtiny-crypto-c-ffi.so"
```

On macOS use `libtiny-crypto-c-ffi.dylib`. On Windows pass the absolute
path of the Release DLL as the script's first argument. A host-only build
can disable `TINY_CRYPTO_SCP03_ENABLE_CARD` after the loopback test.

## Choose the session parameters

`Configuration` takes the card's implementation option, then the static
encryption and authentication keys. The test uses option `0x60` and two
16-byte keys of equal width. `begin_host` and `begin_card` take the host
challenge first and the card challenge second.

The EXTERNAL AUTHENTICATE security level is a separate choice. Here
`0x33` enables authentication and encryption in both directions. The host
must wait for the card's successful response before protecting commands.

## Run a complete exchange

Save this as `scp.py` and run `python scp.py "$LIB"`. The failed attempt
uses a separate host session so it cannot advance the successful exchange.

```python
import sys
from tiny_crypto import Status
from tiny_crypto_scp03 import Command, Configuration, Scp03, Scp03Error

scp = Scp03(sys.argv[1])
enc = bytes(range(16))
mac = bytes(range(16, 32))
config = Configuration(0x60, enc, mac)
host_challenge = bytes(range(8))
card_challenge = bytes(range(8, 16))
card, cryptogram = scp.begin_card(config, host_challenge, card_challenge)

with card:
    if cryptogram != bytes.fromhex("6e3e560916763faa"):
        raise RuntimeError("Unexpected card cryptogram")

    changed = bytes([cryptogram[0] ^ 1]) + cryptogram[1:]
    try:
        with scp.begin_host(config, host_challenge, card_challenge, changed):
            raise AssertionError("Modified cryptogram accepted")
    except Scp03Error as error:
        if error.status != Status.INVALID:
            raise

    with scp.begin_host(config, host_challenge, card_challenge, cryptogram) as host:
        auth = host.external_authenticate(0x84, 0x33)
        card.accept_external_authentication(auth)
        host.finish_external_authentication(0x9000)

        command = Command(0xc7, 0xca, 0x00, 0x00, b"query")
        protected = host.protect_command(command)
        received = card.unprotect_command(protected)
        if received != command:
            raise RuntimeError("Command header or payload changed")

        reply = b"\x01\x02"
        protected_reply = card.protect_response(0x9000, reply)
        if host.unprotect_response(0x9000, protected_reply) != reply:
            raise RuntimeError("Response payload changed")

print("SCP03 command and response verified")
```

## Compare the test transcript

`Command` holds the four header bytes and data. Equality compares every
field, so the program checks the recovered header `c7 ca 00 00` as well
as the payload `query`. The status word is passed separately to both
response methods.

| Field                      | Expected hex with the test inputs                  |
| -------------------------- | -------------------------------------------------- |
| Card cryptogram            | `6e3e560916763faa`                                 |
| EXTERNAL AUTHENTICATE data | `c44d56ded351f5a45c7e0a000bd478f2`                 |
| Protected command data     | `c36a1f9512e7f6b0474ad571412843bac7b94333622a42bd` |
| Protected response data    | `98c298575bc31f53805af505dbe6404bf6e863aa20166927` |

## Use a card transport

For a live card, load provisioned keys, generate a fresh host challenge
and obtain the card challenge and cryptogram from INITIALIZE UPDATE.
The host verifies the cryptogram in `begin_host`. Send the resulting
EXTERNAL AUTHENTICATE command through your transport. Pass the card's
actual status word to `finish_external_authentication`.

Keep each command paired with its response. If the transport loses a
response, close the session and establish a fresh channel. Reusing a
partly completed exchange can leave the two sides on different counters.

## Handle errors and close the session

`Scp03Error.operation` names the failing step and `Scp03Error.status`
preserves the native result. The example expects `Status.INVALID` only
for its deliberately modified cryptogram. Let other errors stop the
exchange. Use `with` so that both session workspaces are released on errors
as well as success. The original Python key objects remain immutable.

For TDEA-based cards, see the [SCP01 and SCP02 guide](/python/#scp01-and-scp02).
The [host ABI](/ffi/) also covers SCP11 and its certificate requirements.
