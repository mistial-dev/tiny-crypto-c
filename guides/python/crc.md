<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# CRC checksums in Python

Use `Crypto.crc32_update` for IEEE and MIFARE DESFire CRC-32.
Use `Crypto.crc16_update` for ISO/IEC 14443-3 CRC_A and CRC_B.
The register is the running checksum. Pass it as an integer with each
`bytes` chunk and keep the returned integer for the next chunk.
The initial value and final XOR select the profile.

## Build both register widths

From the repository root, use a Python 3.9+ virtual environment and run

```sh
python -m pip install ./bindings/python
cmake -S . -B build-crc -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_ENABLE_CRC=ON
cmake --build build-crc --config Release
export LIB="$PWD/build-crc/libtiny-crypto-c-ffi.so"
```

On macOS use `libtiny-crypto-c-ffi.dylib`. On Windows pass the absolute path
of the Release DLL as the script's first argument.

`TINY_CRYPTO_ENABLE_CRC` enables both widths by default. Set
`TINY_CRYPTO_CRC_ENABLE_16=OFF` or `TINY_CRYPTO_CRC_ENABLE_32=OFF` to omit
one width from a smaller build. The GZIP decoder can use its own internal
CRC-32 even when the public operation is disabled.

## Check all four profiles in two chunks

Save this as `checksums.py` and run `python checksums.py "$LIB"`.
The two chunks form the ASCII test message `123456789`. Each profile
starts with a fresh register. The same raw CRC-32 register gives both
32-bit results.

```python
import sys
import zlib
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
chunks = (b"123", b"456789")
crc32 = 0xffffffff
crc_a = 0x6363
crc_b = 0xffff
for chunk in chunks:
    crc32 = crypto.crc32_update(crc32, chunk)
    crc_a = crypto.crc16_update(crc_a, chunk)
    crc_b = crypto.crc16_update(crc_b, chunk)

checks = [
    ("IEEE CRC-32", crc32 ^ 0xffffffff, 0xcbf43926),
    ("DESFire CRC-32", crc32, 0x340bc6d9),
    ("CRC_A", crc_a, 0xbf05),
    ("CRC_B", crc_b ^ 0xffff, 0x906e),
]
for name, result, expected in checks:
    if result != expected:
        raise RuntimeError(f"{name} mismatch")
    print(name, hex(result))

if zlib.crc32(b"".join(chunks)) != checks[0][1]:
    raise RuntimeError("IEEE CRC-32 differs from zlib")
```

Pass the raw result to the next update. An empty chunk leaves it unchanged.
Apply the final XOR once after the last chunk. Python integers have no fixed
bit width, so use an explicit mask for the complement. For example, applying
`^ 0xffff` to the final CRC_B register keeps the result within 16 bits.

## Append CRC_A to a frame

ISO/IEC 14443-3 and DESFire transmit the least significant checksum byte
first. The following program appends two bytes to a mutable frame, then
checks the received frame. Save it as `frame.py` and run `python frame.py "$LIB"`.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])


def append_crc_a(frame):
    checksum = crypto.crc16_update(0x6363, bytes(frame))
    frame.extend(checksum.to_bytes(2, "little"))


def valid_crc_a(frame):
    if len(frame) < 2:
        return False
    expected = int.from_bytes(frame[-2:], "little")
    return crypto.crc16_update(0x6363, frame[:-2]) == expected


frame = bytearray(b"123456789")
append_crc_a(frame)
if frame[-2:] != b"\x05\xbf" or not valid_crc_a(bytes(frame)):
    raise RuntimeError("CRC_A encoding failed")
frame[0] ^= 1
if valid_crc_a(bytes(frame)):
    raise RuntimeError("Changed frame accepted")
print("CRC_A detected the changed byte")
```

The checksum covers the payload before the two checksum bytes. Convert
the `bytearray` to `bytes` at the API boundary. For DESFire CRC-32,
serialize the raw register with `crc32.to_bytes(4, "little")`.

## Diagnose failures

| Result                | Cause                                                                                                               |
| --------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `TypeError`           | The register must be a plain `int` and the chunk must be `bytes`. Booleans and mutable buffers fail the type check. |
| `ValueError`          | The register is negative or exceeds `0xffff` for CRC-16 or `0xffffffff` for CRC-32.                                 |
| `NotImplementedError` | The loaded library omits the requested public CRC width.                                                            |
| Unexpected checksum   | Check the seed, covered bytes, final XOR and wire byte order.                                                       |

A CRC detects transmission errors. Use a separate authentication check
when the protocol needs to establish who sent the frame.

## Run the native tests

From a checkout with the test targets enabled, run
`ctest --test-dir build -R '^test_crc$'`. The Python checks above exercise
the binding and the integer-to-wire conversion independently of that test.
