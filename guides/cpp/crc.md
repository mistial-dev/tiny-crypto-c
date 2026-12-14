<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check a frame in C++

Enable `TINY_CRYPTO_ENABLE_CRC` and include `<tiny_crypto/crc.hpp>`.
The C++11 wrappers update a register by reference. Use one register per
message and seed. IEEE and DESFire share a register until the final step.

## Append CRC_A and check four profiles

The array reference gives the writer the frame capacity. Check the length
before subtracting it from the capacity to avoid unsigned underflow.
The two chunks cover the nine ASCII digits and exclude the terminator.

```cpp
#include <tiny_crypto/crc.hpp>

template<size_t N>
bool append_crc_a(uint8_t (&frame)[N], size_t length)
{
    uint16_t a = TC_CRC16_ISO14443A_INIT;
    if (length > N || N - length < 2 ||
        tiny_crypto::crc16_update(a, {frame, length}) != TC_OK)
        return false;
    frame[length] = static_cast<uint8_t>(a);
    frame[length + 1] = static_cast<uint8_t>(a >> 8);
    return true;
}

int main()
{
    uint8_t frame[11] = "123456789";
    const tiny_crypto::bytes chunks[] = {{frame, 4}, {frame + 4, 5}};
    uint32_t crc = TC_CRC32_INIT;
    uint16_t a = TC_CRC16_ISO14443A_INIT;
    uint16_t b = TC_CRC16_ISO14443B_INIT;
    for (auto chunk : chunks) {
        if (tiny_crypto::crc32_update(crc, chunk) != TC_OK ||
            tiny_crypto::crc16_update(a, chunk) != TC_OK ||
            tiny_crypto::crc16_update(b, chunk) != TC_OK)
            return 1;
    }
    if (crc != 0x340bc6d9u || static_cast<uint32_t>(~crc) != 0xcbf43926u ||
        a != 0xbf05u || static_cast<uint16_t>(~b) != 0x906eu)
        return 1;
    if (append_crc_a(frame, 12) || append_crc_a(frame, 10))
        return 1;
    return append_crc_a(frame, 9) && frame[9] == 0x05 && frame[10] == 0xbf ? 0 : 1;
}
```

## Check the result

Save as `crc.cpp` and run from the library checkout.

```sh
cmake -S . -B build-crc -DTINY_CRYPTO_ENABLE_CRC=ON -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build-crc --target tiny-crypto-c
cmake --install build-crc --prefix "$PWD/build-crc/install"
c++ -std=c++11 -Ibuild-crc/install/include crc.cpp build-crc/install/lib/libtiny-crypto-c.a -o build-crc/crc
./build-crc/crc
```

The 11-byte array has room for nine data bytes and two checksum bytes.
The first two calls test a reported length larger than the array and a
length that leaves only one spare byte. Both must fail. The last call
appends `0xbf05` low byte first, producing the trailer `05 bf`. Exit
status zero confirms all three outcomes.

A null pointer with a nonzero length or a span overlapping the
register returns `TC_ERROR` and preserves the register. An empty chunk
leaves the running value intact.
