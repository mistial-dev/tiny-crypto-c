<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

## Try both encodings in C++

Use the full build and save this program as `identify.cpp`. The reader
returns a view of each field. That means it points into the arrays you
give it. Keep both arrays alive while you inspect the results.

```cpp
#include <tiny_crypto/der.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    const uint8_t first[] = {
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
    };
    const uint8_t second[] = {
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00
    };
    tiny_crypto::der::algorithm a, b;
    if (tiny_crypto::der::read_algorithm_identifier({first, sizeof first}, a) != TC_TLV_OK ||
        tiny_crypto::der::read_algorithm_identifier({second, sizeof second}, b) != TC_TLV_OK)
        return 1;

    if (a.oid.length != 9 || b.oid.length != 9 ||
        std::memcmp(a.oid.data, first + 4, 9) || std::memcmp(b.oid.data, first + 4, 9))
        return 2;
    if (a.parameters.length != 0 || b.parameters.length != 2 ||
        b.parameters.data[0] != 0x05 || b.parameters.data[1] != 0x00)
        return 3;

    std::puts("Both identify SHA-256. Only the second has an explicit NULL.");
    if (tiny_crypto::der::read_algorithm_identifier({second, sizeof second - 1}, b) != TC_TLV_INVALID)
        return 4;
    std::puts("The reader rejected the truncated sequence.");
    return 0;
}
```

The comparison starts at `first + 4` because the first four bytes describe
the sequence and OID. The reader returns just the nine OID bytes. It
keeps the tag and length of the parameter, so you can tell which row
you received.

The last call hides the final byte. The sequence still promises 13 bytes
but only 12 remain. Expect the program to print both lines and exit with
status zero. If it returns 4, the truncation check failed.
