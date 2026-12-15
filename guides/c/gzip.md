<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

## Decode two members and reject a corrupt checksum

Build this C99 program with the [desktop library](/building/). Each member
contains `abc`. Together they fill the six-byte destination exactly. The
second call flips one bit in the last member’s CRC. Even though the first
member decoded correctly, the caller must discard the entire result.

```c
#include <tiny_crypto/gzip.h>
#include <string.h>

int main(void)
{
    const uint8_t member[] = {
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 76, 74, 6, 0,
        194, 65, 36, 53, 3, 0, 0, 0
    };
    uint8_t stream[2 * sizeof member];
    memcpy(stream, member, sizeof member);
    memcpy(stream + sizeof member, member, sizeof member);

    static TC_GZIP_workspace workspace;
    uint8_t decoded[6];
    TC_buffer output = {decoded, sizeof decoded};
    TC_bytes input = {stream, sizeof stream};
    size_t work = 10000;
    size_t length = 0;
    if (TC_GZIP_decode(input, &workspace, &work, output, &length) != TC_GZIP_OK ||
        length != sizeof decoded || memcmp(decoded, "abcabc", length) != 0) {
        return 1;
    }

    /* Each trailer holds four CRC bytes followed by four size bytes. */
    stream[sizeof stream - 8] ^= 1;
    work = 10000;
    if (TC_GZIP_decode(input, &workspace, &work, output, &length) != TC_GZIP_INVALID) {
        return 2;
    }
    const uint8_t cleared[sizeof decoded] = {0};
    return memcmp(decoded, cleared, sizeof decoded) == 0 ? 0 : 3;
}
```

Exit status zero means both checks passed. See the [Rust example](/rust/gzip/)
for the same input and expected bytes.
