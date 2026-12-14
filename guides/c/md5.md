<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify a legacy download checksum

You receive a file in chunks and have an MD5 checksum for the complete
file. Feed each chunk into the same context. Finalize only after the last
byte. A newline added during a text-mode read changes the result.

## Check the bytes of `abc`

Build the [full library](/c/examples/) and set `prefix` to the install
directory. Save this as `checksum.c` and run it with the following commands.

```sh
cc -std=c99 -I"$prefix/include" checksum.c "$prefix/lib/libtiny-crypto-c.a" -o checksum
./checksum
```

The first pass hashes the bytes in two chunks. The second checks the
whole buffer in one call. Both must produce the RFC 1321 test value
`900150983cd24fb0d6963f7d28e17f72`. A third pass includes a trailing
newline and must give a different result.

```c
#include <tiny_crypto/md5.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t data[] = {'a', 'b', 'c', '\n'};
    const uint8_t expected[TC_MD5_DIGESTLEN] = {
        0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
        0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72
    };
    struct TC_MD5_ctx ctx;
    uint8_t digest[TC_MD5_DIGESTLEN];
    if (TC_MD5_init(&ctx) != TC_OK)
        return 1;
    if (TC_MD5_update(&ctx, (TC_bytes){data, 1}) != TC_OK ||
        TC_MD5_update(&ctx, (TC_bytes){data + 1, 2}) != TC_OK ||
        TC_MD5_final(&ctx, digest) != TC_OK) {
        TC_MD5_ctx_clear(&ctx);
        return 1;
    }
    if (memcmp(digest, expected, sizeof digest) != 0)
        return 1;
    if (TC_MD5_digest((TC_bytes){data, 3}, digest) != TC_OK ||
        memcmp(digest, expected, sizeof digest) != 0)
        return 1;
    if (TC_MD5_digest((TC_bytes){data, sizeof data}, digest) != TC_OK ||
        memcmp(digest, expected, sizeof digest) == 0)
        return 1;
    puts("Both checksums matched. The newline changed the result.");
    return 0;
}
```

Use this check to reproduce a published checksum. To verify who signed
a download, see [signature verification](/c/ec/).
