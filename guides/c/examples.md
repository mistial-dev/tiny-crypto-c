<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

## Check the installed library

Save this as `check.c`. The two calls to `update` split the message
after the first byte. Compare the result with the one-shot digest,
then print the 32 bytes as hexadecimal.

```c
#include <tiny_crypto/hash.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t message[] = {'a', 'b', 'c'};
    uint8_t chunks[32], whole[32];
    struct TC_SHA256_ctx hash;
    if (TC_SHA256_init(&hash) != TC_OK)
        return 1;
    if (TC_SHA256_update(&hash, (TC_bytes){message, 1}) != TC_OK ||
        TC_SHA256_update(&hash, (TC_bytes){message + 1, 2}) != TC_OK ||
        TC_SHA256_final(&hash, chunks) != TC_OK) {
        TC_SHA256_ctx_clear(&hash);
        return 1;
    }
    if (TC_SHA256_digest((TC_bytes){message, sizeof message}, whole) != TC_OK)
        return 1;
    if (memcmp(chunks, whole, sizeof whole) != 0)
        return 1;
    for (size_t i = 0; i < sizeof whole; ++i)
        printf("%02x", (unsigned)whole[i]);
    putchar('\n');
    return 0;
}
```

```sh
cc -std=c99 -I"$prefix/include" check.c "$prefix/lib/libtiny-crypto-c.a" -o check
./check
```

See [hashing](/c/hash/) for a longer example with SHA-256 and BLAKE2s.
