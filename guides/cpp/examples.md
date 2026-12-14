<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

## Check the installed library

Save this as `check.cpp`. The two calls to `update` split the message
after the first byte. Compare the result with the one-shot digest,
then print the 32 bytes as hexadecimal.

```cpp
#include <tiny_crypto/hash.hpp>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t message[] = {'a', 'b', 'c'};
    uint8_t chunks[32], whole[32];
    tiny_crypto::SHA256 hash;
    if (hash.update({message, 1}) != TC_OK ||
        hash.update({message + 1, 2}) != TC_OK ||
        hash.finish(chunks) != TC_OK ||
        tiny_crypto::SHA256::digest(message, whole) != TC_OK)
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
c++ -std=c++11 -I"$prefix/include" check.cpp "$prefix/lib/libtiny-crypto-c.a" -o check
./check
```

See [hashing](/cpp/hash/) for a longer example with SHA-256 and BLAKE2s.

## Run the repository test

To check your build, run the repository's SHA-256 example from the root.
It hashes the three ASCII bytes of `abc` in one call and again in two
parts, then compares both digests with the expected bytes.

```sh
cmake -S . -B build-example -DTINY_CRYPTO_BUILD_TESTS=ON
cmake --build build-example --target test_example_sha256
ctest --test-dir build-example -R '^test_example_sha256$' --output-on-failure
```
