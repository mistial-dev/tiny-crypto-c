<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Hash a message with SHA-256 and BLAKE2s in C++

A file reader can return a different number of bytes on each call.
Feed each piece to the same hash in order. The digest depends on the
bytes you read, so a one-byte read followed by a two-byte read should
give exactly the same answer as one three-byte read.

## Check the input one piece at a time

Use the three bytes `61 62 63`, the ASCII text `abc`. Send `a` first and
`bc` second. Including the trailing zero of a string literal or a newline
would change both results.

SHA-256 belongs to the SHA-2 family and always produces 32 bytes.
BLAKE2s lets you choose the length at the start. Select 32 bytes and
leave the key empty to reproduce [RFC 7693, Appendix B](https://www.rfc-editor.org/rfc/rfc7693#appendix-B).

```cpp
#include <tiny_crypto/hash.hpp>
#include <tiny_crypto/blake2.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    const uint8_t sha_expected[] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    const uint8_t blake_expected[] = {
        0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
        0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
        0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
        0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82
    };
    const uint8_t message[] = {'a', 'b', 'c'};
    uint8_t digest[32];
    tiny_crypto::SHA256 sha;
    tiny_crypto::BLAKE2s blake;
    const tiny_crypto::bytes first{message, 1};
    const tiny_crypto::bytes rest{message + 1, 2};

    if (sha.update(first) != TC_OK ||
        sha.update(rest) != TC_OK ||
        sha.finish(digest) != TC_OK ||
        std::memcmp(digest, sha_expected, sizeof digest) != 0) {
        std::fputs("SHA-256 check failed\n", stderr);
        return 1;
    }

    if (blake.init(sizeof digest) != TC_OK ||
        blake.update(first) != TC_OK ||
        blake.update(rest) != TC_OK ||
        blake.finish({digest, sizeof digest}) != TC_OK ||
        std::memcmp(digest, blake_expected, sizeof digest) != 0) {
        std::fputs("BLAKE2s check failed\n", stderr);
        return 1;
    }
    std::puts("Both digests matched");
    return 0;
}
```

## Build and run

Save the program as `hash_example.cpp` in the repository root. These commands
install the full profile into a local directory so the headers match the library.

```sh
cmake -S . -B build-hash -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_TARGET=full -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_PREFIX="$PWD/build-hash/install"
cmake --build build-hash
cmake --install build-hash
c++ -std=c++11 -Ibuild-hash/install/include hash_example.cpp \
  build-hash/install/lib/libtiny-crypto-c.a -o hash_example
./hash_example
```

Expect `Both digests matched`. For a custom build enable
`TINY_CRYPTO_ENABLE_SHA256`, `TINY_CRYPTO_SHA256_PUBLIC`,
`TINY_CRYPTO_SHA256_PUBLIC_STREAM` and `TINY_CRYPTO_ENABLE_BLAKE2`.

## Reuse the input buffer

Each update borrows the input for that call. You can refill the same
buffer after a successful update. Pass only the number of bytes you
received, especially for the final read. If a read fails, discard the
partial hash. Otherwise you could publish a digest of a truncated file.

The `SHA256` constructor starts the first message. A successful `finish`
starts a fresh message automatically. Use `reset()` to abandon a partial
SHA-256 message. For `BLAKE2s`, call `init` for each message. Both objects
clear their state when they leave scope.

## Choose an output length

Pass exactly as many bytes to the BLAKE2 output buffer as you requested
at initialization. A size mismatch returns `TC_ERROR`. You can retry
with a correctly sized buffer. BLAKE2s accepts 1 to 32 bytes and
BLAKE2b accepts 1 to 64. The length participates in the computation,
so taking the first 16 bytes of a 32-byte digest produces a different
result from asking for 16 bytes at initialization.

For SHA-2, choose the variant your file format names. SHA-224, SHA-384
and SHA-512 produce 28, 48 and 64 bytes respectively. Use a digest from
a trusted source when checking files. If the sender and receiver share
a secret, use a [message authentication code](/cpp/mac/) to authenticate
the message.
