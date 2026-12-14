<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Hash a message with SHA-2, legacy SHA-1 and BLAKE2 in C++

A file reader can return a different number of bytes on each call.
Feed each piece to the same hash in order. The digest depends on the
bytes you read, so a one-byte read followed by a two-byte read should
give exactly the same answer as one three-byte read.

## Check the input one piece at a time

Use the three bytes `61 62 63`, the ASCII text `abc`. Send `a` first and
`bc` second. Including the trailing zero of a string literal or a newline
would change every result.

For each SHA variant, hash all three bytes in one call, then stream
the two pieces. Check that both answers agree and compare the result
with the known digest. The SHA-1 case is for reading legacy formats.
For a new file format, start with SHA-256.

BLAKE2 takes the digest length in bytes at initialization. First ask
BLAKE2s for 32 bytes with an empty key to reproduce
[RFC 7693, Appendix B](https://www.rfc-editor.org/rfc/rfc7693#appendix-B).
Then ask for 16 bytes. Finally, give BLAKE2b the three ASCII bytes
`key` as a test key and ask for 32 bytes. Pass the key separately from
the message. The program prints the results for these public test
inputs only.

The `check_sha` template uses the selected type's `digest_size` to size
both arrays. For example, `check_sha<tc::SHA256>` calls
`tc::SHA256::digest` on the whole message and feeds the same bytes to a
`tc::SHA256` object in two updates. For BLAKE2, the second template
argument sets the output length.

```cpp
#include <tiny_crypto/hash.hpp>
#include <tiny_crypto/blake2.hpp>
#include <cstdio>
#include <cstring>

namespace tc = tiny_crypto;
static const uint8_t message[] = {'a', 'b', 'c'};

static bool check(const uint8_t *digest, size_t length, const char *expected)
{
    const char digits[] = "0123456789abcdef";
    char hex[2 * TC_SHA512_DIGESTLEN + 1];
    if (length > TC_SHA512_DIGESTLEN) return false;
    for (size_t i = 0; i < length; ++i) {
        hex[2 * i] = digits[digest[i] >> 4];
        hex[2 * i + 1] = digits[digest[i] & 15];
    }
    hex[2 * length] = '\0';
    std::puts(hex);
    return std::strcmp(hex, expected) == 0;
}

template<class Hash>
bool check_sha(const char *expected)
{
    uint8_t direct[Hash::digest_size], streamed[Hash::digest_size];
    Hash stream;
    return Hash::digest(message, direct) == TC_OK &&
           stream.update(tc::bytes{message, 1}) == TC_OK &&
           stream.update(tc::bytes{message + 1, 2}) == TC_OK &&
           stream.finish(streamed) == TC_OK &&
           std::memcmp(direct, streamed, sizeof direct) == 0 &&
           check(streamed, sizeof streamed, expected);
}

template<class Hash, size_t N>
bool check_blake(const char *expected, tc::bytes key = {})
{
    uint8_t digest[N];
    Hash stream;
    return stream.init(N, key) == TC_OK &&
           stream.update({message, 1}) == TC_OK &&
           stream.update({message + 1, 2}) == TC_OK &&
           stream.finish({digest, N}) == TC_OK &&
           check(digest, N, expected);
}

int main()
{
    const uint8_t key[] = {'k', 'e', 'y'};
    if (!check_sha<tc::SHA256>(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))
        return 1;
    if (!check_sha<tc::SHA224>(
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"))
        return 1;
    if (!check_sha<tc::SHA384>(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
            "8086072ba1e7cc2358baeca134c825a7"))
        return 1;
    if (!check_sha<tc::SHA512>(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"))
        return 1;
    if (!check_sha<tc::SHA1>(
            "a9993e364706816aba3e25717850c26c9cd0d89d"))
        return 1;
    if (!check_blake<tc::BLAKE2s, 32>(
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"))
        return 1;
    if (!check_blake<tc::BLAKE2s, 16>(
            "aa4938119b1dc7b87cbad0ffd200d0ae"))
        return 1;
    if (!check_blake<tc::BLAKE2b, 32>(
            "0330531d097355a3f72e80d55c1245ccf79f1704431c6e3887938320442c23c0",
            {key, sizeof key}))
        return 1;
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

Expect eight lines of hexadecimal output in this order.

1. SHA-256, SHA-224, SHA-384, SHA-512 and SHA-1, one digest per line.
2. BLAKE2s-256 and BLAKE2s-128 with an empty key.
3. BLAKE2b-256 with the test key.

Exit status 1 means a call failed or a digest differed. For a custom
build, enable `TINY_CRYPTO_ENABLE_BLAKE2` and both SHA interfaces. For
SHA-256, enable `TINY_CRYPTO_ENABLE_SHA256`, `TINY_CRYPTO_SHA256_PUBLIC`,
`TINY_CRYPTO_SHA256_PUBLIC_ONESHOT` and `TINY_CRYPTO_SHA256_PUBLIC_STREAM`.
Use the same switches with `SHA224`, `SHA384`, `SHA512` and `SHA1` for
the other variants.

## Reuse the input buffer

Each update borrows the input for that call. You can refill the same
buffer after a successful update. Pass only the number of bytes you
received, especially for the final read. If a read fails, discard the
partial hash. Otherwise you could publish a digest of a truncated file.

Each SHA constructor starts the first message. A successful `finish`
starts a fresh message automatically. Use `reset()` to abandon a partial
SHA message. For either BLAKE2 variant, call `init` for each message. All objects
clear their state when they leave scope.

## Choose an output length

Pass exactly as many bytes to the BLAKE2 output buffer as you requested
at initialization. A size mismatch returns `TC_ERROR`. You can retry
with a correctly sized buffer. BLAKE2s accepts 1 to 32 bytes and
BLAKE2b accepts 1 to 64. The length participates in the computation,
so taking the first 16 bytes of a 32-byte digest produces a different
result from asking for 16 bytes at initialization.

BLAKE2s accepts keys up to 32 bytes and BLAKE2b up to 64. Keep real
keys secret and clear your own key buffer after use. The hexadecimal
comparison in this example checks public test values. For secret-key
authentication, use constant-time tag verification.

For SHA-2, choose the variant your file format names. SHA-224, SHA-256,
SHA-384 and SHA-512 produce 28, 32, 48 and 64 bytes respectively. The
legacy SHA-1 digest is 20 bytes.

Use a digest from a trusted source when checking files. If the sender and
receiver share a secret, use a [message authentication code](/cpp/mac/) to authenticate
the message.
