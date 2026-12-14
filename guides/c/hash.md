<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Hash a message with SHA-2, legacy SHA-1 and BLAKE2 in C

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

The two output arrays have room for the longest digest, SHA-512.
Each SHA call writes its own fixed number of bytes. Compare only that
many bytes, even when the array has room for more. The SHA checks run
one at a time, so they can share the storage in `TC_hash_context`. Use
separate contexts for streams that are active at the same time.

```c
#include <tiny_crypto/hash.h>
#include <tiny_crypto/blake2.h>
#include <stdio.h>
#include <string.h>

static int check(const uint8_t *digest, size_t length, const char *expected)
{
    const char digits[] = "0123456789abcdef";
    char hex[2 * TC_SHA512_DIGESTLEN + 1];
    if (length > TC_SHA512_DIGESTLEN) return 0;
    for (size_t i = 0; i < length; ++i) {
        hex[2 * i] = digits[digest[i] >> 4];
        hex[2 * i + 1] = digits[digest[i] & 15];
    }
    hex[2 * length] = '\0';
    puts(hex);
    return strcmp(hex, expected) == 0;
}

int main(void)
{
    const uint8_t message[] = {'a', 'b', 'c'};
    const uint8_t key[] = {'k', 'e', 'y'};
    const TC_bytes all = {message, sizeof message};
    const TC_bytes first = {message, 1}, rest = {message + 1, 2};
    uint8_t direct[TC_SHA512_DIGESTLEN], streamed[TC_SHA512_DIGESTLEN];
    TC_hash_context sha = {0};
    struct TC_BLAKE2S_ctx small = {0};
    struct TC_BLAKE2B_ctx large = {0};
    int result = 1;

    if (TC_SHA256_digest(all, direct) != TC_OK ||
        TC_SHA256_init(&sha.sha256) != TC_OK ||
        TC_SHA256_update(&sha.sha256, first) != TC_OK ||
        TC_SHA256_update(&sha.sha256, rest) != TC_OK ||
        TC_SHA256_final(&sha.sha256, streamed) != TC_OK ||
        memcmp(direct, streamed, TC_SHA256_DIGESTLEN) != 0 ||
        !check(streamed, TC_SHA256_DIGESTLEN,
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
        TC_SHA256_ctx_clear(&sha.sha256);
        goto cleanup;
    }

    if (TC_SHA224_digest(all, direct) != TC_OK ||
        TC_SHA224_init(&sha.sha224) != TC_OK ||
        TC_SHA224_update(&sha.sha224, first) != TC_OK ||
        TC_SHA224_update(&sha.sha224, rest) != TC_OK ||
        TC_SHA224_final(&sha.sha224, streamed) != TC_OK ||
        memcmp(direct, streamed, TC_SHA224_DIGESTLEN) != 0 ||
        !check(streamed, TC_SHA224_DIGESTLEN,
               "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7")) {
        TC_SHA224_ctx_clear(&sha.sha224);
        goto cleanup;
    }

    if (TC_SHA384_digest(all, direct) != TC_OK ||
        TC_SHA384_init(&sha.sha384) != TC_OK ||
        TC_SHA384_update(&sha.sha384, first) != TC_OK ||
        TC_SHA384_update(&sha.sha384, rest) != TC_OK ||
        TC_SHA384_final(&sha.sha384, streamed) != TC_OK ||
        memcmp(direct, streamed, TC_SHA384_DIGESTLEN) != 0 ||
        !check(streamed, TC_SHA384_DIGESTLEN,
               "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
               "8086072ba1e7cc2358baeca134c825a7")) {
        TC_SHA384_ctx_clear(&sha.sha384);
        goto cleanup;
    }

    if (TC_SHA512_digest(all, direct) != TC_OK ||
        TC_SHA512_init(&sha.sha512) != TC_OK ||
        TC_SHA512_update(&sha.sha512, first) != TC_OK ||
        TC_SHA512_update(&sha.sha512, rest) != TC_OK ||
        TC_SHA512_final(&sha.sha512, streamed) != TC_OK ||
        memcmp(direct, streamed, TC_SHA512_DIGESTLEN) != 0 ||
        !check(streamed, TC_SHA512_DIGESTLEN,
               "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
               "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")) {
        TC_SHA512_ctx_clear(&sha.sha512);
        goto cleanup;
    }

    if (TC_SHA1_digest(all, direct) != TC_OK ||
        TC_SHA1_init(&sha.sha1) != TC_OK ||
        TC_SHA1_update(&sha.sha1, first) != TC_OK ||
        TC_SHA1_update(&sha.sha1, rest) != TC_OK ||
        TC_SHA1_final(&sha.sha1, streamed) != TC_OK ||
        memcmp(direct, streamed, TC_SHA1_DIGESTLEN) != 0 ||
        !check(streamed, TC_SHA1_DIGESTLEN,
               "a9993e364706816aba3e25717850c26c9cd0d89d")) {
        TC_SHA1_ctx_clear(&sha.sha1);
        goto cleanup;
    }

    if (TC_BLAKE2S_init(&small, 32, (TC_bytes){NULL, 0}) != TC_OK ||
        TC_BLAKE2S_update(&small, first) != TC_OK ||
        TC_BLAKE2S_update(&small, rest) != TC_OK ||
        TC_BLAKE2S_final(&small, (TC_buffer){streamed, 32}) != TC_OK ||
        !check(streamed, 32, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"))
        goto cleanup;

    if (TC_BLAKE2S_init(&small, 16, (TC_bytes){NULL, 0}) != TC_OK ||
        TC_BLAKE2S_update(&small, first) != TC_OK ||
        TC_BLAKE2S_update(&small, rest) != TC_OK ||
        TC_BLAKE2S_final(&small, (TC_buffer){streamed, 16}) != TC_OK ||
        !check(streamed, 16, "aa4938119b1dc7b87cbad0ffd200d0ae"))
        goto cleanup;

    if (TC_BLAKE2B_init(&large, 32, (TC_bytes){key, sizeof key}) != TC_OK ||
        TC_BLAKE2B_update(&large, first) != TC_OK ||
        TC_BLAKE2B_update(&large, rest) != TC_OK ||
        TC_BLAKE2B_final(&large, (TC_buffer){streamed, 32}) != TC_OK ||
        !check(streamed, 32, "0330531d097355a3f72e80d55c1245ccf79f1704431c6e3887938320442c23c0"))
        goto cleanup;

    result = 0;
cleanup:
    TC_BLAKE2S_ctx_clear(&small);
    TC_BLAKE2B_ctx_clear(&large);
    return result;
}
```

## Build and run

Save the program as `hash_example.c` in the repository root. These commands
install the full profile into a local directory so the headers match the library.

```sh
cmake -S . -B build-hash -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_TARGET=full -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_PREFIX="$PWD/build-hash/install"
cmake --build build-hash
cmake --install build-hash
cc -std=c99 -Ibuild-hash/install/include hash_example.c \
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

Each successful SHA or BLAKE2 `_final` call wipes its context.
Call the corresponding `_init` again for a new message. If you stop
early, call the clear function for the active member of the union. For
example, a failed SHA-384 update goes through `TC_SHA384_ctx_clear`
before control reaches the shared BLAKE2 cleanup.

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
receiver share a secret, use a [message authentication code](/c/mac/) to authenticate
the message.
