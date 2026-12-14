<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encrypt and decrypt AES-CBC in C

A 32-byte message arrives in two reads. With cipher block chaining
(CBC), the first 16 bytes of ciphertext become the starting value for the
second block. Keep the same `TC_AES_ctx` structure between reads.
Reloading the initialization vector (IV) halfway through would give you a
correct first block and a wrong second block.

## Check each block against a published answer

The program uses the first two AES-128 blocks from
[NIST SP 800-38A, Appendix F.2.1 and F.2.2](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf).
It encrypts one block per call, compares all 32 ciphertext bytes with the
published answer and repeats the test with one 32-byte call. It restores
the starting IV before the repeat and again for decryption. The key and IV are
public test values.

A `TC_bytes` pair gives the library a read-only pointer and a byte count. A
`TC_buffer` pair selects the bytes to overwrite. The two buffers here point to
different halves of `data`.

```c
#include <tiny_crypto/aes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t key[] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    const uint8_t iv[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    const uint8_t plain[] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51
    };
    const uint8_t expected[] = {
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
        0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
        0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee,
        0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2
    };
    uint8_t data[sizeof plain];
    struct TC_AES_ctx ctx = {0};
    int result = 1;
    memcpy(data, plain, sizeof data);

#if TC_AES_SBOX_RUNTIME_TABLES
    TC_AES_init_sbox();
#endif
    if (TC_AES_init(&ctx, (TC_bytes){key, sizeof key}) != TC_OK ||
        TC_AES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK) {
        fputs("AES setup failed\n", stderr);
        goto cleanup;
    }
    if (TC_AES_CBC_encrypt(&ctx, (TC_buffer){data, 16}) != TC_OK ||
        TC_AES_CBC_encrypt(&ctx, (TC_buffer){data + 16, 16}) != TC_OK ||
        memcmp(data, expected, sizeof data) != 0) {
        fputs("AES-CBC encryption check failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_AES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_AES_CBC_encrypt(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, expected, sizeof data) != 0) {
        fputs("AES-CBC restart failed\n", stderr);
        goto cleanup;
    }

    if (TC_AES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_AES_CBC_decrypt(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("AES-CBC decryption check failed\n", stderr);
        goto cleanup;
    }
    puts("AES-CBC passed");
    result = 0;

cleanup:
    TC_AES_ctx_clear(&ctx);
    return result;
}
```

## Build and run

Save the program as `aes_example.c` in the repository root. These commands
install the full profile into a local directory so the headers match the library.

```sh
cmake -S . -B build-aes -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_TARGET=full -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_PREFIX="$PWD/build-aes/install"
cmake --build build-aes
cmake --install build-aes
cc -std=c99 -Ibuild-aes/install/include aes_example.c \
  build-aes/install/lib/libtiny-crypto-c.a -o aes_example
./aes_example
```

Expect `AES-CBC passed`. In a custom build enable `TINY_CRYPTO_ENABLE_AES`,
`TINY_CRYPTO_AES_ENABLE_CBC`, `TINY_CRYPTO_AES_ENABLE_CBC_ENCRYPT` and
`TINY_CRYPTO_AES_ENABLE_CBC_DECRYPT`. Set `TINY_CRYPTO_AES_KEY_BITS=128`
for these vectors. If you select runtime substitution tables, call
`TC_AES_init_sbox()` once at startup before sharing AES across threads.

## Handle a real message

CBC accepts multiples of 16 bytes. If a read gives you 21 bytes, process
the first 16 and save five for the next read. Follow your format's padding
rule at the end. A partial block passed directly to CBC returns `TC_ERROR`
and leaves the buffer and chaining state unchanged. Check every return
value before processing more data. The cleanup label wipes the context on every
exit, including a failed setup.

For a new message under the same key, load a fresh, unpredictable 16-byte
IV with `TC_AES_set_iv`. Save it with the ciphertext. CBC supplies
confidentiality alone. For a format that authenticates the IV and ciphertext,
verify its [message authentication code](/c/mac/) before decryption.
For a new format, use [authenticated encryption](/c/aead/).

## Choose the key size and mode

The fixed API accepts a 16-, 24- or 32-byte key when built with
`TINY_CRYPTO_AES_KEY_BITS` set to 128, 192 or 256 respectively.
The block size stays at 16 bytes.

For keys of different widths in one program, enable
`TINY_CRYPTO_AES_ENABLE_DYNAMIC` and `TINY_CRYPTO_AES_DYNAMIC_CBC`.
Set `TINY_CRYPTO_AES_DYNAMIC_WIDTHS=128-192-256` for all three.
Include `<tiny_crypto/aes_dynamic.h>`. Initialize a `TC_AES_dynamic_key` with
`TC_AES_dynamic_key_init`. Pass the key context and two separate writable buffers
to `TC_AES_dynamic_CBC_encrypt` or `TC_AES_dynamic_CBC_decrypt`. The first holds
the 16-byte IV and the second holds the data. Clear the schedule with
`TC_AES_dynamic_key_clear`.
Dynamic CBC writes the last ciphertext block back into the IV array.
Keep a copy of the starting IV for decryption.

For the fixed API, enable the corresponding `TINY_CRYPTO_AES_ENABLE_` option.

| Mode | C calls | Input and state |
| --- | --- | --- |
| ECB | `TC_AES_ECB_encrypt`, `TC_AES_ECB_decrypt` with `&ctx.key` | One 16-byte block. Equal inputs reveal equal outputs under the same key. |
| CTR | `TC_AES_CTR_crypt` | Any byte count. Use a unique sequence of big-endian counter blocks per key. |
| OFB | `TC_AES_OFB_crypt` | Any byte count. Use a unique IV per key. |

CTR and OFB use the same call in both directions. They keep unused
keystream bytes between calls, so a split after byte 21 works directly.
