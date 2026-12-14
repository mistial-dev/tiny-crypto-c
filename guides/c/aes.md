<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encrypt and decrypt AES blocks in C

A 32-byte message arrives in two reads. With cipher block chaining
(CBC), the first 16 bytes of ciphertext become the starting value for the
second block. Keep the same `TC_AES_ctx` structure between reads.
Reloading the initialization vector (IV) halfway through would give you a
correct first block and a wrong second block.

## Check each block against a published answer

The program uses the first two AES-128 blocks from
[NIST SP 800-38A, Appendix F.2.1 and F.2.2](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf).
It first checks that CBC rejects a 15-byte input. Then it encrypts one
block per call, compares all 32 ciphertext bytes with the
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
    if (TC_AES_CBC_encrypt(&ctx, (TC_buffer){data, 15}) != TC_ERROR ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("CBC partial block check failed\n", stderr);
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

For the fixed API, select `TINY_CRYPTO_AES_ENABLE_ECB`,
`TINY_CRYPTO_AES_ENABLE_CTR` or `TINY_CRYPTO_AES_ENABLE_OFB`. The next
program needs all three and both ECB directions.

| Mode | C calls | Input and state |
| --- | --- | --- |
| ECB | `TC_AES_ECB_encrypt`, `TC_AES_ECB_decrypt` with a `TC_AES_key_ctx` | One 16-byte block. Equal inputs reveal equal outputs under the same key. |
| CTR | `TC_AES_CTR_crypt` | Any byte count. Use a unique sequence of big-endian counter blocks per key. |
| OFB | `TC_AES_OFB_crypt` | Any byte count. Use a unique IV per key. |

## Check ECB, then split a stream after seven bytes

Replace `aes_example.c` with this program and repeat the compile and
run commands. It uses the first block from [NIST SP 800-38A, Appendix
F.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf)
for ECB and the first two blocks from F.5 and F.4 for CTR and OFB.

ECB transforms a single 16-byte block and needs only a key schedule.
CTR and OFB use a larger context to generate a stream
of bytes that you combine with the message. After seven bytes, the
cipher has nine bytes left from the first block. The next call uses
those nine and a fresh block for the other 16. Keep the same state
across the two calls, then reload the starting value to decrypt all
32 bytes in one call.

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
    const uint8_t plain[] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51
    };
    const uint8_t iv[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    const uint8_t ecb[] = {
        0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
        0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97
    };
    const uint8_t counter[] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
    };
    const uint8_t ctr[] = {
        0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26,
        0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce,
        0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff,
        0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff
    };
    const uint8_t ofb[] = {
        0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20,
        0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c, 0xfb, 0x4a,
        0x77, 0x89, 0x50, 0x8d, 0x16, 0x91, 0x8f, 0x03,
        0xf5, 0x3c, 0x52, 0xda, 0xc5, 0x4e, 0xd8, 0x25
    };
    uint8_t data[sizeof plain];
    struct TC_AES_key_ctx block_key = {0};
    struct TC_AES_ctx ctx = {0};
    int result = 1;

#if TC_AES_SBOX_RUNTIME_TABLES
    TC_AES_init_sbox();
#endif
    if (TC_AES_key_init(&block_key, (TC_bytes){key, sizeof key}) != TC_OK) {
        fputs("key setup failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_AES_ECB_encrypt(&block_key, (TC_buffer){data, 16}) != TC_OK ||
        memcmp(data, ecb, sizeof ecb) != 0 ||
        TC_AES_ECB_decrypt(&block_key, (TC_buffer){data, 16}) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("ECB failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_AES_init(&ctx, (TC_bytes){key, sizeof key}) != TC_OK ||
        TC_AES_set_iv(&ctx, (TC_bytes){counter, sizeof counter}) != TC_OK ||
        TC_AES_CTR_crypt(&ctx, (TC_buffer){data, 7}) != TC_OK ||
        TC_AES_CTR_crypt(&ctx, (TC_buffer){data + 7, sizeof data - 7}) != TC_OK ||
        memcmp(data, ctr, sizeof ctr) != 0 ||
        TC_AES_set_iv(&ctx, (TC_bytes){counter, sizeof counter}) != TC_OK ||
        TC_AES_CTR_crypt(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("CTR failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_AES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_AES_OFB_crypt(&ctx, (TC_buffer){data, 7}) != TC_OK ||
        TC_AES_OFB_crypt(&ctx, (TC_buffer){data + 7, sizeof data - 7}) != TC_OK ||
        memcmp(data, ofb, sizeof ofb) != 0 ||
        TC_AES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_AES_OFB_crypt(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("OFB failed\n", stderr);
        goto cleanup;
    }

    uint8_t last[16];
    memset(last, 0xff, sizeof last);
    if (TC_AES_set_iv(&ctx, (TC_bytes){last, sizeof last}) != TC_OK ||
        TC_AES_CTR_crypt(&ctx, (TC_buffer){data, sizeof data}) != TC_ERROR ||
        memcmp(data, plain, sizeof data) != 0 ||
        TC_AES_CTR_crypt(&ctx, (TC_buffer){data, 16}) != TC_OK) {
        fputs("CTR limit check failed\n", stderr);
        goto cleanup;
    }
    puts("AES-128 ECB, CTR and OFB passed");
    result = 0;

cleanup:
    TC_AES_key_ctx_clear(&block_key);
    TC_AES_ctx_clear(&ctx);
    return result;
}
```

Expect `AES-128 ECB, CTR and OFB passed`. A wrong byte at position
eight usually means the application lost the unused part of the first
keystream block. Check for a second initialization or IV reset between
the calls.

The final test sets every byte of the counter to `ff`. Only one counter
value remains. A request for 32 bytes fails before the cipher consumes
that value or overwrites any data. The next request for 16 bytes succeeds.

## Switch from AES-192 to AES-256 at run time

The same full build can read records that name different key sizes.
The next program loads a 24-byte key for the AES-192 block in F.1.3,
then a 32-byte key for AES-256 CBC in F.2.5. It keeps the original
IV separate from the writable copy. After encryption the copy holds
the last block of ciphertext.

```c
#include <tiny_crypto/aes.h>
#include <tiny_crypto/aes_dynamic.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t plain[] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51
    };
    const uint8_t iv[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    const uint8_t key192[] = {
        0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
        0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
        0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b
    };
    const uint8_t key256[] = {
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
        0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
        0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4
    };
    const uint8_t ecb[] = {
        0xbd, 0x33, 0x4f, 0x1d, 0x6e, 0x45, 0xf2, 0x5f,
        0xf7, 0x12, 0xa2, 0x14, 0x57, 0x1f, 0xa5, 0xcc
    };
    const uint8_t cbc[] = {
        0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba,
        0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b, 0xfb, 0xd6,
        0x9c, 0xfc, 0x4e, 0x96, 0x7e, 0xdb, 0x80, 0x8d,
        0x67, 0x9f, 0x77, 0x7b, 0xc6, 0x70, 0x2c, 0x7d
    };
    uint8_t block[16], chain[16];
    uint8_t data[sizeof plain];
    TC_AES_dynamic_key ctx = {0};
    int result = 1;

#if TC_AES_SBOX_RUNTIME_TABLES
    TC_AES_init_sbox();
#endif
    const TC_buffer single = {block, sizeof block};
    const TC_buffer state = {chain, sizeof chain};
    const TC_buffer text = {data, sizeof data};

    memcpy(block, plain, sizeof block);
    if (TC_AES_dynamic_key_init(&ctx, (TC_bytes){key192, sizeof key192}) != TC_OK ||
        TC_AES_dynamic_encrypt(&ctx, single) != TC_OK ||
        memcmp(block, ecb, sizeof block) != 0 ||
        TC_AES_dynamic_decrypt(&ctx, single) != TC_OK ||
        memcmp(block, plain, sizeof block) != 0) {
        fputs("AES-192 block failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    memcpy(chain, iv, sizeof chain);
    if (TC_AES_dynamic_key_init(&ctx, (TC_bytes){key256, sizeof key256}) != TC_OK ||
        TC_AES_dynamic_CBC_encrypt(&ctx, state, text) != TC_OK ||
        memcmp(data, cbc, sizeof data) != 0 ||
        memcmp(chain, cbc + 16, sizeof chain) != 0) {
        fputs("AES-256 CBC encryption failed\n", stderr);
        goto cleanup;
    }
    memcpy(chain, iv, sizeof chain);
    if (TC_AES_dynamic_CBC_decrypt(&ctx, state, text) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("AES-256 CBC decryption failed\n", stderr);
        goto cleanup;
    }
    puts("AES-192 and AES-256 passed");
    result = 0;

cleanup:
    TC_AES_dynamic_key_clear(&ctx);
    return result;
}
```

Expect `AES-192 and AES-256 passed`. When a custom build accepts a
key but an operation returns `TC_ERROR`, check the width selected for
that direction. For example, the block test needs 192 in both
`TINY_CRYPTO_AES_DYNAMIC_BLOCK_ENCRYPT_WIDTHS` and
`TINY_CRYPTO_AES_DYNAMIC_BLOCK_DECRYPT_WIDTHS`. The CBC test needs
256 in both `TINY_CRYPTO_AES_DYNAMIC_CBC_ENCRYPT_WIDTHS` and
`TINY_CRYPTO_AES_DYNAMIC_CBC_DECRYPT_WIDTHS`. The default
`configured` setting follows `TINY_CRYPTO_AES_DYNAMIC_WIDTHS`.
