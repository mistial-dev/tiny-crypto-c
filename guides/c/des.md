<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check legacy DES and 3DES records in C

Use these examples to reproduce a legacy device's output or recover stored
data. DES has only 56 effective key bits.
[NIST withdrew its Triple DES recommendation](https://csrc.nist.gov/pubs/sp/800/67/r2/final)
in 2024. The encryption calls here reproduce test records. Choose
[authenticated encryption](/c/aead/) for new data.

## Check the key and the chaining mode separately

First, test a single eight-byte block with DES in electronic codebook
mode (ECB). The key `133457799BBCDFF1` and plaintext `0123456789ABCDEF`
should produce `85E813540F0AB405`. ECB takes exactly one block and uses
no initialization vector (IV).

Next, switch to three-key Triple DES (3DES, also called TDEA) in cipher
block chaining mode (CBC). The text `Now is the time ` includes a final
space. Count it and exclude the string's terminating zero. Those 16 bytes
fill two blocks. Encrypt them separately. Try decrypting the whole record
first, then restart and decrypt one block at a time. With the eight-byte IV
`1234567890ABCDEF`, expect
`F3C0FF026C023089656FBB169DEF7EDB`.

Use one `struct TC_DES_ctx` for both checks. `TC_DES_init` chooses the cipher from
the key length and clears the IV. Call `TC_DES_set_iv` after loading the 3DES key.

The last check reads a two-key 3DES record. Its key is the 16 bytes
`0123456789abcdef23456789abcdef01`. The cipher uses the first eight
bytes again for the third DES step. With the same IV and text, this
produces `134b98f8eeb3f6079f1a82e0640d5f2f`. Both CBC records are 16
bytes long. Use the key format to choose between them.

The first check uses an eight-byte key. One-key DES needs the
[`TC_FOOTGUN_SINGLE_DES` switch](/footguns-c/#one-key-des), which is off by
default because exhaustive search recovers a 56-bit key. Leave it off unless a
card or device protocol requires DES. Two- and three-key TDEA are deprecated and need no switch.
The build commands below turn the switch on for this test program.

```c
#include <tiny_crypto/des.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t key[] = {
        0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1
    };
    const uint8_t plain[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
    };
    const uint8_t expected[] = {
        0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05
    };
    const uint8_t bundle[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23
    };
    const uint8_t iv[] = {
        0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef
    };
    const uint8_t chained[] = {
        0xf3, 0xc0, 0xff, 0x02, 0x6c, 0x02, 0x30, 0x89,
        0x65, 0x6f, 0xbb, 0x16, 0x9d, 0xef, 0x7e, 0xdb
    };
    const char message[] = "Now is the time ";
    uint8_t block[sizeof plain];
    uint8_t data[sizeof message - 1];
    struct TC_DES_ctx ctx = {0};
    int result = 1;

    memcpy(block, plain, sizeof block);
    if (TC_DES_init(&ctx, (TC_bytes){key, sizeof key}) != TC_OK ||
        TC_DES_ECB_encrypt(&ctx, (TC_buffer){block, sizeof block}) != TC_OK ||
        memcmp(block, expected, sizeof block) != 0 ||
        TC_DES_ECB_decrypt(&ctx, (TC_buffer){block, sizeof block}) != TC_OK ||
        memcmp(block, plain, sizeof block) != 0) {
        fputs("DES block check failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, message, sizeof data);
    if (TC_DES_init(&ctx, (TC_bytes){bundle, sizeof bundle}) != TC_OK ||
        TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CBC_encrypt(&ctx, (TC_buffer){data, 8}) != TC_OK ||
        TC_DES_CBC_encrypt(&ctx, (TC_buffer){data + 8, 8}) != TC_OK ||
        memcmp(data, chained, sizeof data) != 0) {
        fputs("3DES-CBC encryption check failed\n", stderr);
        goto cleanup;
    }
    if (TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CBC_decrypt(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, message, sizeof data) != 0) {
        fputs("3DES-CBC decryption check failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, chained, sizeof data);
    if (TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CBC_decrypt(&ctx, (TC_buffer){data, 8}) != TC_OK ||
        TC_DES_CBC_decrypt(&ctx, (TC_buffer){data + 8, 8}) != TC_OK ||
        memcmp(data, message, sizeof data) != 0) {
        fputs("3DES-CBC restart failed\n", stderr);
        goto cleanup;
    }

    const uint8_t two_key[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01
    };
    uint8_t record[] = {
        0x13, 0x4b, 0x98, 0xf8, 0xee, 0xb3, 0xf6, 0x07,
        0x9f, 0x1a, 0x82, 0xe0, 0x64, 0x0d, 0x5f, 0x2f
    };
    if (TC_DES_init(&ctx, (TC_bytes){two_key, sizeof two_key}) != TC_OK ||
        TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CBC_decrypt(&ctx, (TC_buffer){record, sizeof record}) != TC_OK ||
        memcmp(record, message, sizeof record) != 0) {
        fputs("Two-key CBC decryption failed\n", stderr);
        goto cleanup;
    }
    puts("DES and 3DES passed");
    result = 0;

cleanup:
    TC_DES_ctx_clear(&ctx);
    return result;
}
```

## Build and run

Save the program as `des_example.c` in the repository root. These commands
install the full profile into a local directory so the headers match the library.

```sh
cmake -S . -B build-des -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_TARGET=full -DCMAKE_INSTALL_LIBDIR=lib \
  -DTINY_CRYPTO_FOOTGUN_SINGLE_DES=ON \
  -DCMAKE_INSTALL_PREFIX="$PWD/build-des/install"
cmake --build build-des
cmake --install build-des
cc -std=c99 -Ibuild-des/install/include des_example.c \
  build-des/install/lib/libtiny-crypto-c.a -o des_example
./des_example
```

Expect `DES and 3DES passed`. In a custom build enable
`TINY_CRYPTO_ENABLE_DES` and `TINY_CRYPTO_DES_ENABLE_TDES`.
For both `TINY_CRYPTO_DES_ENABLE_ECB` and `TINY_CRYPTO_DES_ENABLE_CBC`,
enable the mode and its `_ENCRYPT` and `_DECRYPT` options.

## Read a bundle and restart a record

`TC_DES_init` accepts an eight-byte DES key, a 16-byte bundle
(`K1 || K2`) or a 24-byte bundle (`K1 || K2 || K3`). A 16-byte
bundle reuses K1 for K3. Key parity bits are ignored.
`TINY_CRYPTO_DES_REJECT_WEAK_KEYS=ON` rejects weak and semi-weak
components and adjacent equal keys that reduce the bundle to single DES.
Stop on `TC_ERROR` and check the key length and rejection policy.
The cleanup label wipes the context on every exit, including a failed setup.

CBC overwrites the input in place and keeps the last ciphertext block
for the next call. Pass multiples of eight bytes. A partial block returns
`TC_ERROR` with the data and state unchanged. Before decrypting from
the beginning, restore the original IV with `TC_DES_set_iv`. If only
the first plaintext block looks wrong, compare the IV with the record's
first eight bytes when the format stores it there.

Matching these test bytes checks the implementation. For a record with
a [message authentication code](/c/mac/), verify the tag over the exact
bytes the format specifies before trusting the result.

## Match the device's mode

Select the corresponding `TINY_CRYPTO_DES_ENABLE_` option. Load an eight-byte
IV or counter block after key setup. Keep the same context for each part of
one record.

| Mode | C calls | What to pass |
| --- | --- | --- |
| CTR and OFB | `TC_DES_CTR_crypt`, `TC_DES_OFB_crypt` | Any byte count. Each mode uses its own call in both directions and keeps unused bytes. |
| CFB1 | `TC_DES_CFB1_encrypt`, `TC_DES_CFB1_decrypt` | Packed bytes and a bit count, most significant bit first. |
| CFB8 | `TC_DES_CFB8_encrypt`, `TC_DES_CFB8_decrypt` | Any whole number of bytes. |
| CFB64 | `TC_DES_CFB64_encrypt`, `TC_DES_CFB64_decrypt` | Eight-byte segments. A short final segment ends the record. |

Some card protocols specify the inverse block cipher inside CBC.
Only for those records, use `TC_DES_CBC_encrypt_inverse` and `TC_DES_CBC_decrypt_inverse`
with `TINY_CRYPTO_DES_ENABLE_CBC_ENCRYPT_INVERSE` and
`TINY_CRYPTO_DES_ENABLE_CBC_DECRYPT_INVERSE`.

## Check three feedback sizes

Replace `des_example.c` with this program, then compile and run it
as before. Use the full profile or enable `TINY_CRYPTO_DES_ENABLE_CFB1`,
`TINY_CRYPTO_DES_ENABLE_CFB8` and `TINY_CRYPTO_DES_ENABLE_CFB64`
with both encryption and decryption. The numbers give the feedback
segment size in bits.

Keep the three-key bundle, IV and message from the earlier CBC test.
These are public values for comparing legacy modes. Each test starts
at the beginning of the same sample record.

- CFB1 processes 13 bits of the first two bytes. The last three bits
  belong to the next field. Comparing both bytes checks that those bits
  survived.
- CFB8 processes all 16 bytes. A split after byte three leaves both
  chunks aligned to whole segments.
- CFB64 processes eight bytes and then a five-byte final segment. The
  library rejects an attempt to append the remaining three bytes.
  Reload the IV to read the 13-byte record again.

```c
#include <tiny_crypto/des.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t key[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23
    };
    const uint8_t iv[] = {
        0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef
    };
    const char plain[] = "Now is the time ";
    const uint8_t cfb1[] = {
        0xd9, 0xe7
    };
    const uint8_t cfb8[] = {
        0xee, 0x9b, 0x04, 0xff, 0xca, 0xce, 0xc8, 0x06,
        0x70, 0x60, 0x68, 0x00, 0xfa, 0x2e, 0xe5, 0xdf
    };
    const uint8_t cfb64[] = {
        0xee, 0x7e, 0xc7, 0x5c, 0x1a, 0x10, 0x13, 0x01,
        0xc4, 0xab, 0x2f, 0x10, 0x46
    };
    uint8_t data[sizeof plain - 1];
    struct TC_DES_ctx ctx = {0};
    int result = 1;
    if (TC_DES_init(&ctx, (TC_bytes){key, sizeof key}) != TC_OK) {
        fputs("key setup failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CFB1_encrypt(&ctx, (TC_buffer){data, 2}, 13) != TC_OK ||
        memcmp(data, cfb1, sizeof cfb1) != 0 ||
        TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CFB1_decrypt(&ctx, (TC_buffer){data, 2}, 13) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("CFB1 failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CFB8_encrypt(&ctx, (TC_buffer){data, 3}) != TC_OK ||
        TC_DES_CFB8_encrypt(&ctx, (TC_buffer){data + 3, sizeof data - 3}) != TC_OK ||
        memcmp(data, cfb8, sizeof cfb8) != 0 ||
        TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CFB8_decrypt(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("CFB8 failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CFB64_encrypt(&ctx, (TC_buffer){data, 8}) != TC_OK ||
        TC_DES_CFB64_encrypt(&ctx, (TC_buffer){data + 8, 5}) != TC_OK ||
        memcmp(data, cfb64, sizeof cfb64) != 0 ||
        TC_DES_CFB64_encrypt(&ctx, (TC_buffer){data + 13, 3}) != TC_ERROR ||
        TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CFB64_decrypt(&ctx, (TC_buffer){data, 13}) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("CFB64 failed\n", stderr);
        goto cleanup;
    }
    puts("CFB1, CFB8 and CFB64 passed");
    result = 0;

cleanup:
    TC_DES_ctx_clear(&ctx);
    return result;
}
```

Expect `CFB1, CFB8 and CFB64 passed`. When a CFB64 input arrives in
three-byte reads, buffer the bytes until you have a complete eight-byte
segment. Submit a short segment only when you know the record has ended.

## Read a counter, output feedback or inverse CBC record

For CTR and OFB, a three-byte read can go straight to the cipher.
The first call leaves five bytes of keystream. The next call uses those
five bytes and one more eight-byte block. CTR advances a big-endian
counter. OFB feeds back the output of the previous cipher operation.

The first eight bytes of the CTR and OFB answers match here because
both start by encrypting the same eight-byte value. Check the second
block too. Inverse CBC uses the decryption primitive inside the sender's
chaining step. Select it only when the record format specifies that
convention.

Enable `TINY_CRYPTO_DES_ENABLE_CTR`, `TINY_CRYPTO_DES_ENABLE_OFB`
and both inverse CBC directions for the next program.

```c
#include <tiny_crypto/des.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t key[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23
    };
    const uint8_t iv[] = {
        0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef
    };
    const char plain[] = "Now is the time ";
    const uint8_t ctr[] = {
        0xee, 0x7e, 0xc7, 0x5c, 0x1a, 0x10, 0x13, 0x01,
        0xe2, 0x6a, 0xce, 0x7f, 0x78, 0x59, 0x67, 0x47
    };
    const uint8_t ofb[] = {
        0xee, 0x7e, 0xc7, 0x5c, 0x1a, 0x10, 0x13, 0x01,
        0x9a, 0x8a, 0x61, 0x00, 0x02, 0x66, 0x8e, 0x07
    };
    const uint8_t inverse[] = {
        0xff, 0x42, 0x1b, 0x4b, 0xb3, 0x8e, 0x2b, 0x32,
        0x7d, 0x12, 0x91, 0xbc, 0xfb, 0xdc, 0x27, 0x34
    };
    uint8_t data[sizeof plain - 1];
    struct TC_DES_ctx ctx = {0};
    int result = 1;
    if (TC_DES_init(&ctx, (TC_bytes){key, sizeof key}) != TC_OK) {
        fputs("key setup failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CTR_crypt(&ctx, (TC_buffer){data, 3}) != TC_OK ||
        TC_DES_CTR_crypt(&ctx, (TC_buffer){data + 3, sizeof data - 3}) != TC_OK ||
        memcmp(data, ctr, sizeof ctr) != 0 ||
        TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CTR_crypt(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("CTR failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_OFB_crypt(&ctx, (TC_buffer){data, 3}) != TC_OK ||
        TC_DES_OFB_crypt(&ctx, (TC_buffer){data + 3, sizeof data - 3}) != TC_OK ||
        memcmp(data, ofb, sizeof ofb) != 0 ||
        TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_OFB_crypt(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("OFB failed\n", stderr);
        goto cleanup;
    }

    memcpy(data, plain, sizeof data);
    if (TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CBC_encrypt_inverse(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, inverse, sizeof inverse) != 0 ||
        TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
        TC_DES_CBC_decrypt_inverse(&ctx, (TC_buffer){data, sizeof data}) != TC_OK ||
        memcmp(data, plain, sizeof data) != 0) {
        fputs("inverse CBC failed\n", stderr);
        goto cleanup;
    }
    puts("CTR, OFB and inverse CBC passed");
    result = 0;

cleanup:
    TC_DES_ctx_clear(&ctx);
    return result;
}
```

Expect `CTR, OFB and inverse CBC passed`. The expected ciphertexts in
both programs were checked with OpenSSL. For CTR, the two counter
blocks end in `ef` and `f0`. For inverse CBC, each block goes through
Triple DES decryption after combining the plaintext with the IV or the
previous ciphertext using XOR.
