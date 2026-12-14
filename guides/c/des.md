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
