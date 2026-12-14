<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check legacy DES and 3DES records in C++

Use these examples to reproduce a legacy device's output or recover stored
data. DES has only 56 effective key bits.
[NIST withdrew its Triple DES recommendation](https://csrc.nist.gov/pubs/sp/800/67/r2/final)
in 2024. The encryption calls here reproduce test records. Choose
[authenticated encryption](/cpp/aead/) for new data.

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

The `tiny_crypto::DES` object selects DES or 3DES from the key array length. Its
second `init` call installs the new key and IV together.

```cpp
#include <tiny_crypto/des.hpp>
#include <cstdio>
#include <cstring>

int main()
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
    tiny_crypto::DES cipher;

    std::memcpy(block, plain, sizeof block);
    if (cipher.init(key) != TC_OK ||
        cipher.encrypt_ecb(block) != TC_OK ||
        std::memcmp(block, expected, sizeof block) != 0 ||
        cipher.decrypt_ecb(block) != TC_OK ||
        std::memcmp(block, plain, sizeof block) != 0) {
        std::fputs("DES block check failed\n", stderr);
        return 1;
    }

    std::memcpy(data, message, sizeof data);
    if (cipher.init(bundle, iv) != TC_OK ||
        cipher.encrypt_cbc({data, 8}) != TC_OK ||
        cipher.encrypt_cbc({data + 8, 8}) != TC_OK ||
        std::memcmp(data, chained, sizeof data) != 0) {
        std::fputs("3DES-CBC encryption check failed\n", stderr);
        return 1;
    }
    if (cipher.set_iv(iv) != TC_OK ||
        cipher.decrypt_cbc(data) != TC_OK ||
        std::memcmp(data, message, sizeof data) != 0) {
        std::fputs("3DES-CBC decryption check failed\n", stderr);
        return 1;
    }

    std::memcpy(data, chained, sizeof data);
    if (cipher.set_iv(iv) != TC_OK ||
        cipher.decrypt_cbc({data, 8}) != TC_OK ||
        cipher.decrypt_cbc({data + 8, 8}) != TC_OK ||
        std::memcmp(data, message, sizeof data) != 0) {
        std::fputs("3DES-CBC restart failed\n", stderr);
        return 1;
    }
    std::puts("DES and 3DES passed");
    return 0;
}
```

## Build and run

Save the program as `des_example.cpp` in the repository root. These commands
install the full profile into a local directory so the headers match the library.

```sh
cmake -S . -B build-des -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_TARGET=full -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_PREFIX="$PWD/build-des/install"
cmake --build build-des
cmake --install build-des
c++ -std=c++11 -Ibuild-des/install/include des_example.cpp \
  build-des/install/lib/libtiny-crypto-c.a -o des_example
./des_example
```

Expect `DES and 3DES passed`. In a custom build enable
`TINY_CRYPTO_ENABLE_DES` and `TINY_CRYPTO_DES_ENABLE_TDES`.
For both `TINY_CRYPTO_DES_ENABLE_ECB` and `TINY_CRYPTO_DES_ENABLE_CBC`,
enable the mode and its `_ENCRYPT` and `_DECRYPT` options.

## Read a bundle and restart a record

`cipher.init` accepts an eight-byte DES key, a 16-byte bundle
(`K1 || K2`) or a 24-byte bundle (`K1 || K2 || K3`). A 16-byte
bundle reuses K1 for K3. Key parity bits are ignored.
`TINY_CRYPTO_DES_REJECT_WEAK_KEYS=ON` rejects weak and semi-weak
components and adjacent equal keys that reduce the bundle to single DES.
Stop on `TC_ERROR` and check the key length and rejection policy.
The destructor clears the key schedule on every return. Call `cipher.clear()` to
release it earlier.

CBC overwrites the input in place and keeps the last ciphertext block
for the next call. Pass multiples of eight bytes. A partial block returns
`TC_ERROR` with the data and state unchanged. Before decrypting from
the beginning, restore the original IV with `cipher.set_iv(iv)`. If only
the first plaintext block looks wrong, compare the IV with the record's
first eight bytes when the format stores it there.

Matching these test bytes checks the implementation. For a record with
a [message authentication code](/cpp/mac/), verify the tag over the exact
bytes the format specifies before trusting the result.

## Match the device's mode

Select the corresponding `TINY_CRYPTO_DES_ENABLE_` option. Load an eight-byte
IV or counter block after key setup. Keep the same context for each part of
one record.

| Mode | C++ calls | What to pass |
| --- | --- | --- |
| CTR and OFB | `xcrypt_ctr`, `xcrypt_ofb` | Any byte count. Each mode uses its own call in both directions and keeps unused bytes. |
| CFB1 | `encrypt_cfb1`, `decrypt_cfb1` | Packed bytes and a bit count, most significant bit first. |
| CFB8 | `encrypt_cfb8`, `decrypt_cfb8` | Any whole number of bytes. |
| CFB64 | `encrypt_cfb64`, `decrypt_cfb64` | Eight-byte segments. A short final segment ends the record. |

Some card protocols specify the inverse block cipher inside CBC.
Only for those records, use `encrypt_cbc_inverse` and `decrypt_cbc_inverse`
with `TINY_CRYPTO_DES_ENABLE_CBC_ENCRYPT_INVERSE` and
`TINY_CRYPTO_DES_ENABLE_CBC_DECRYPT_INVERSE`.
