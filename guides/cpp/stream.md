<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encrypt a stream with ChaCha20 or Salsa20 in C++

A 70-byte message arrives in two pieces. The first contains seven bytes,
and the next contains 63. Both stream ciphers produce 64 bytes of
keystream at a time. After the first call, the cipher saves the remaining
57 bytes. The second call uses all 57 and takes six from the next block.

Keep one live cipher for those two calls. Restarting it at byte seven
would repeat the first bytes of the keystream. For new messages under
the same key, use a unique nonce. For a format that also detects changes
to a message, choose [authenticated encryption](/cpp/aead/).

## Test the split and recover the message

Use the public test key `00 01 … 1f` and message bytes `00 01 … 45`.
Start both ciphers at block counter 1. The ChaCha20 nonce runs from
`00` to `0b`, and the Salsa20 nonce runs from `00` to `07`.
The program checks the encrypted bytes against independently computed
libsodium results, then restarts each cipher with the original settings
to decrypt all 70 bytes at once.

```cpp
#include <tiny_crypto/stream.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    const uint8_t chacha_expected[] = {
        0x89, 0xfa, 0x0a, 0x03, 0x2d, 0x12, 0xa3, 0x47,
        0xbf, 0x8a, 0x35, 0xf8, 0x94, 0x10, 0x00, 0x6c,
        0xd9, 0x61, 0xa0, 0xf4, 0x45, 0x61, 0xbb, 0xae,
        0xfe, 0x8e, 0x35, 0xde, 0x69, 0xdd, 0xb8, 0x23,
        0xcc, 0xa1, 0x0e, 0xd0, 0xc2, 0x3b, 0x97, 0xbf,
        0x1f, 0x1b, 0x5c, 0xf3, 0x49, 0xb9, 0xa1, 0x0c,
        0x4e, 0xb5, 0x9b, 0x47, 0xc9, 0x1d, 0x8e, 0xac,
        0x2a, 0x81, 0xe3, 0x3c, 0xac, 0x72, 0xa0, 0xe9,
        0x39, 0x39, 0xfe, 0x8e, 0xa1, 0x51
    };
    const uint8_t salsa_expected[] = {
        0xa1, 0x3b, 0x29, 0x5a, 0xdd, 0x01, 0x7d, 0x8a,
        0xb6, 0xb0, 0x34, 0xcf, 0xbb, 0x81, 0xef, 0xaa,
        0x8b, 0xd3, 0x02, 0x77, 0x07, 0x0d, 0xda, 0xd9,
        0x71, 0x54, 0x2a, 0xe4, 0x9d, 0xcf, 0xb1, 0xf8,
        0x9d, 0xd4, 0x81, 0xf6, 0xa8, 0x91, 0xdf, 0x83,
        0xc5, 0x7b, 0x6d, 0xa9, 0x12, 0x39, 0x4f, 0xa0,
        0x36, 0xed, 0x53, 0xfc, 0xd0, 0x8d, 0xd4, 0x8d,
        0xbb, 0x5e, 0xb9, 0x89, 0xbc, 0xd2, 0xd3, 0xf5,
        0xc7, 0x01, 0xfd, 0xa4, 0x96, 0x7a
    };
    uint8_t key[32], nonce[12], plain[70], data[70];
    tiny_crypto::ChaCha20 chacha;
    tiny_crypto::Salsa20 salsa;
    for (size_t i = 0; i < sizeof key; ++i)
        key[i] = static_cast<uint8_t>(i);
    for (size_t i = 0; i < sizeof nonce; ++i)
        nonce[i] = static_cast<uint8_t>(i);
    for (size_t i = 0; i < sizeof plain; ++i)
        plain[i] = static_cast<uint8_t>(i);

    std::memcpy(data, plain, sizeof data);
    if (chacha.init({key, sizeof key}, {nonce, 12}, 1) != TC_OK ||
        chacha.xcrypt({data, 7}) != TC_OK ||
        chacha.xcrypt({data + 7, sizeof data - 7}) != TC_OK ||
        std::memcmp(data, chacha_expected, sizeof data) != 0) {
        std::fputs("ChaCha20 encryption failed\n", stderr);
        return 1;
    }
    if (chacha.init({key, sizeof key}, {nonce, 12}, 1) != TC_OK ||
        chacha.xcrypt({data, sizeof data}) != TC_OK ||
        std::memcmp(data, plain, sizeof data) != 0) {
        std::fputs("ChaCha20 decryption failed\n", stderr);
        return 1;
    }

    std::memcpy(data, plain, sizeof data);
    if (salsa.init({key, sizeof key}, {nonce, 8}, 1) != TC_OK ||
        salsa.xcrypt({data, 7}) != TC_OK ||
        salsa.xcrypt({data + 7, sizeof data - 7}) != TC_OK ||
        std::memcmp(data, salsa_expected, sizeof data) != 0) {
        std::fputs("Salsa20 encryption failed\n", stderr);
        return 1;
    }
    if (salsa.init({key, sizeof key}, {nonce, 8}, 1) != TC_OK ||
        salsa.xcrypt({data, sizeof data}) != TC_OK ||
        std::memcmp(data, plain, sizeof data) != 0) {
        std::fputs("Salsa20 decryption failed\n", stderr);
        return 1;
    }
    std::puts("Both streams matched");
    return 0;
}
```

## Build and run

Save the program as `stream_example.cpp` in the repository root. These commands
install the full profile into a local directory so the headers match the library.

```sh
cmake -S . -B build-stream -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_TARGET=full -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_PREFIX="$PWD/build-stream/install"
cmake --build build-stream
cmake --install build-stream
c++ -std=c++11 -Ibuild-stream/install/include stream_example.cpp \
  build-stream/install/lib/libtiny-crypto-c.a -o stream_example
./stream_example
```

Expect `Both streams matched`. In a custom build enable
`TINY_CRYPTO_ENABLE_CHACHA20` and `TINY_CRYPTO_ENABLE_SALSA20`.

## Choose the starting position

Both ciphers take 32-byte keys. Read the nonce size and starting counter
from your protocol. The counter selects a 64-byte block. For example,
counter 1 starts 64 bytes after counter 0.

| Cipher | Nonce bytes | Counter type | Last counter |
| --- | --- | --- | --- |
| [ChaCha20 (RFC 8439)](https://www.rfc-editor.org/rfc/rfc8439#section-2.4) | 12 | `uint32_t` | `UINT32_MAX` |
| Salsa20/20 | 8 | `uint64_t` | `UINT64_MAX` |

If the initial counter is already at its maximum, you can process
64 bytes. A request for 70 bytes returns `TC_RESULT_LIMIT` and leaves
the input and position unchanged. Stop at the protocol's record limit.
Never wrap the counter under the same key and nonce.

The `xcrypt` method replaces the bytes in each writable buffer. Pass
the exact number of bytes to process. The stream objects prevent
copying and clear the stored key and unused keystream on destruction.
Call `clear()` to wipe one earlier.

A wrong key or nonce length returns `TC_ERROR`. Check initialization
before processing any bytes. If the format supplies a [message
authentication code](/cpp/mac/), check it according to the format before
using the plaintext. A successful decryption call alone cannot tell you
whether the key or message was correct.
