<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message with HMAC, CMAC, a retail MAC or KMAC256

A sender and receiver share a secret key. The sender sends `payload`
in the clear along with a 32-byte message authentication code (MAC).
The receiver uses the key and the exact message bytes to check the tag.
Anyone who can read the packet can read the message. For private data,
use [authenticated encryption](/cpp/aead/).

## Change one bit in an HMAC-SHA-256 tag

Use the [full native build](/cpp/examples/) with HMAC-SHA-256 generation and verification
enabled. Save the program as `check.cpp`. With `prefix` set to your install
directory, compile and run it from the same shell.

```sh
c++ -std=c++11 -I"$prefix/include" check.cpp "$prefix/lib/libtiny-crypto-c.a" -o check
./check
```

The fixed inputs below are public test values. Use a secret key in your
application.

```cpp
#include <tiny_crypto/hash.hpp>
#include <cstdio>

int main()
{
    uint8_t key[32] = {0x41};
    const uint8_t message[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    uint8_t tag[32];
    int failed = 1;

    if (tiny_crypto::HMAC_SHA256::mac({key, sizeof key}, {message, sizeof message},
            {tag, sizeof tag}) == TC_OK &&
        tiny_crypto::HMAC_SHA256::verify({key, sizeof key}, {message, sizeof message},
            {tag, sizeof tag}) == TC_OK) {
        tag[0] ^= 1;
        if (tiny_crypto::HMAC_SHA256::verify({key, sizeof key}, {message, sizeof message},
                {tag, sizeof tag}) == TC_MISMATCH)
            failed = 0;
    }
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::puts("Changed tag rejected");
    return 0;
}
```

Expect `Changed tag rejected`. The first verification checks the tag that the
sender created. The second flips the low bit of its first byte. A receiver
should discard the message when verification fails.

## Decide which bytes to authenticate

Specify the exact encoding of every field. For example, a newline after
`payload` changes the tag. If a receiver must detect replay, include a
sequence number in the authenticated bytes and track the numbers already
accepted. A valid tag alone can travel with a replayed message.

Use the verifier with the tag length required by your protocol. This example
uses all 32 bytes. For an unkeyed file checksum, see [hashing](/cpp/hash/).

## Run the remaining examples

Each program below replaces `check.cpp`. Use the same compile command
with the full profile. Each program prints its algorithm name and `passed`
after checking a valid tag and rejecting a tag with one bit changed.

A different tag returns `TC_MISMATCH`. A bad key length or an invalid
tag buffer can return `TC_ERROR`. Discard the message in either case.
The byte comparisons below check public test vectors. Use the library
verifier to check a received tag.

## Check AES-CMAC against RFC 4493

Use the 16-byte message from
[RFC 4493, Example 2](https://www.rfc-editor.org/rfc/rfc4493#section-4).
An exactly full block exercises the complete-block rule in CMAC.
Pass all 16 message bytes directly. The library handles the last block.
The full tag should be `070a16b46b4d4144f79bdd9dd04a287c`.

```cpp
#include <tiny_crypto/aes.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    uint8_t key[] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    const uint8_t expected[] = {
        0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
        0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c
    };
    const uint8_t input[] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a
    };
    uint8_t tag[sizeof expected];
    const tiny_crypto::bytes secret = {key, sizeof key};
    const tiny_crypto::bytes message = {input, sizeof input};
    const tiny_crypto::bytes received = {tag, sizeof tag};
    const tiny_crypto::buffer output = {tag, sizeof tag};

    int failed = tiny_crypto::aes_cmac(secret, message, output) != TC_OK ||
                 std::memcmp(tag, expected, sizeof tag) != 0 ||
                 tiny_crypto::aes_cmac_verify(secret, message, received) != TC_OK;
    if (!failed) {
        tag[0] ^= 1;
        failed = tiny_crypto::aes_cmac_verify(secret, message, received) != TC_MISMATCH;
    }
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::puts("AES-CMAC passed");
    return 0;
}
```

## Check a legacy Triple DES CMAC

For an existing [Triple DES record](/cpp/des/), check which key bundle
the format uses. A two-key bundle occupies 16 bytes and a three-key
bundle occupies 24. Both produce a full eight-byte CMAC.
Here a three-key bundle authenticates the seven bytes of `payload`.
The expected tag is `b15e40d9f4764737`.

```cpp
#include <tiny_crypto/des.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    uint8_t key[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23
    };
    const uint8_t expected[] = {
        0xb1, 0x5e, 0x40, 0xd9, 0xf4, 0x76, 0x47, 0x37
    };
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    uint8_t tag[sizeof expected];
    const tiny_crypto::bytes secret = {key, sizeof key};
    const tiny_crypto::bytes message = {input, sizeof input};
    const tiny_crypto::bytes received = {tag, sizeof tag};
    const tiny_crypto::buffer output = {tag, sizeof tag};

    int failed = tiny_crypto::des_cmac(secret, message, output) != TC_OK ||
                 std::memcmp(tag, expected, sizeof tag) != 0 ||
                 tiny_crypto::des_cmac_verify(secret, message, received) != TC_OK;
    if (!failed) {
        tag[0] ^= 1;
        failed = tiny_crypto::des_cmac_verify(secret, message, received) != TC_MISMATCH;
    }
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::puts("TDEA-CMAC passed");
    return 0;
}
```

## Reproduce an ISO 9797-1 retail MAC

The same message gives a different tag when a legacy payment format
specifies Algorithm 3 with padding method 2. Use two distinct DES keys
as one 16-byte bundle. Method 2 appends a byte `80` in hexadecimal and
enough zeros to complete the last block. Here the seven message bytes
need only the `80`. Pass just the original bytes so the library adds
padding once.

```cpp
#include <tiny_crypto/des.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    uint8_t key[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    const uint8_t expected[] = {
        0x0c, 0xb4, 0x3f, 0x9e, 0xc8, 0xd6, 0x35, 0xae
    };
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    uint8_t tag[sizeof expected];
    const tiny_crypto::bytes secret = {key, sizeof key};
    const tiny_crypto::bytes message = {input, sizeof input};
    const tiny_crypto::bytes received = {tag, sizeof tag};
    const tiny_crypto::buffer output = {tag, sizeof tag};
    const TC_DES_ISO9797_algorithm mode = TC_DES_ISO9797_ALG3;
    const TC_DES_ISO9797_padding pad = TC_DES_ISO9797_PAD2;

    int failed = tiny_crypto::des_iso9797_mac(mode, pad, secret, message, output) != TC_OK ||
                 std::memcmp(tag, expected, sizeof tag) != 0 ||
                 tiny_crypto::des_iso9797_verify(mode, pad, secret, message, received) != TC_OK;
    if (!failed) {
        tag[0] ^= 1;
        failed = tiny_crypto::des_iso9797_verify(mode, pad, secret, message, received) != TC_MISMATCH;
    }
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::puts("Retail MAC passed");
    return 0;
}
```

Algorithm 1 uses CBC-MAC with a 16- or 24-byte bundle. The separately
named `TC_DES_ISO9797_ALG3_3KEY_EXTENSION` selects a three-key retail
variant outside ISO 9797-1. Check the protocol before choosing it.
With `TC_DES_ISO9797_PAD_NONE`, pass one or more complete eight-byte
blocks. Method 1 adds zero bytes to a partial block, so include an
authenticated length if trailing zeros have meaning. The regular
ISO calls use eight-byte tags. The `_short_tag` calls take four to seven.

## Give KMAC256 a purpose

A customization string lets two services use distinct labels for the
same message format. Here both sides use the
four ASCII bytes `demo`. Changing the case, adding a terminating zero or
requesting a different output length changes the computation.
To verify a 32-byte tag, request exactly 32 bytes when generating it.

```cpp
#include <tiny_crypto/kmac.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    uint8_t key[] = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
    };
    const uint8_t expected[] = {
        0xd0, 0xc2, 0xcc, 0xac, 0x5a, 0x4c, 0xe6, 0x46,
        0x7c, 0xea, 0xfb, 0x45, 0xb3, 0x20, 0xec, 0xd0,
        0x8a, 0x7d, 0x93, 0xe0, 0xb8, 0xc5, 0x73, 0x40,
        0x20, 0x54, 0xcf, 0x01, 0x38, 0xa4, 0xc9, 0xb1
    };
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t custom_data[] = {'d', 'e', 'm', 'o'};
    const tiny_crypto::bytes custom = {custom_data, sizeof custom_data};
    uint8_t tag[sizeof expected];
    const tiny_crypto::bytes secret = {key, sizeof key};
    const tiny_crypto::bytes message = {input, sizeof input};
    const tiny_crypto::bytes received = {tag, sizeof tag};
    const tiny_crypto::buffer output = {tag, sizeof tag};

    int failed = tiny_crypto::KMAC256::digest(secret, message, custom, output) != TC_OK ||
                 std::memcmp(tag, expected, sizeof tag) != 0 ||
                 tiny_crypto::KMAC256::verify(secret, message, custom, received) != TC_OK;
    if (!failed) {
        tag[0] ^= 1;
        failed = tiny_crypto::KMAC256::verify(secret, message, custom, received) != TC_MISMATCH;
    }
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::puts("KMAC256 passed");
    return 0;
}
```

## Select the MAC operations

These examples use the default eight-byte `TC_MIN_TAG_LEN` and a build
that can generate and verify tags. In a smaller CMake build, select the
algorithm and the directions your application uses.

- For HMAC-SHA-256, enable `TINY_CRYPTO_ENABLE_SHA256`,
  `TINY_CRYPTO_ENABLE_HMAC`, `TINY_CRYPTO_HMAC_SHA256_GENERATE_ONESHOT`
  and `TINY_CRYPTO_HMAC_SHA256_VERIFY`.
- For AES-CMAC, enable `TINY_CRYPTO_ENABLE_AES` and
  `TINY_CRYPTO_AES_ENABLE_CMAC`. Include 128 in
  `TINY_CRYPTO_AES_CMAC_GENERATE_WIDTHS` and
  `TINY_CRYPTO_AES_CMAC_VERIFY_WIDTHS`.
- For legacy MACs, enable `TINY_CRYPTO_ENABLE_DES` and
  `TINY_CRYPTO_DES_ENABLE_TDES`. Select `TINY_CRYPTO_DES_ENABLE_CMAC`
  with `TINY_CRYPTO_DES_CMAC_TDEA3_GENERATE_ONESHOT` and
  `TINY_CRYPTO_DES_CMAC_TDEA3_VERIFY` for the CMAC example.
  Select `TINY_CRYPTO_DES_ENABLE_ISO9797` with
  `TINY_CRYPTO_DES_ISO9797_ALG3_TDEA2_GENERATE_PADDINGS=method2` and
  `TINY_CRYPTO_DES_ISO9797_ALG3_TDEA2_VERIFY_PADDINGS=method2`
  for the retail MAC.
- For KMAC256, enable `TINY_CRYPTO_ENABLE_KMAC256`,
  `TINY_CRYPTO_KMAC256_GENERATE_ONESHOT` and `TINY_CRYPTO_KMAC256_VERIFY`.
