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
with the full profile. The next four programs print the algorithm name and
`passed` after checking a valid tag and rejecting a tag with one bit changed.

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

## Stream HMAC and KMAC256 across two reads

Suppose the first read gives you `pay` and the next gives you `load`.
Call `update` twice on one stream. The result must match a single
call with the seven bytes of `payload`. This program uses the public test
key `40 41 … 5f` in hex and the KMAC customization string `demo`.

Each line shows the algorithm, the full tag used in this example and a
four-byte tag for a legacy record. Only use the short calls for a format
that requires them. Fix the expected tag size before reading the packet.
A receiver that accepts any length lets a sender choose a shorter check.

- HMAC keeps the first four bytes of the full tag. Compare the start of
  the HMAC-SHA-256 result with its last column, `3b3c7b98`. Use SHA-1
  only when an existing protocol requires it.
- KMAC256 includes the requested length in the calculation. The 32-byte
  result starts with `d0c2ccac`. Requesting four bytes gives `a9135fa6`.
  Start the second pass with `init` and the same customization string.

Choose the HMAC class for your protocol. The template uses its `tag_size`
to reserve space for the full tag. A successful `finish` consumes the
key, and the destructor clears the context on every exit. The caller
still owns the original key and wipes it after the last check.

```cpp
#include <tiny_crypto/hash.hpp>
#include <tiny_crypto/kmac.hpp>
#include <cstdio>
#include <cstring>

using tiny_crypto::bytes;
using tiny_crypto::KMAC256;

const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
const bytes message{input, sizeof input};
const bytes first{input, 3}, rest{input + 3, sizeof input - 3};

void print_tags(const char *name, bytes full, bytes compact)
{
    std::printf("%s ", name);
    for (size_t i = 0; i < full.length; ++i)
        std::printf("%02x", static_cast<unsigned>(full.data[i]));
    std::putchar(' ');
    for (size_t i = 0; i < compact.length; ++i)
        std::printf("%02x", static_cast<unsigned>(compact.data[i]));
    std::putchar('\n');
}

template<class Hmac>
bool check_hmac(const char *name, bytes key)
{
    Hmac stream;
    uint8_t full[Hmac::tag_size], streamed[Hmac::tag_size], compact[4];
    const bytes tag{full, sizeof full}, received{compact, sizeof compact};

    if (stream.init(key) != TC_OK ||
        stream.update(first) != TC_OK ||
        stream.update(rest) != TC_OK ||
        stream.finish(streamed) != TC_OK ||
        Hmac::mac(key, message, full) != TC_OK ||
        std::memcmp(full, streamed, sizeof full) != 0 ||
        Hmac::verify(key, message, tag) != TC_OK ||
        Hmac::mac_short_tag(key, message, {compact, sizeof compact}) != TC_OK ||
        std::memcmp(full, compact, sizeof compact) != 0 ||
        Hmac::verify_short_tag(key, message, received) != TC_OK)
        return false;

    compact[0] ^= 1;
    if (Hmac::verify_short_tag(key, message, received) != TC_MISMATCH)
        return false;
    compact[0] ^= 1;
    print_tags(name, tag, received);
    return true;
}

bool check_kmac(bytes key)
{
    const uint8_t label[] = {'d', 'e', 'm', 'o'};
    const bytes custom{label, sizeof label};
    KMAC256 stream;
    uint8_t full[32], compact[4], streamed[32], streamed_short[4];
    const bytes tag{full, sizeof full}, received{compact, sizeof compact};

    if (stream.init(key, custom) != TC_OK ||
        stream.update(first) != TC_OK ||
        stream.update(rest) != TC_OK ||
        stream.finish({streamed, sizeof streamed}) != TC_OK ||
        KMAC256::digest(key, message, custom, {full, sizeof full}) != TC_OK ||
        std::memcmp(full, streamed, sizeof full) != 0 ||
        KMAC256::verify(key, message, custom, tag) != TC_OK)
        return false;

    if (stream.init(key, custom) != TC_OK ||
        stream.update(first) != TC_OK ||
        stream.update(rest) != TC_OK ||
        stream.finish_short_tag({streamed_short, sizeof streamed_short}) != TC_OK ||
        KMAC256::digest_short_tag(key, message, custom, {compact, sizeof compact}) != TC_OK ||
        std::memcmp(compact, streamed_short, sizeof compact) != 0 ||
        KMAC256::verify_short_tag(key, message, custom, received) != TC_OK)
        return false;

    compact[0] ^= 1;
    if (KMAC256::verify_short_tag(key, message, custom, received) != TC_MISMATCH)
        return false;
    compact[0] ^= 1;
    print_tags("kmac256", tag, received);
    return true;
}

int main()
{
    uint8_t key[32];
    for (size_t i = 0; i < sizeof key; ++i)
        key[i] = static_cast<uint8_t>(0x40 + i);
    const bytes secret{key, sizeof key};
    const bool ok = check_hmac<tiny_crypto::HMAC_SHA1>("hmac-sha1", secret) &&
                    check_hmac<tiny_crypto::HMAC_SHA224>("hmac-sha224", secret) &&
                    check_hmac<tiny_crypto::HMAC_SHA256>("hmac-sha256", secret) &&
                    check_hmac<tiny_crypto::HMAC_SHA384>("hmac-sha384", secret) &&
                    check_hmac<tiny_crypto::HMAC_SHA512>("hmac-sha512", secret) &&
                    check_kmac(secret);
    tiny_crypto::secure_zero({key, sizeof key});
    return ok ? 0 : 1;
}
```

## Select the MAC operations

These examples use the default eight-byte `TC_MIN_TAG_LEN` and a build
that can generate and verify tags. In a smaller CMake build, select the
algorithm and the directions your application uses.

- For HMAC-SHA-256, enable `TINY_CRYPTO_ENABLE_SHA256`,
  `TINY_CRYPTO_ENABLE_HMAC`, `TINY_CRYPTO_HMAC_SHA256_GENERATE_ONESHOT`
  and `TINY_CRYPTO_HMAC_SHA256_VERIFY`. For the two-read example, add
  `TINY_CRYPTO_HMAC_SHA256_GENERATE_STREAM` and enable the same options
  for SHA1, SHA224, SHA384 and SHA512.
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
  `TINY_CRYPTO_KMAC256_GENERATE_ONESHOT`, `TINY_CRYPTO_KMAC256_VERIFY`
  and `TINY_CRYPTO_KMAC256_GENERATE_STREAM`.

## Stream a MAC across read boundaries

A reader returns seven bytes of a 16-byte record, then the last nine.
Feed both pieces to the same CMAC stream. The final call decides
whether the last block needs padding. Padding either piece yourself
would authenticate a different message.

The program uses [NIST AES-CMAC example 2 for each key size](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf).
The AES-128 case also matches RFC 4493 example 2 above. The fixed
AES-128 stream explicitly sets the 16-byte chaining value to zero
before the first update. Plain CMAC already starts at zero. Only set
a different value when a protocol defines how to derive it from
trusted local state. Keep encryption and MAC keys separate.

For the dynamic stream, the key length selects AES-128, AES-192 or
AES-256. All three produce a 16-byte tag. The verifier takes a separate
expanded key and the complete message. The AES-128 case checks the
dynamic tag with both verifiers.

For existing formats that require Triple DES, the program also feeds
`pay` and `load` to two streams. Three-key TDEA-CMAC uses a 24-byte key.
The retail MAC uses ISO 9797-1 Algorithm 3 with a 16-byte key and
padding method 2. Both produce eight-byte tags.

### Build with dynamic verification

Use the [full native build](/cpp/examples/) with
`-DTINY_CRYPTO_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256` on the
CMake configure command. Rebuild and install it, then save the program
as `check.cpp` and use the compile command at the top of this page.

For a custom build, add these settings to the MAC options above.

- Enable `TINY_CRYPTO_AES_ENABLE_DYNAMIC` and `TINY_CRYPTO_AES_DYNAMIC_CMAC`.
  Select `128-192-256` for both `TINY_CRYPTO_AES_DYNAMIC_WIDTHS` and
  `TINY_CRYPTO_AES_DYNAMIC_CMAC_WIDTHS`.
- Enable `TINY_CRYPTO_AES_CMAC_GENERATE_STREAM_WIDTHS=128`,
  `TINY_CRYPTO_DES_CMAC_TDEA3_GENERATE_STREAM` and
  `TINY_CRYPTO_DES_ISO9797_ALG3_TDEA2_GENERATE_STREAM_PADDINGS=method2`.
  Keep the default eight-byte minimum for regular CMAC calls.

```cpp
#include <tiny_crypto/aes.hpp>
#include <tiny_crypto/aes_dynamic.hpp>
#include <tiny_crypto/des.hpp>
#include <cstdio>

namespace tc = tiny_crypto;

static void show(const char *name, tc::bytes tag)
{
    std::printf("%s ", name);
    for (size_t i = 0; i < tag.length; ++i)
        std::printf("%02x", static_cast<unsigned>(tag.data[i]));
    std::putchar('\n');
}

static bool fixed_aes(tc::bytes key, tc::bytes message)
{
    if (message.length != 16) return false;
    tc::AESCMAC stream;
    const uint8_t iv[16] = {0};
    uint8_t tag[16], brief[4];
    const tc::bytes full = {tag, sizeof tag}, short_tag = {brief, sizeof brief};
    bool ok = stream.init(key) == TC_OK &&
              stream.set_iv({iv, sizeof iv}) == TC_OK &&
              stream.update({message.data, 7}) == TC_OK &&
              stream.update({message.data + 7, 9}) == TC_OK &&
              stream.finish(tag) == TC_OK;
    stream.clear();
    if (!ok || tc::aes_cmac_verify(key, message, full) != TC_OK ||
        tc::aes_cmac_short_tag(key, message, {brief, 4}) != TC_OK ||
        tc::ct_equal(short_tag, {tag, 4}) != TC_OK ||
        tc::aes_cmac_verify_short_tag(key, message, short_tag) != TC_OK)
        return false;
    tag[0] ^= 1;
    brief[0] ^= 1;
    return tc::aes_cmac_verify(key, message, full) == TC_MISMATCH &&
           tc::aes_cmac_verify_short_tag(key, message, short_tag) == TC_MISMATCH;
}

static bool dynamic_aes(const char *name, tc::bytes key, tc::bytes message)
{
    if (message.length != 16) return false;
    tc::AESDynamicCMAC stream;
    tc::AESDynamic verifier;
    uint8_t tag[16];
    const tc::bytes full = {tag, sizeof tag};
    bool ok = stream.init(key) == TC_OK &&
              stream.update({message.data, 7}) == TC_OK &&
              stream.update({message.data + 7, 9}) == TC_OK &&
              stream.finish(tag) == TC_OK &&
              verifier.init(key) == TC_OK &&
              verifier.verify_cmac(message, full) == TC_OK;
    if (ok && key.length == 16)
        ok = tc::aes_cmac_verify(key, message, full) == TC_OK;
    if (ok) {
        tag[0] ^= 1;
        ok = verifier.verify_cmac(message, full) == TC_MISMATCH;
        tag[0] ^= 1;
    }
    stream.clear();
    verifier.clear();
    if (ok) show(name, full);
    return ok;
}

static bool tdea_cmac(tc::bytes key, tc::bytes message)
{
    if (message.length != 7) return false;
    tc::DESCMAC stream;
    uint8_t tag[8], brief[4];
    const tc::bytes full = {tag, sizeof tag}, short_tag = {brief, sizeof brief};
    bool ok = stream.init(key) == TC_OK &&
              stream.update({message.data, 3}) == TC_OK &&
              stream.update({message.data + 3, 4}) == TC_OK &&
              stream.finish(tag) == TC_OK;
    stream.clear();
    if (!ok || tc::des_cmac_verify(key, message, full) != TC_OK ||
        tc::des_cmac_short_tag(key, message, {brief, 4}) != TC_OK ||
        tc::ct_equal(short_tag, {tag, 4}) != TC_OK ||
        tc::des_cmac_verify_short_tag(key, message, short_tag) != TC_OK)
        return false;
    show("tdea", full);
    tag[0] ^= 1;
    brief[0] ^= 1;
    return tc::des_cmac_verify(key, message, full) == TC_MISMATCH &&
           tc::des_cmac_verify_short_tag(key, message, short_tag) == TC_MISMATCH;
}

static bool retail_mac(tc::bytes key, tc::bytes message)
{
    if (message.length != 7) return false;
    tc::DESISO9797 stream;
    const TC_DES_ISO9797_algorithm mode = TC_DES_ISO9797_ALG3;
    const TC_DES_ISO9797_padding pad = TC_DES_ISO9797_PAD2;
    uint8_t tag[8], brief[4];
    const tc::bytes full = {tag, sizeof tag}, short_tag = {brief, sizeof brief};
    bool ok = stream.init(mode, pad, key) == TC_OK &&
              stream.update({message.data, 3}) == TC_OK &&
              stream.update({message.data + 3, 4}) == TC_OK &&
              stream.finish(tag) == TC_OK;
    stream.clear();
    if (!ok || tc::des_iso9797_verify(mode, pad, key, message, full) != TC_OK ||
        tc::des_iso9797_mac_short_tag(mode, pad, key, message, {brief, 4}) != TC_OK ||
        tc::ct_equal(short_tag, {tag, 4}) != TC_OK ||
        tc::des_iso9797_verify_short_tag(mode, pad, key, message, short_tag) != TC_OK)
        return false;
    show("retail", full);
    tag[0] ^= 1;
    brief[0] ^= 1;
    return tc::des_iso9797_verify(mode, pad, key, message, full) == TC_MISMATCH &&
           tc::des_iso9797_verify_short_tag(mode, pad, key, message, short_tag) == TC_MISMATCH;
}

int main()
{
    const uint8_t block[] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a
    };
    uint8_t key128[] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    uint8_t key192[] = {
        0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
        0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
        0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b
    };
    uint8_t key256[] = {
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
        0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
        0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4
    };
    uint8_t triple[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23
    };
    uint8_t retail[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    const uint8_t payload[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const tc::bytes input = {block, sizeof block}, text = {payload, sizeof payload};
    const tc::bytes first = {key128, sizeof key128};
    bool ok = fixed_aes(first, input) &&
              dynamic_aes("aes128", first, input) &&
              dynamic_aes("aes192", {key192, sizeof key192}, input) &&
              dynamic_aes("aes256", {key256, sizeof key256}, input) &&
              tdea_cmac({triple, sizeof triple}, text) &&
              retail_mac({retail, sizeof retail}, text);
    tc::secure_zero({key128, sizeof key128});
    tc::secure_zero({key192, sizeof key192});
    tc::secure_zero({key256, sizeof key256});
    tc::secure_zero({triple, sizeof triple});
    tc::secure_zero({retail, sizeof retail});
    return ok ? 0 : 1;
}
```

The five lines show full tags. The `aes128` line starts with
`070a16b4`, the `tdea` line with `b15e40d9` and the `retail` line with
`0cb43f9e`. The program checks that each four-byte tag matches those
leading bytes, then changes one bit in each full and short tag. Every
changed tag must produce `TC_MISMATCH`.

### Enforce the tag length before verification

Use a four-byte tag only for an existing format that requires one.
Select the length from the trusted protocol configuration. Reject a
packet that supplies a different length, and never retry a failed
verification with fewer bytes. Limit verification attempts under a
key because short tags are easier to guess.

The explicit short-tag CMAC calls accept lengths below the configured
minimum, from one through seven bytes with the default settings.
The retail MAC short-tag calls accept four through seven bytes.
Dynamic AES-CMAC verification requires all 16 bytes.

Use the message only after `TC_OK`. Treat `TC_ERROR` as a failed
operation and discard any partial result. Finishing consumes the stream
key. Start a new stream for each message. The C++ objects clear their
state on destruction. The example also clears them after use.
