<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message with HMAC, CMAC, a retail MAC or KMAC256

A sender and receiver share a secret key. The sender sends `payload`
in the clear along with a 32-byte message authentication code (MAC).
The receiver uses the key and the exact message bytes to check the tag.
Anyone who can read the packet can read the message. For private data,
use [authenticated encryption](/c/aead/).

## Change one bit in an HMAC-SHA-256 tag

Use the [full native build](/c/examples/) with HMAC-SHA-256 generation and verification
enabled. Save the program as `check.c`. With `prefix` set to your install
directory, compile and run it from the same shell.

```sh
cc -std=c99 -I"$prefix/include" check.c "$prefix/lib/libtiny-crypto-c.a" -o check
./check
```

The fixed inputs below are public test values. Use a secret key in your
application.

```c
#include <tiny_crypto/hash.h>
#include <stdio.h>

int main(void)
{
    uint8_t key[32] = {0x41};
    const uint8_t message[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    uint8_t tag[32];
    int failed = 1;

    if (TC_HMAC_SHA256_digest((TC_bytes){key, sizeof key}, (TC_bytes){message, sizeof message},
            (TC_buffer){tag, sizeof tag}) == TC_OK &&
        TC_HMAC_SHA256_verify((TC_bytes){key, sizeof key}, (TC_bytes){message, sizeof message},
            (TC_bytes){tag, sizeof tag}) == TC_OK) {
        tag[0] ^= 1;
        if (TC_HMAC_SHA256_verify((TC_bytes){key, sizeof key}, (TC_bytes){message, sizeof message},
                (TC_bytes){tag, sizeof tag}) == TC_MISMATCH)
            failed = 0;
    }
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("Changed tag rejected");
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
uses all 32 bytes. For an unkeyed file checksum, see [hashing](/c/hash/).

## Run the remaining examples

Each program below replaces `check.c`. Use the same compile command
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

```c
#include <tiny_crypto/aes.h>
#include <stdio.h>
#include <string.h>

int main(void)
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
    const TC_bytes secret = {key, sizeof key};
    const TC_bytes message = {input, sizeof input};
    const TC_bytes received = {tag, sizeof tag};
    const TC_buffer output = {tag, sizeof tag};

    int failed = TC_AES_CMAC(secret, message, output) != TC_OK ||
                 memcmp(tag, expected, sizeof tag) != 0 ||
                 TC_AES_CMAC_verify(secret, message, received) != TC_OK;
    if (!failed) {
        tag[0] ^= 1;
        failed = TC_AES_CMAC_verify(secret, message, received) != TC_MISMATCH;
    }
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("AES-CMAC passed");
    return 0;
}
```

## Check a legacy Triple DES CMAC

For an existing [Triple DES record](/c/des/), check which key bundle
the format uses. A two-key bundle occupies 16 bytes and a three-key
bundle occupies 24. Both produce a full eight-byte CMAC.
Here a three-key bundle authenticates the seven bytes of `payload`.
The expected tag is `b15e40d9f4764737`.

```c
#include <tiny_crypto/des.h>
#include <stdio.h>
#include <string.h>

int main(void)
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
    const TC_bytes secret = {key, sizeof key};
    const TC_bytes message = {input, sizeof input};
    const TC_bytes received = {tag, sizeof tag};
    const TC_buffer output = {tag, sizeof tag};

    int failed = TC_DES_CMAC(secret, message, output) != TC_OK ||
                 memcmp(tag, expected, sizeof tag) != 0 ||
                 TC_DES_CMAC_verify(secret, message, received) != TC_OK;
    if (!failed) {
        tag[0] ^= 1;
        failed = TC_DES_CMAC_verify(secret, message, received) != TC_MISMATCH;
    }
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("TDEA-CMAC passed");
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

```c
#include <tiny_crypto/des.h>
#include <stdio.h>
#include <string.h>

int main(void)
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
    const TC_bytes secret = {key, sizeof key};
    const TC_bytes message = {input, sizeof input};
    const TC_bytes received = {tag, sizeof tag};
    const TC_buffer output = {tag, sizeof tag};
    const TC_DES_ISO9797_algorithm mode = TC_DES_ISO9797_ALG3;
    const TC_DES_ISO9797_padding pad = TC_DES_ISO9797_PAD2;

    int failed = TC_DES_ISO9797_MAC(mode, pad, secret, message, output) != TC_OK ||
                 memcmp(tag, expected, sizeof tag) != 0 ||
                 TC_DES_ISO9797_verify(mode, pad, secret, message, received) != TC_OK;
    if (!failed) {
        tag[0] ^= 1;
        failed = TC_DES_ISO9797_verify(mode, pad, secret, message, received) != TC_MISMATCH;
    }
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("Retail MAC passed");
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

```c
#include <tiny_crypto/kmac.h>
#include <stdio.h>
#include <string.h>

int main(void)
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
    const TC_bytes custom = {custom_data, sizeof custom_data};
    uint8_t tag[sizeof expected];
    const TC_bytes secret = {key, sizeof key};
    const TC_bytes message = {input, sizeof input};
    const TC_bytes received = {tag, sizeof tag};
    const TC_buffer output = {tag, sizeof tag};

    int failed = TC_KMAC256_digest(secret, message, custom, output) != TC_OK ||
                 memcmp(tag, expected, sizeof tag) != 0 ||
                 TC_KMAC256_verify(secret, message, custom, received) != TC_OK;
    if (!failed) {
        tag[0] ^= 1;
        failed = TC_KMAC256_verify(secret, message, custom, received) != TC_MISMATCH;
    }
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("KMAC256 passed");
    return 0;
}
```

## Stream HMAC and KMAC256 across two reads

Suppose the first read gives you `pay` and the next gives you `load`.
Call the same update function twice on one stream. The result must match a single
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
  Call `TC_KMAC256_init` again before the second pass.

Each hash has its own context type. Find your hash in the program and
use its `init`, `update` and `final` sequence. HMAC needs space for the
whole digest at finalization. The one-shot and verification calls share
signatures across hashes, so `check_tags` tests them together. Each
streaming function clears its context even if an update fails.

```c
#include <tiny_crypto/hash.h>
#include <tiny_crypto/kmac.h>
#include <stdio.h>
#include <string.h>

static const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
static const TC_bytes message = {input, sizeof input};
static const TC_bytes first = {input, 3}, rest = {input + 3, sizeof input - 3};

static void print_tags(const char *name, TC_bytes full, TC_bytes compact)
{
    printf("%s ", name);
    for (size_t i = 0; i < full.length; ++i)
        printf("%02x", (unsigned)full.data[i]);
    putchar(' ');
    for (size_t i = 0; i < compact.length; ++i)
        printf("%02x", (unsigned)compact.data[i]);
    putchar('\n');
}

typedef TC_status Generate(TC_bytes, TC_bytes, TC_buffer);
typedef TC_status Verify(TC_bytes, TC_bytes, TC_bytes);

static int check_tags(const char *name, TC_bytes key, TC_bytes streamed,
                      Generate *digest, Verify *verify,
                      Generate *digest_short, Verify *verify_short)
{
    uint8_t full[TC_SHA512_DIGESTLEN], compact[4];
    const TC_bytes received = {compact, sizeof compact};
    if (streamed.length > sizeof full ||
        digest(key, message, (TC_buffer){full, streamed.length}) != TC_OK ||
        memcmp(full, streamed.data, streamed.length) != 0 ||
        verify(key, message, streamed) != TC_OK ||
        digest_short(key, message, (TC_buffer){compact, sizeof compact}) != TC_OK ||
        memcmp(full, compact, sizeof compact) != 0 ||
        verify_short(key, message, received) != TC_OK)
        return 0;

    compact[0] ^= 1;
    if (verify_short(key, message, received) != TC_MISMATCH) return 0;
    compact[0] ^= 1;
    print_tags(name, streamed, received);
    return 1;
}

static int check_sha1(TC_bytes key)
{
    struct TC_HMAC_SHA1_ctx ctx;
    uint8_t tag[TC_SHA1_DIGESTLEN];
    int ok = TC_HMAC_SHA1_init(&ctx, key) == TC_OK &&
             TC_HMAC_SHA1_update(&ctx, first) == TC_OK &&
             TC_HMAC_SHA1_update(&ctx, rest) == TC_OK &&
             TC_HMAC_SHA1_final(&ctx, tag) == TC_OK;
    TC_HMAC_SHA1_ctx_clear(&ctx);
    return ok && check_tags("hmac-sha1", key, (TC_bytes){tag, sizeof tag},
                            TC_HMAC_SHA1_digest, TC_HMAC_SHA1_verify,
                            TC_HMAC_SHA1_digest_short_tag, TC_HMAC_SHA1_verify_short_tag);
}

static int check_sha224(TC_bytes key)
{
    struct TC_HMAC_SHA224_ctx ctx;
    uint8_t tag[TC_SHA224_DIGESTLEN];
    int ok = TC_HMAC_SHA224_init(&ctx, key) == TC_OK &&
             TC_HMAC_SHA224_update(&ctx, first) == TC_OK &&
             TC_HMAC_SHA224_update(&ctx, rest) == TC_OK &&
             TC_HMAC_SHA224_final(&ctx, tag) == TC_OK;
    TC_HMAC_SHA224_ctx_clear(&ctx);
    return ok && check_tags("hmac-sha224", key, (TC_bytes){tag, sizeof tag},
                            TC_HMAC_SHA224_digest, TC_HMAC_SHA224_verify,
                            TC_HMAC_SHA224_digest_short_tag, TC_HMAC_SHA224_verify_short_tag);
}

static int check_sha256(TC_bytes key)
{
    struct TC_HMAC_SHA256_ctx ctx;
    uint8_t tag[TC_SHA256_DIGESTLEN];
    int ok = TC_HMAC_SHA256_init(&ctx, key) == TC_OK &&
             TC_HMAC_SHA256_update(&ctx, first) == TC_OK &&
             TC_HMAC_SHA256_update(&ctx, rest) == TC_OK &&
             TC_HMAC_SHA256_final(&ctx, tag) == TC_OK;
    TC_HMAC_SHA256_ctx_clear(&ctx);
    return ok && check_tags("hmac-sha256", key, (TC_bytes){tag, sizeof tag},
                            TC_HMAC_SHA256_digest, TC_HMAC_SHA256_verify,
                            TC_HMAC_SHA256_digest_short_tag, TC_HMAC_SHA256_verify_short_tag);
}

static int check_sha384(TC_bytes key)
{
    struct TC_HMAC_SHA384_ctx ctx;
    uint8_t tag[TC_SHA384_DIGESTLEN];
    int ok = TC_HMAC_SHA384_init(&ctx, key) == TC_OK &&
             TC_HMAC_SHA384_update(&ctx, first) == TC_OK &&
             TC_HMAC_SHA384_update(&ctx, rest) == TC_OK &&
             TC_HMAC_SHA384_final(&ctx, tag) == TC_OK;
    TC_HMAC_SHA384_ctx_clear(&ctx);
    return ok && check_tags("hmac-sha384", key, (TC_bytes){tag, sizeof tag},
                            TC_HMAC_SHA384_digest, TC_HMAC_SHA384_verify,
                            TC_HMAC_SHA384_digest_short_tag, TC_HMAC_SHA384_verify_short_tag);
}

static int check_sha512(TC_bytes key)
{
    struct TC_HMAC_SHA512_ctx ctx;
    uint8_t tag[TC_SHA512_DIGESTLEN];
    int ok = TC_HMAC_SHA512_init(&ctx, key) == TC_OK &&
             TC_HMAC_SHA512_update(&ctx, first) == TC_OK &&
             TC_HMAC_SHA512_update(&ctx, rest) == TC_OK &&
             TC_HMAC_SHA512_final(&ctx, tag) == TC_OK;
    TC_HMAC_SHA512_ctx_clear(&ctx);
    return ok && check_tags("hmac-sha512", key, (TC_bytes){tag, sizeof tag},
                            TC_HMAC_SHA512_digest, TC_HMAC_SHA512_verify,
                            TC_HMAC_SHA512_digest_short_tag, TC_HMAC_SHA512_verify_short_tag);
}

static int check_kmac(TC_bytes key)
{
    const uint8_t label[] = {'d', 'e', 'm', 'o'};
    const TC_bytes custom = {label, sizeof label};
    struct TC_KMAC256_ctx ctx;
    uint8_t full[32], compact[4], streamed[32], streamed_short[4];
    const TC_bytes tag = {full, sizeof full}, received = {compact, sizeof compact};

    int ok = TC_KMAC256_init(&ctx, key, custom) == TC_OK &&
             TC_KMAC256_update(&ctx, first) == TC_OK &&
             TC_KMAC256_update(&ctx, rest) == TC_OK &&
             TC_KMAC256_final(&ctx, (TC_buffer){streamed, sizeof streamed}) == TC_OK &&
             TC_KMAC256_init(&ctx, key, custom) == TC_OK &&
             TC_KMAC256_update(&ctx, first) == TC_OK &&
             TC_KMAC256_update(&ctx, rest) == TC_OK &&
             TC_KMAC256_final_short_tag(&ctx, (TC_buffer){streamed_short, sizeof streamed_short}) == TC_OK;
    TC_KMAC256_ctx_clear(&ctx);
    if (!ok ||
        TC_KMAC256_digest(key, message, custom, (TC_buffer){full, sizeof full}) != TC_OK ||
        memcmp(full, streamed, sizeof full) != 0 ||
        TC_KMAC256_verify(key, message, custom, tag) != TC_OK ||
        TC_KMAC256_digest_short_tag(key, message, custom,
                                    (TC_buffer){compact, sizeof compact}) != TC_OK ||
        memcmp(compact, streamed_short, sizeof compact) != 0 ||
        TC_KMAC256_verify_short_tag(key, message, custom, received) != TC_OK)
        return 0;

    compact[0] ^= 1;
    if (TC_KMAC256_verify_short_tag(key, message, custom, received) != TC_MISMATCH)
        return 0;
    compact[0] ^= 1;
    print_tags("kmac256", tag, received);
    return 1;
}

int main(void)
{
    uint8_t key[32];
    for (size_t i = 0; i < sizeof key; ++i)
        key[i] = (uint8_t)(0x40 + i);
    const TC_bytes secret = {key, sizeof key};
    int ok = check_sha1(secret) && check_sha224(secret) && check_sha256(secret) &&
             check_sha384(secret) && check_sha512(secret) && check_kmac(secret);
    TC_secure_zero(key, sizeof key);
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

Use the [full native build](/c/examples/) with
`-DTINY_CRYPTO_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256` on the
CMake configure command. Rebuild and install it, then save the program
as `check.c` and use the compile command at the top of this page.

For a custom build, add these settings to the MAC options above.

- Enable `TINY_CRYPTO_AES_ENABLE_DYNAMIC` and `TINY_CRYPTO_AES_DYNAMIC_CMAC`.
  Select `128-192-256` for both `TINY_CRYPTO_AES_DYNAMIC_WIDTHS` and
  `TINY_CRYPTO_AES_DYNAMIC_CMAC_WIDTHS`.
- Enable `TINY_CRYPTO_AES_CMAC_GENERATE_STREAM_WIDTHS=128`,
  `TINY_CRYPTO_DES_CMAC_TDEA3_GENERATE_STREAM` and
  `TINY_CRYPTO_DES_ISO9797_ALG3_TDEA2_GENERATE_STREAM_PADDINGS=method2`.
  Keep the default eight-byte minimum for regular CMAC calls.

```c
#include <tiny_crypto/aes.h>
#include <tiny_crypto/aes_dynamic.h>
#include <tiny_crypto/des.h>
#include <stdio.h>

static void show(const char *name, TC_bytes tag)
{
    printf("%s ", name);
    for (size_t i = 0; i < tag.length; ++i)
        printf("%02x", (unsigned)tag.data[i]);
    putchar('\n');
}

static int fixed_aes(TC_bytes key, TC_bytes message)
{
    if (message.length != 16) return 0;
    struct TC_AES_CMAC_ctx stream = {0};
    const uint8_t iv[16] = {0};
    uint8_t tag[16], brief[4];
    const TC_bytes full = {tag, sizeof tag}, short_tag = {brief, sizeof brief};
    int ok = TC_AES_CMAC_init(&stream, key) == TC_OK &&
             TC_AES_CMAC_set_iv(&stream, (TC_bytes){iv, sizeof iv}) == TC_OK &&
             TC_AES_CMAC_update(&stream, (TC_bytes){message.data, 7}) == TC_OK &&
             TC_AES_CMAC_update(&stream, (TC_bytes){message.data + 7, 9}) == TC_OK &&
             TC_AES_CMAC_final(&stream, (TC_buffer){tag, sizeof tag}) == TC_OK;
    TC_AES_CMAC_ctx_clear(&stream);
    if (!ok || TC_AES_CMAC_verify(key, message, full) != TC_OK ||
        TC_AES_CMAC_short_tag(key, message, (TC_buffer){brief, 4}) != TC_OK ||
        TC_ct_equal(short_tag, (TC_bytes){tag, 4}) != TC_OK ||
        TC_AES_CMAC_verify_short_tag(key, message, short_tag) != TC_OK)
        return 0;
    tag[0] ^= 1;
    brief[0] ^= 1;
    return TC_AES_CMAC_verify(key, message, full) == TC_MISMATCH &&
           TC_AES_CMAC_verify_short_tag(key, message, short_tag) == TC_MISMATCH;
}

static int dynamic_aes(const char *name, TC_bytes key, TC_bytes message)
{
    if (message.length != 16) return 0;
    TC_AES_dynamic_CMAC stream = {0};
    TC_AES_dynamic_key verifier = {0};
    uint8_t tag[16];
    const TC_bytes full = {tag, sizeof tag};
    int ok = TC_AES_dynamic_CMAC_init(&stream, key) == TC_OK &&
             TC_AES_dynamic_CMAC_update(&stream, (TC_bytes){message.data, 7}) == TC_OK &&
             TC_AES_dynamic_CMAC_update(&stream, (TC_bytes){message.data + 7, 9}) == TC_OK &&
             TC_AES_dynamic_CMAC_final(&stream, (TC_buffer){tag, sizeof tag}) == TC_OK &&
             TC_AES_dynamic_key_init(&verifier, key) == TC_OK &&
             TC_AES_dynamic_CMAC_verify(&verifier, message, full) == TC_OK;
    if (ok && key.length == 16)
        ok = TC_AES_CMAC_verify(key, message, full) == TC_OK;
    if (ok) {
        tag[0] ^= 1;
        ok = TC_AES_dynamic_CMAC_verify(&verifier, message, full) == TC_MISMATCH;
        tag[0] ^= 1;
    }
    TC_AES_dynamic_CMAC_clear(&stream);
    TC_AES_dynamic_key_clear(&verifier);
    if (ok) show(name, full);
    return ok;
}

static int tdea_cmac(TC_bytes key, TC_bytes message)
{
    if (message.length != 7) return 0;
    struct TC_DES_CMAC_ctx stream = {0};
    uint8_t tag[8], brief[4];
    const TC_bytes full = {tag, sizeof tag}, short_tag = {brief, sizeof brief};
    int ok = TC_DES_CMAC_init(&stream, key) == TC_OK &&
             TC_DES_CMAC_update(&stream, (TC_bytes){message.data, 3}) == TC_OK &&
             TC_DES_CMAC_update(&stream, (TC_bytes){message.data + 3, 4}) == TC_OK &&
             TC_DES_CMAC_final(&stream, (TC_buffer){tag, sizeof tag}) == TC_OK;
    TC_DES_CMAC_ctx_clear(&stream);
    if (!ok || TC_DES_CMAC_verify(key, message, full) != TC_OK ||
        TC_DES_CMAC_short_tag(key, message, (TC_buffer){brief, 4}) != TC_OK ||
        TC_ct_equal(short_tag, (TC_bytes){tag, 4}) != TC_OK ||
        TC_DES_CMAC_verify_short_tag(key, message, short_tag) != TC_OK)
        return 0;
    show("tdea", full);
    tag[0] ^= 1;
    brief[0] ^= 1;
    return TC_DES_CMAC_verify(key, message, full) == TC_MISMATCH &&
           TC_DES_CMAC_verify_short_tag(key, message, short_tag) == TC_MISMATCH;
}

static int retail_mac(TC_bytes key, TC_bytes message)
{
    if (message.length != 7) return 0;
    struct TC_DES_ISO9797_ctx stream = {0};
    const TC_DES_ISO9797_algorithm mode = TC_DES_ISO9797_ALG3;
    const TC_DES_ISO9797_padding pad = TC_DES_ISO9797_PAD2;
    uint8_t tag[8], brief[4];
    const TC_bytes full = {tag, sizeof tag}, short_tag = {brief, sizeof brief};
    int ok = TC_DES_ISO9797_init(&stream, mode, pad, key) == TC_OK &&
             TC_DES_ISO9797_update(&stream, (TC_bytes){message.data, 3}) == TC_OK &&
             TC_DES_ISO9797_update(&stream, (TC_bytes){message.data + 3, 4}) == TC_OK &&
             TC_DES_ISO9797_final(&stream, (TC_buffer){tag, sizeof tag}) == TC_OK;
    TC_DES_ISO9797_ctx_clear(&stream);
    if (!ok || TC_DES_ISO9797_verify(mode, pad, key, message, full) != TC_OK ||
        TC_DES_ISO9797_MAC_short_tag(mode, pad, key, message, (TC_buffer){brief, 4}) != TC_OK ||
        TC_ct_equal(short_tag, (TC_bytes){tag, 4}) != TC_OK ||
        TC_DES_ISO9797_verify_short_tag(mode, pad, key, message, short_tag) != TC_OK)
        return 0;
    show("retail", full);
    tag[0] ^= 1;
    brief[0] ^= 1;
    return TC_DES_ISO9797_verify(mode, pad, key, message, full) == TC_MISMATCH &&
           TC_DES_ISO9797_verify_short_tag(mode, pad, key, message, short_tag) == TC_MISMATCH;
}

int main(void)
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
    const TC_bytes input = {block, sizeof block}, text = {payload, sizeof payload};
    const TC_bytes first = {key128, sizeof key128};
    int ok = fixed_aes(first, input) &&
             dynamic_aes("aes128", first, input) &&
             dynamic_aes("aes192", (TC_bytes){key192, sizeof key192}, input) &&
             dynamic_aes("aes256", (TC_bytes){key256, sizeof key256}, input) &&
             tdea_cmac((TC_bytes){triple, sizeof triple}, text) &&
             retail_mac((TC_bytes){retail, sizeof retail}, text);
    TC_secure_zero(key128, sizeof key128);
    TC_secure_zero(key192, sizeof key192);
    TC_secure_zero(key256, sizeof key256);
    TC_secure_zero(triple, sizeof triple);
    TC_secure_zero(retail, sizeof retail);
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
key. Start a new stream for each message. The cleanup calls wipe the
stream even when an update fails.
