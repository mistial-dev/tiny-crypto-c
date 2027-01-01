<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encrypt a packet and check its header

Suppose a receiver reads a version number before it can decode a packet.
The version must stay visible, and changing it must invalidate the packet.
AES-GCM can authenticate that header along with the encrypted payload.
The header is called associated data.

Here the sender encrypts the seven bytes of `payload` and authenticates the
two bytes of `v1`. Keep the 12-byte nonce and 16-byte tag with the seven
ciphertext bytes. Both parties already have the same secret key.

## Check the header and tag with AES-GCM

Use the [full native build](/cpp/examples/) with AES-128 GCM one-shot seal and open
enabled. Save the program as `check.cpp`. With `prefix` set to your install
directory, compile and run it from the same shell.

```sh
c++ -std=c++11 -I"$prefix/include" check.cpp "$prefix/lib/libtiny-crypto-c.a" -o check
./check
```

The fixed inputs below are public test values. Use a secret key in your
application. Reserve a fresh nonce for each encryption.

The program creates two views of the ciphertext buffer. `sealed` gives
the sender a place to write. `received` lets the receiver read those same
bytes. The two tag views work the same way.

```cpp
#include <tiny_crypto/aes.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    uint8_t key[16] = {0x41};
    uint8_t header[] = {'v', '1'};
    const uint8_t nonce_data[12] = {0x22};
    const tiny_crypto::bytes nonce = {nonce_data, sizeof nonce_data};
    const tiny_crypto::bytes aad = {header, sizeof header};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[16];
    const tiny_crypto::bytes secret = {key, sizeof key};
    const tiny_crypto::bytes message = {input, sizeof input};
    const tiny_crypto::buffer sealed = {ciphertext, sizeof ciphertext};
    const tiny_crypto::bytes received = {ciphertext, sizeof ciphertext};
    const tiny_crypto::buffer output = {clear, sizeof clear};
    const tiny_crypto::buffer write_tag = {tag, sizeof tag};
    const tiny_crypto::bytes read_tag = {tag, sizeof tag};

    int failed = tiny_crypto::gcm_encrypt(secret, nonce, aad, message, sealed, write_tag) != TC_OK ||
                 tiny_crypto::gcm_decrypt(secret, nonce, aad, received, read_tag, output) != TC_OK ||
                 std::memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        header[1] = '2';
        failed = tiny_crypto::gcm_decrypt(secret, nonce, aad, received, read_tag, output) != TC_MISMATCH ||
                 std::memcmp(clear, wiped, sizeof clear) != 0;
    }
    if (!failed) {
        header[1] = '1';
        std::memcpy(clear, input, sizeof clear);
        tag[0] ^= 1;
        failed = tiny_crypto::gcm_decrypt(secret, nonce, aad, received, read_tag, output) != TC_MISMATCH ||
                 std::memcmp(clear, wiped, sizeof clear) != 0;
    }
    tiny_crypto::secure_zero({clear, sizeof clear});
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::puts("Changed header and tag rejected");
    return 0;
}
```

Expect `Changed header and tag rejected`. The first open recovers `payload`.
Changing only the version to `v2` breaks authentication. The program
then restores `v1` and changes one bit of the tag. Both checks must
return `TC_MISMATCH` and wipe the seven bytes of output.

## Put the packet on the wire

Choose a nonce allocation scheme that keeps each nonce unique under its key,
including across restarts. Send the original header bytes with the packet.
Even an extra space changes the associated data. Check the agreed tag length
before opening the packet and use the output only after a successful check.

If your format requires CBC or CTR, see [AES block modes](/cpp/aes/).
For formats with a separate [message authentication code](/cpp/mac/),
verify the exact bytes the format specifies.

GCM accepts 12- to 16-byte tags through the regular calls. The explicit
`_short_tag` calls support four or eight bytes. Use those only when the
protocol also limits packet sizes and verification attempts per key.
The application must count failed attempts too.

## Run the remaining examples

Each program below replaces `check.cpp`. Use the same compile command
with the full profile. Each program prints its algorithm name and `passed`
after checking a valid tag and rejecting a tag with one bit changed.

The examples use separate buffers for the ciphertext and recovered bytes.
Allocate at least one byte of output for each byte of input. You can also
use the same buffer for both. Partial overlap returns `TC_ERROR`.
A tag mismatch returns `TC_MISMATCH` and wipes the output bytes, including
the ciphertext if you opened the packet in place. Read the output only on
`TC_OK`.

## Fit a packet into AES-CCM

CCM needs the entire packet length up front. A 13-byte nonce leaves
two bytes to encode that length, so the largest payload is 65,535 bytes.
This example uses a 12-byte nonce, leaving three bytes for the length.
The receiver needs the same nonce, header bytes and tag length.

Choose a nonce of 7 to 13 bytes. The default tag lengths are 8, 10, 12,
14 and 16 bytes. The explicit `_short_tag` calls support 4 or 6 bytes
with the default settings. Use the length fixed by your protocol.

The second packet uses a fresh nonce starting with `23` and a six-byte
tag. CCM encodes the tag length in the first block of its authentication
calculation. Request six bytes when sealing the packet. Cutting ten
bytes off a 16-byte CCM tag would give the wrong result.

The receiver checks the six-byte tag, then changes its last bit and
checks that decryption rejects the packet and clears the output.
These are independent test packets. Never retry a failed check with
a shorter tag.

```cpp
#include <tiny_crypto/aes.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    uint8_t key[16] = {0x42};
    const uint8_t header[] = {'v', '1'};
    const uint8_t nonce_data[12] = {0x22};
    const tiny_crypto::bytes nonce = {nonce_data, sizeof nonce_data};
    const tiny_crypto::bytes aad = {header, sizeof header};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[16];
    const tiny_crypto::bytes secret = {key, sizeof key};
    const tiny_crypto::bytes message = {input, sizeof input};
    const tiny_crypto::buffer sealed = {ciphertext, sizeof ciphertext};
    const tiny_crypto::bytes received = {ciphertext, sizeof ciphertext};
    const tiny_crypto::buffer output = {clear, sizeof clear};
    const tiny_crypto::buffer write_tag = {tag, sizeof tag};
    const tiny_crypto::bytes read_tag = {tag, sizeof tag};

    int failed = tiny_crypto::ccm_encrypt(secret, nonce, aad, message, sealed, write_tag) != TC_OK ||
                 tiny_crypto::ccm_decrypt(secret, nonce, aad, received, read_tag, output) != TC_OK ||
                 std::memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        tag[0] ^= 1;
        failed = tiny_crypto::ccm_decrypt(secret, nonce, aad, received, read_tag, output) != TC_MISMATCH ||
                 std::memcmp(clear, wiped, sizeof clear) != 0;
    }

    const uint8_t next_iv[12] = {0x23};
    const tiny_crypto::bytes next_nonce = {next_iv, sizeof next_iv};
    uint8_t short_tag[6];
    const tiny_crypto::buffer write_short = {short_tag, sizeof short_tag};
    const tiny_crypto::bytes read_short = {short_tag, sizeof short_tag};
    if (!failed) {
        failed = tiny_crypto::ccm_encrypt_short_tag(
                     secret, next_nonce, aad, message, sealed, write_short) != TC_OK ||
                 tiny_crypto::ccm_decrypt_short_tag(
                     secret, next_nonce, aad, received, read_short, output) != TC_OK ||
                 std::memcmp(clear, input, sizeof input) != 0;
    }
    if (!failed) {
        short_tag[sizeof short_tag - 1] ^= 1;
        failed = tiny_crypto::ccm_decrypt_short_tag(
                     secret, next_nonce, aad, received, read_short, output) != TC_MISMATCH ||
                 std::memcmp(clear, wiped, sizeof clear) != 0;
        short_tag[sizeof short_tag - 1] ^= 1;
    }
    tiny_crypto::secure_zero({clear, sizeof clear});
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::printf("ccm-short ");
    for (auto byte : ciphertext)
        std::printf("%02x", static_cast<unsigned>(byte));
    std::putchar(' ');
    for (auto byte : short_tag)
        std::printf("%02x", static_cast<unsigned>(byte));
    std::putchar('\n');
    std::puts("CCM passed");
    return 0;
}
```

## Authenticate a visible header with AES-EAX

The header `v1` can appear on many packets because EAX takes a separate
nonce. Allocate a unique nonce under the key for every packet. The library
accepts any nonce length. Both sides must agree on the exact encoding.
The normal calls accept tags from `TC_MIN_TAG_LEN` through 16 bytes.
The `_short_tag` calls cover tags from 4 bytes up to that minimum.

The second packet uses a fresh nonce starting with `23` and a four-byte
EAX tag. Use this length only for an existing protocol that requires
it. A shorter tag is easier to guess. Limit verification attempts under
each key, including failed checks. Reject an unexpected length before
decryption and never fall back to a shorter tag after a mismatch.

```cpp
#include <tiny_crypto/aes.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    uint8_t key[16] = {0x43};
    const uint8_t header[] = {'v', '1'};
    const uint8_t nonce_data[12] = {0x22};
    const tiny_crypto::bytes nonce = {nonce_data, sizeof nonce_data};
    const tiny_crypto::bytes aad = {header, sizeof header};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[16];
    const tiny_crypto::bytes secret = {key, sizeof key};
    const tiny_crypto::bytes message = {input, sizeof input};
    const tiny_crypto::buffer sealed = {ciphertext, sizeof ciphertext};
    const tiny_crypto::bytes received = {ciphertext, sizeof ciphertext};
    const tiny_crypto::buffer output = {clear, sizeof clear};
    const tiny_crypto::buffer write_tag = {tag, sizeof tag};
    const tiny_crypto::bytes read_tag = {tag, sizeof tag};

    int failed = tiny_crypto::eax_encrypt(secret, nonce, aad, message, sealed, write_tag) != TC_OK ||
                 tiny_crypto::eax_decrypt(secret, nonce, aad, received, read_tag, output) != TC_OK ||
                 std::memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        tag[0] ^= 1;
        failed = tiny_crypto::eax_decrypt(secret, nonce, aad, received, read_tag, output) != TC_MISMATCH ||
                 std::memcmp(clear, wiped, sizeof clear) != 0;
    }

    const uint8_t next_iv[12] = {0x23};
    const tiny_crypto::bytes next_nonce = {next_iv, sizeof next_iv};
    uint8_t short_tag[4];
    const tiny_crypto::buffer write_short = {short_tag, sizeof short_tag};
    const tiny_crypto::bytes read_short = {short_tag, sizeof short_tag};
    if (!failed) {
        failed = tiny_crypto::eax_encrypt_short_tag(
                     secret, next_nonce, aad, message, sealed, write_short) != TC_OK ||
                 tiny_crypto::eax_decrypt_short_tag(
                     secret, next_nonce, aad, received, read_short, output) != TC_OK ||
                 std::memcmp(clear, input, sizeof input) != 0;
    }
    if (!failed) {
        short_tag[sizeof short_tag - 1] ^= 1;
        failed = tiny_crypto::eax_decrypt_short_tag(
                     secret, next_nonce, aad, received, read_short, output) != TC_MISMATCH ||
                 std::memcmp(clear, wiped, sizeof clear) != 0;
        short_tag[sizeof short_tag - 1] ^= 1;
    }
    tiny_crypto::secure_zero({clear, sizeof clear});
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::printf("eax-short ");
    for (auto byte : ciphertext)
        std::printf("%02x", static_cast<unsigned>(byte));
    std::putchar(' ');
    for (auto byte : short_tag)
        std::printf("%02x", static_cast<unsigned>(byte));
    std::putchar('\n');
    std::puts("EAX passed");
    return 0;
}
```

## Recognize an EAX-prime meter record

ANSI C12.22 uses EAX-prime (EAX′). Its clear header doubles as the
nonce, and the tag is always four bytes. The header must be longer than
16 bytes. Encrypt and decrypt return `TC_ERROR` for a shorter one and
write no output. The 23-byte header below is made-up test data. In a
meter implementation, use the complete clear header required by the
protocol and preserve its per-message uniqueness. Taking four bytes from
an ordinary EAX tag would produce the wrong record.

Tiny-Crypto 5.0 computes EAX-prime with the C12.22 counter and tag
rules, and records sealed by 4.0 fail to verify. Upgrade both ends
together.

```cpp
#include <tiny_crypto/aes.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    uint8_t key[16] = {0x44};
    static const char header[] = "meter=0001 message=0042";
    const tiny_crypto::bytes aad = {reinterpret_cast<const uint8_t*>(header), sizeof header - 1};
    const tiny_crypto::bytes too_short = {aad.data, 16};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[4];
    const tiny_crypto::bytes secret = {key, sizeof key};
    const tiny_crypto::bytes message = {input, sizeof input};
    const tiny_crypto::buffer sealed = {ciphertext, sizeof ciphertext};
    const tiny_crypto::bytes received = {ciphertext, sizeof ciphertext};
    const tiny_crypto::buffer output = {clear, sizeof clear};

    int failed = tiny_crypto::eax_prime_encrypt(secret, too_short, message, sealed, tag) != TC_ERROR ||
                 tiny_crypto::eax_prime_encrypt(secret, aad, message, sealed, tag) != TC_OK ||
                 tiny_crypto::eax_prime_decrypt(secret, aad, received, tag, output) != TC_OK ||
                 std::memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        tag[0] ^= 1;
        failed = tiny_crypto::eax_prime_decrypt(secret, aad, received, tag, output) != TC_MISMATCH ||
                 std::memcmp(clear, wiped, sizeof clear) != 0;
    }
    tiny_crypto::secure_zero({clear, sizeof clear});
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::puts("EAX-prime passed");
    return 0;
}
```

## Preserve field boundaries with AES-SIV

Suppose the sender authenticates a version field `v1` and a record number
`42`. Send them to AES-SIV as two entries in that order. Joining them
into `v142` loses the boundary between the fields. The final check
restores the original tag and moves the boundary to `v14` and `2`. The same four
bytes now describe different fields, so verification must fail.

[RFC 5297](https://www.rfc-editor.org/rfc/rfc5297#section-2.6) calls
the 16-byte tag a synthetic IV. Keep it separate from the text output.
Pass zero to 126 associated data entries, including empty fields where
your protocol calls for them. The combined key contains two equal-sized
halves. The first authenticates the data and the second encrypts it.
This example uses 32 bytes for two AES-128 keys.

```cpp
#include <tiny_crypto/aes.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    uint8_t key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    const uint8_t header[] = {'v', '1'};
    const uint8_t record[] = {'4', '2'};
    const tiny_crypto::bytes fields[] = {{header, sizeof header}, {record, sizeof record}};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[16];
    const tiny_crypto::bytes secret = {key, sizeof key};
    const tiny_crypto::bytes message = {input, sizeof input};
    const tiny_crypto::buffer sealed = {ciphertext, sizeof ciphertext};
    const tiny_crypto::bytes received = {ciphertext, sizeof ciphertext};
    const tiny_crypto::buffer output = {clear, sizeof clear};

    int failed = tiny_crypto::siv_encrypt(secret, fields, 2, message, tag, sealed) != TC_OK ||
                 tiny_crypto::siv_decrypt(secret, fields, 2, tag, received, output) != TC_OK ||
                 std::memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        tag[0] ^= 1;
        failed = tiny_crypto::siv_decrypt(secret, fields, 2, tag, received, output) != TC_MISMATCH ||
                 std::memcmp(clear, wiped, sizeof clear) != 0;
    }
    if (!failed) {
        tag[0] ^= 1;
        const uint8_t version[] = {'v', '1', '4'};
        const uint8_t number[] = {'2'};
        const tiny_crypto::bytes changed[] = {{version, sizeof version}, {number, sizeof number}};
        std::memcpy(clear, input, sizeof clear);
        failed = tiny_crypto::siv_decrypt(secret, changed, 2, tag, received, output) != TC_MISMATCH ||
                 std::memcmp(clear, wiped, sizeof clear) != 0;
    }
    tiny_crypto::secure_zero({clear, sizeof clear});
    tiny_crypto::secure_zero({key, sizeof key});
    if (failed)
        return 1;
    std::puts("SIV passed");
    return 0;
}
```

With the same key, the same list of fields and the same plaintext, SIV
produces the same result. This can reveal repeated records. If your
format uses a nonce with SIV, supply it as the final associated data
component as described in [RFC 5297, section 3](https://www.rfc-editor.org/rfc/rfc5297#section-3).

## Select the AES operations

Enable `TINY_CRYPTO_ENABLE_AES` and set `TINY_CRYPTO_AES_KEY_BITS=128`
to reproduce the examples. Use the CMake switches
`TINY_CRYPTO_AES_ENABLE_GCM`, `TINY_CRYPTO_AES_ENABLE_CCM`,
`TINY_CRYPTO_AES_ENABLE_EAX`, `TINY_CRYPTO_AES_ENABLE_EAX_PRIME`
and `TINY_CRYPTO_AES_ENABLE_SIV` for the modes you need.

A custom build can select the two directions independently. For example,
set `TINY_CRYPTO_AES_CCM_SEAL_WIDTHS=128` for the sender and
`TINY_CRYPTO_AES_CCM_OPEN_WIDTHS=128` for the receiver. The programs
above use both directions. With SIV each width describes one key half.

## Stream AES-GCM when a packet arrives in pieces

A sender has a 64-byte header to authenticate and 64 bytes to encrypt.
The first read delivers just seven header bytes. The next delivers the
remaining 57. The payload arrives in chunks of 13 and 51 bytes. Feed
each piece to the same stream in order. GCM keeps track of partial AES
blocks, so the sender can use these chunks directly.

The following program replays [NIST GCM-AES128 example 4](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf).
It compares streaming encryption with one-shot encryption. The first
run checks the published 16-byte tag. A second run checks the explicit
8-byte tag mode against the first eight bytes of the published tag.
Repeating this key and nonce is for replaying public test data only.
For every live encryption, reserve a unique nonce under the key.

Save this final program as `check.cpp` and use the compile command at
the top of this page. The [full build](/cpp/examples/) includes all three
operations. For a custom build with AES-GCM enabled, select AES-128
with `TINY_CRYPTO_AES_GCM_SEAL_STREAM_WIDTHS=128`,
`TINY_CRYPTO_AES_GCM_SEAL_ONESHOT_WIDTHS=128` and
`TINY_CRYPTO_AES_GCM_OPEN_WIDTHS=128`.

```cpp
#include <tiny_crypto/aes.hpp>
#include <cstdio>
#include <cstring>

namespace tc = tiny_crypto;

static void print_hex(const char *label, const uint8_t *data, size_t length)
{
    std::printf("%s ", label);
    for (size_t i = 0; i < length; ++i)
        std::printf("%02x", static_cast<unsigned>(data[i]));
    std::putchar('\n');
}

static bool replay(tc::bytes key, tc::bytes nonce, tc::bytes aad, tc::bytes plain,
                   const uint8_t (&expected)[16], bool short_tag)
{
    if (aad.length != 64 || plain.length != 64) return false;
    const size_t n = short_tag ? 8 : 16;
    uint8_t streamed[64], direct[64], tag[16], direct_tag[16], clear[64];
    const uint8_t wiped[64] = {0};
    const tc::bytes received = {streamed, sizeof streamed};
    const tc::bytes received_tag = {tag, n};
    const tc::buffer output = {clear, sizeof clear};
    tc::GCM stream;
    std::memcpy(streamed, plain.data, sizeof streamed);

    TC_status status = short_tag ? stream.init_short_tag(key, nonce, n)
                                 : stream.init(key, nonce);
    bool ok = status == TC_OK && stream.tag_length() == n &&
              stream.aad_update({aad.data, 7}) == TC_OK &&
              stream.aad_update({aad.data + 7, 57}) == TC_OK &&
              stream.encrypt_update({streamed, 13}) == TC_OK &&
              stream.encrypt_update({streamed + 13, 51}) == TC_OK &&
              stream.encrypt_finish({tag, n}) == TC_OK;
    stream.clear();

    const tc::buffer ciphertext = {direct, sizeof direct};
    const tc::buffer reference_tag = {direct_tag, n};
    auto seal = short_tag ? tc::gcm_encrypt_short_tag : tc::gcm_encrypt;
    auto open_packet = short_tag ? tc::gcm_decrypt_short_tag : tc::gcm_decrypt;
    ok = ok && seal(key, nonce, aad, plain, ciphertext, reference_tag) == TC_OK &&
         std::memcmp(streamed, direct, sizeof streamed) == 0 &&
         std::memcmp(tag, direct_tag, n) == 0 && std::memcmp(tag, expected, n) == 0 &&
         open_packet(key, nonce, aad, received, received_tag, output) == TC_OK &&
         std::memcmp(clear, plain.data, sizeof clear) == 0;

    if (ok) {
        tag[0] ^= 1;
        status = open_packet(key, nonce, aad, received, received_tag, output);
        ok = status == TC_MISMATCH && std::memcmp(clear, wiped, sizeof clear) == 0;
        tag[0] ^= 1;
    }
    if (ok) {
        if (!short_tag) print_hex("ciphertext", streamed, sizeof streamed);
        print_hex(short_tag ? "short" : "tag", tag, n);
    }
    tc::secure_zero({clear, sizeof clear});
    tc::secure_zero({streamed, sizeof streamed});
    return ok;
}

int main()
{
    uint8_t key[] = {
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94,
        0x67, 0x30, 0x83, 0x08
    };
    const uint8_t iv[] = {
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88
    };
    const uint8_t header[] = {
        0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3,
        0x24, 0x66, 0xef, 0x97, 0xf5, 0xd3, 0xd5, 0x85, 0x03, 0xb9, 0x69, 0x9d,
        0xe7, 0x85, 0x89, 0x5a, 0x96, 0xfd, 0xba, 0xaf, 0x43, 0xb1, 0xcd, 0x7f,
        0x59, 0x8e, 0xce, 0x23, 0x88, 0x1b, 0x00, 0xe3, 0xed, 0x03, 0x06, 0x88,
        0x7b, 0x0c, 0x78, 0x5e, 0x27, 0xe8, 0xad, 0x3f, 0x82, 0x23, 0x20, 0x71,
        0x04, 0x72, 0x5d, 0xd4
    };
    const uint8_t message[] = {
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5,
        0xaf, 0xf5, 0x26, 0x9a, 0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda,
        0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72, 0x1c, 0x3c, 0x0c, 0x95,
        0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
        0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57, 0xba, 0x63, 0x7b, 0x39,
        0x1a, 0xaf, 0xd2, 0x55
    };
    const uint8_t expected[] = {
        0x64, 0xc0, 0x23, 0x29, 0x04, 0xaf, 0x39, 0x8a, 0x5b, 0x67, 0xc1, 0x0b,
        0x53, 0xa5, 0x02, 0x4d
    };
    const tc::bytes secret = {key, sizeof key};
    const tc::bytes nonce = {iv, sizeof iv};
    const tc::bytes aad = {header, sizeof header};
    const tc::bytes plain = {message, sizeof message};

    bool ok = replay(secret, nonce, aad, plain, expected, false) &&
             replay(secret, nonce, aad, plain, expected, true);
    tc::secure_zero({key, sizeof key});
    return ok ? 0 : 1;
}
```

Expect three lines labeled `ciphertext`, `tag` and `short`. The full tag
is `64c0232904af398a5b67c10b53a5024d` and the short tag is
`64c0232904af398a`.

### Finish the header before encrypting

The first payload update ends the associated data phase. Later header
updates return `TC_ERROR`. Each payload update replaces the supplied
plaintext with ciphertext. The example keeps the original plaintext
for the one-shot comparison. A sender can reuse each chunk's buffer
after forwarding its ciphertext.

Initialization fixes the tag length. Pass at least that many writable
bytes to `encrypt_finish`. A short buffer returns `TC_ERROR`
and leaves the stream ready to retry. Successful completion wipes
the stream. The explicit `clear()` call also covers an early
failure. Discard an incomplete packet.

### Verify before using the plaintext

The receiver opens the complete packet in one call. The test checks
the recovered plaintext, changes one tag bit and tries again. Both
tag lengths must return `TC_MISMATCH` on the changed tag and wipe the
output. Use plaintext only after `TC_OK`.

Fix the tag length in the protocol and use the matching open function.
Never retry a rejected full tag as a shorter one. Use short tags only
under the packet size and per-key verification limits in
[NIST SP 800-38D, Appendix C](https://doi.org/10.6028/NIST.SP.800-38D).
Count unsuccessful verification attempts toward the limit.
