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

Use the [full native build](/c/examples/) with AES-128 GCM one-shot seal and open
enabled. Save the program as `check.c`. With `prefix` set to your install
directory, compile and run it from the same shell.

```sh
cc -std=c99 -I"$prefix/include" check.c "$prefix/lib/libtiny-crypto-c.a" -o check
./check
```

The fixed inputs below are public test values. Use a secret key in your
application. Reserve a fresh nonce for each encryption.

The program creates two views of the ciphertext buffer. `sealed` gives
the sender a place to write. `received` lets the receiver read those same
bytes. The two tag views work the same way.

```c
#include <tiny_crypto/aes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t key[16] = {0x41};
    uint8_t header[] = {'v', '1'};
    const uint8_t nonce_data[12] = {0x22};
    const TC_bytes nonce = {nonce_data, sizeof nonce_data};
    const TC_bytes aad = {header, sizeof header};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[16];
    const TC_bytes secret = {key, sizeof key};
    const TC_bytes message = {input, sizeof input};
    const TC_buffer sealed = {ciphertext, sizeof ciphertext};
    const TC_bytes received = {ciphertext, sizeof ciphertext};
    const TC_buffer output = {clear, sizeof clear};
    const TC_buffer write_tag = {tag, sizeof tag};
    const TC_bytes read_tag = {tag, sizeof tag};

    int failed = TC_AES_GCM_encrypt(secret, nonce, aad, message, sealed, write_tag) != TC_OK ||
                 TC_AES_GCM_decrypt(secret, nonce, aad, received, read_tag, output) != TC_OK ||
                 memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        header[1] = '2';
        failed = TC_AES_GCM_decrypt(secret, nonce, aad, received, read_tag, output) != TC_MISMATCH ||
                 memcmp(clear, wiped, sizeof clear) != 0;
    }
    if (!failed) {
        header[1] = '1';
        memcpy(clear, input, sizeof clear);
        tag[0] ^= 1;
        failed = TC_AES_GCM_decrypt(secret, nonce, aad, received, read_tag, output) != TC_MISMATCH ||
                 memcmp(clear, wiped, sizeof clear) != 0;
    }
    TC_secure_zero(clear, sizeof clear);
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("Changed header and tag rejected");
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

If your format requires CBC or CTR, see [AES block modes](/c/aes/).
For formats with a separate [message authentication code](/c/mac/),
verify the exact bytes the format specifies.

GCM accepts 12- to 16-byte tags through the regular calls. The explicit
`_short_tag` calls support four or eight bytes. Use those only when the
protocol also limits packet sizes and verification attempts per key.
The application must count failed attempts too.

## Run the remaining examples

Each program below replaces `check.c`. Use the same compile command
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

```c
#include <tiny_crypto/aes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t key[16] = {0x42};
    const uint8_t header[] = {'v', '1'};
    const uint8_t nonce_data[12] = {0x22};
    const TC_bytes nonce = {nonce_data, sizeof nonce_data};
    const TC_bytes aad = {header, sizeof header};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[16];
    const TC_bytes secret = {key, sizeof key};
    const TC_bytes message = {input, sizeof input};
    const TC_buffer sealed = {ciphertext, sizeof ciphertext};
    const TC_bytes received = {ciphertext, sizeof ciphertext};
    const TC_buffer output = {clear, sizeof clear};
    const TC_buffer write_tag = {tag, sizeof tag};
    const TC_bytes read_tag = {tag, sizeof tag};

    int failed = TC_AES_CCM_encrypt(secret, nonce, aad, message, sealed, write_tag) != TC_OK ||
                 TC_AES_CCM_decrypt(secret, nonce, aad, received, read_tag, output) != TC_OK ||
                 memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        tag[0] ^= 1;
        failed = TC_AES_CCM_decrypt(secret, nonce, aad, received, read_tag, output) != TC_MISMATCH ||
                 memcmp(clear, wiped, sizeof clear) != 0;
    }
    TC_secure_zero(clear, sizeof clear);
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("CCM passed");
    return 0;
}
```

## Authenticate a visible header with AES-EAX

The header `v1` can appear on many packets because EAX takes a separate
nonce. Allocate a unique nonce under the key for every packet. The library
accepts any nonce length. Both sides must agree on the exact encoding.
The normal calls accept tags from `TC_MIN_TAG_LEN` through 16 bytes.
The `_short_tag` calls cover shorter, nonempty tags.

```c
#include <tiny_crypto/aes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t key[16] = {0x43};
    const uint8_t header[] = {'v', '1'};
    const uint8_t nonce_data[12] = {0x22};
    const TC_bytes nonce = {nonce_data, sizeof nonce_data};
    const TC_bytes aad = {header, sizeof header};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[16];
    const TC_bytes secret = {key, sizeof key};
    const TC_bytes message = {input, sizeof input};
    const TC_buffer sealed = {ciphertext, sizeof ciphertext};
    const TC_bytes received = {ciphertext, sizeof ciphertext};
    const TC_buffer output = {clear, sizeof clear};
    const TC_buffer write_tag = {tag, sizeof tag};
    const TC_bytes read_tag = {tag, sizeof tag};

    int failed = TC_AES_EAX_encrypt(secret, nonce, aad, message, sealed, write_tag) != TC_OK ||
                 TC_AES_EAX_decrypt(secret, nonce, aad, received, read_tag, output) != TC_OK ||
                 memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        tag[0] ^= 1;
        failed = TC_AES_EAX_decrypt(secret, nonce, aad, received, read_tag, output) != TC_MISMATCH ||
                 memcmp(clear, wiped, sizeof clear) != 0;
    }
    TC_secure_zero(clear, sizeof clear);
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("EAX passed");
    return 0;
}
```

## Recognize an EAX-prime meter record

ANSI C12.22 uses EAX-prime (EAX′). Its clear header doubles as the
nonce, and the tag is always four bytes. A fixed header such as `v1`
is suitable for this single test packet. In a meter implementation, use
the complete clear header required by the protocol and preserve its
per-message uniqueness. Taking four bytes from an ordinary EAX tag
would produce the wrong record.

```c
#include <tiny_crypto/aes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t key[16] = {0x44};
    const uint8_t header[] = {'v', '1'};
    const TC_bytes aad = {header, sizeof header};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[4];
    const TC_bytes secret = {key, sizeof key};
    const TC_bytes message = {input, sizeof input};
    const TC_buffer sealed = {ciphertext, sizeof ciphertext};
    const TC_bytes received = {ciphertext, sizeof ciphertext};
    const TC_buffer output = {clear, sizeof clear};
    const TC_buffer write_tag = {tag, sizeof tag};
    const TC_bytes read_tag = {tag, sizeof tag};

    int failed = TC_AES_EAX_PRIME_encrypt(secret, aad, message, sealed, write_tag) != TC_OK ||
                 TC_AES_EAX_PRIME_decrypt(secret, aad, received, read_tag, output) != TC_OK ||
                 memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        tag[0] ^= 1;
        failed = TC_AES_EAX_PRIME_decrypt(secret, aad, received, read_tag, output) != TC_MISMATCH ||
                 memcmp(clear, wiped, sizeof clear) != 0;
    }
    TC_secure_zero(clear, sizeof clear);
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("EAX-prime passed");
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

```c
#include <tiny_crypto/aes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    const uint8_t header[] = {'v', '1'};
    const uint8_t record[] = {'4', '2'};
    const TC_bytes fields[] = {{header, sizeof header}, {record, sizeof record}};
    const uint8_t input[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    const uint8_t wiped[sizeof input] = {0};
    uint8_t ciphertext[sizeof input], clear[sizeof input], tag[16];
    const TC_bytes secret = {key, sizeof key};
    const TC_bytes message = {input, sizeof input};
    const TC_buffer sealed = {ciphertext, sizeof ciphertext};
    const TC_bytes received = {ciphertext, sizeof ciphertext};
    const TC_buffer output = {clear, sizeof clear};
    const TC_buffer write_tag = {tag, sizeof tag};
    const TC_bytes read_tag = {tag, sizeof tag};

    int failed = TC_AES_SIV_encrypt(secret, fields, 2, message, write_tag, sealed) != TC_OK ||
                 TC_AES_SIV_decrypt(secret, fields, 2, read_tag, received, output) != TC_OK ||
                 memcmp(clear, input, sizeof input) != 0;
    if (!failed) {
        tag[0] ^= 1;
        failed = TC_AES_SIV_decrypt(secret, fields, 2, read_tag, received, output) != TC_MISMATCH ||
                 memcmp(clear, wiped, sizeof clear) != 0;
    }
    if (!failed) {
        tag[0] ^= 1;
        const uint8_t version[] = {'v', '1', '4'};
        const uint8_t number[] = {'2'};
        const TC_bytes changed[] = {{version, sizeof version}, {number, sizeof number}};
        memcpy(clear, input, sizeof clear);
        failed = TC_AES_SIV_decrypt(secret, changed, 2, read_tag, received, output) != TC_MISMATCH ||
                 memcmp(clear, wiped, sizeof clear) != 0;
    }
    TC_secure_zero(clear, sizeof clear);
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("SIV passed");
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
