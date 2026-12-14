<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message with HMAC-SHA-256

A sender and receiver share a secret key. The sender sends `payload`
in the clear along with a 32-byte message authentication code (MAC).
The receiver uses the key and the exact message bytes to check the tag.
Anyone who can read the packet can read the message. For private data,
use [authenticated encryption](/c/aead/).

## Change one bit in the tag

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
