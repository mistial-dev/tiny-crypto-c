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

## Open the same packet with two headers

Use the [full native build](/c/examples/) with AES-128 GCM one-shot seal and open
enabled. Save the program as `check.c`. With `prefix` set to your install
directory, compile and run it from the same shell.

```sh
cc -std=c99 -I"$prefix/include" check.c "$prefix/lib/libtiny-crypto-c.a" -o check
./check
```

The fixed inputs below are public test values. Use a secret key in your
application. Reserve a fresh nonce for each encryption.

```c
#include <tiny_crypto/aes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t key[16] = {0x41};
    const uint8_t message[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    uint8_t tag[16];
    int failed = 1;
    const uint8_t nonce[12] = {0x22};
    uint8_t header[] = {'v', '1'};
    uint8_t ciphertext[sizeof message], clear[sizeof message];

    if (TC_AES_GCM_encrypt((TC_bytes){key, sizeof key}, (TC_bytes){nonce, sizeof nonce},
            (TC_bytes){header, sizeof header}, (TC_bytes){message, sizeof message},
            (TC_buffer){ciphertext, sizeof ciphertext}, (TC_buffer){tag, sizeof tag}) == TC_OK &&
        TC_AES_GCM_decrypt((TC_bytes){key, sizeof key}, (TC_bytes){nonce, sizeof nonce},
            (TC_bytes){header, sizeof header}, (TC_bytes){ciphertext, sizeof ciphertext},
            (TC_bytes){tag, sizeof tag}, (TC_buffer){clear, sizeof clear}) == TC_OK &&
        memcmp(clear, message, sizeof message) == 0) {
        header[1] = '2';
        if (TC_AES_GCM_decrypt((TC_bytes){key, sizeof key}, (TC_bytes){nonce, sizeof nonce},
                (TC_bytes){header, sizeof header}, (TC_bytes){ciphertext, sizeof ciphertext},
                (TC_bytes){tag, sizeof tag}, (TC_buffer){clear, sizeof clear}) == TC_MISMATCH)
            failed = 0;
    }
    TC_secure_zero(clear, sizeof clear);
    TC_secure_zero(key, sizeof key);
    if (failed)
        return 1;
    puts("Changed header rejected");
    return 0;
}
```

Expect `Changed header rejected`. The first open recovers `payload`.
The second changes only the version to `v2`. The tag still covers `v1`,
so the receiver must discard the packet.

## Put the packet on the wire

Choose a nonce allocation scheme that keeps each nonce unique under its key,
including across restarts. Send the original header bytes with the packet.
Even an extra space changes the associated data. Check the agreed tag length
before opening the packet and use the output only after a successful check.

If your format requires CBC or CTR, see [AES block modes](/c/aes/).
Those modes need a separate authentication step specified by the protocol.
