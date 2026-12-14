<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Exchange an OSDP Secure Channel command and reply in C

An OSDP controller (ACU) and a peripheral device (PD) each keep a session.
Both check the other device's proof before exchanging commands. This
program runs both roles in memory so you can follow a complete exchange
without a serial port. The fixed key and challenges are public test data.
Provision a distinct key per device and generate fresh, independent
eight-byte challenges for a real handshake.

## Allow space for the padded command

The controller sends three bytes of data. Padding expands them to 16 bytes.
Even though the peripheral will recover only three bytes, it needs room for
the entire encrypted block while opening the command. The program tries
a short buffer first, then retries the same frame with enough space.

Save this as `osdp.c`. With the full library installed under `$PREFIX`,
compile and run it with these commands.

```sh
cc -std=c99 -Wall -Wextra -I"$PREFIX/include" osdp.c \
  "$PREFIX/lib/libtiny-crypto-c.a" -o osdp
./osdp
```

```c
/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include <tiny_crypto/osdp_sc.h>
#include <stdio.h>
#include <string.h>

static int handshake(TC_OSDP_SC_session *acu, TC_OSDP_SC_session *pd)
{
    static const uint8_t scbk[16] = {
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    };
    static const uint8_t a[] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const uint8_t b[] = {9, 10, 11, 12, 13, 14, 15, 16};
    const TC_OSDP_SC_key key = {TC_OSDP_SC_PROVISIONED, {scbk, sizeof scbk}};
    const TC_bytes acu_random = {a, sizeof a}, pd_random = {b, sizeof b};
    uint8_t pd_proof[16], acu_proof[16], rmac[16];

    if (TC_OSDP_SC_acu_start(acu, &key, acu_random) != TC_OSDP_SC_OK ||
        TC_OSDP_SC_pd_start(pd, &key, acu_random, pd_random,
            (TC_buffer){pd_proof, sizeof pd_proof}) != TC_OSDP_SC_OK ||
        TC_OSDP_SC_acu_verify(acu, pd_random, (TC_bytes){pd_proof, sizeof pd_proof},
            (TC_buffer){acu_proof, sizeof acu_proof}) != TC_OSDP_SC_OK ||
        TC_OSDP_SC_pd_complete(pd, (TC_bytes){acu_proof, sizeof acu_proof},
            (TC_buffer){rmac, sizeof rmac}) != TC_OSDP_SC_OK ||
        TC_OSDP_SC_acu_complete(acu, (TC_bytes){rmac, sizeof rmac}) != TC_OSDP_SC_OK)
        return 0;
    return !TC_OSDP_SC_uses_installation_key(acu) && !TC_OSDP_SC_uses_installation_key(pd);
}

int main(void)
{
    TC_OSDP_SC_session acu = {0}, pd = {0};
    const uint8_t data[] = {1, 2, 3};
    uint8_t command[] = {0x53, 1, 0, 0, 9, 2, 0x17, 0x69};
    const uint8_t reply[] = {0x53, 0x81, 13, 0, 9, 2, 0x16, 0x40};
    uint8_t ciphertext[16], plaintext[16], tag[4];
    const TC_bytes prefix = {command, sizeof command}, ack = {reply, sizeof reply};
    const TC_bytes message = {data, sizeof data}, received_tag = {tag, sizeof tag};
    const TC_buffer encrypted = {ciphertext, sizeof ciphertext}, mac = {tag, sizeof tag};
    const TC_buffer output = {plaintext, sizeof plaintext};
    size_t padded, written;
    int result = 1;

#if TC_AES_SBOX_RUNTIME_TABLES
    TC_AES_init_sbox();
#endif
    if (!handshake(&acu, &pd))
        goto cleanup;
    if (TC_OSDP_SC_ciphertext_size(sizeof data, &padded) != TC_OSDP_SC_OK ||
        padded != sizeof ciphertext)
        goto cleanup;

    /* This frame ends in a one-byte link checksum. */
    command[2] = (uint8_t)(sizeof command + padded + sizeof tag + 1);
    const TC_bytes received = {ciphertext, padded};
    if (TC_OSDP_SC_seal(&acu, prefix, message, encrypted, mac) != TC_OSDP_SC_OK)
        goto cleanup;
    if (TC_OSDP_SC_open(&pd, prefix, received, received_tag,
            (TC_buffer){plaintext, padded - 1}, &written) != TC_OSDP_SC_LIMIT)
        goto cleanup;
    if (TC_OSDP_SC_open(&pd, prefix, received, received_tag, output, &written) != TC_OSDP_SC_OK ||
        written != sizeof data || memcmp(plaintext, data, written) != 0)
        goto cleanup;

    /* The reply authenticates its prefix and carries no encrypted data. */
    const TC_bytes empty = {NULL, 0};
    const TC_buffer no_data = {NULL, 0};
    if (TC_OSDP_SC_seal(&pd, ack, empty, no_data, mac) != TC_OSDP_SC_OK ||
        TC_OSDP_SC_open(&acu, ack, empty, received_tag, no_data, &written) != TC_OSDP_SC_OK ||
        written != 0)
        goto cleanup;

    command[4] = 10;  /* Advance the sequence number for the next command. */
    if (TC_OSDP_SC_seal(&acu, prefix, message, encrypted, mac) != TC_OSDP_SC_OK)
        goto cleanup;
    tag[0] ^= 1;
    if (TC_OSDP_SC_open(&pd, prefix, received, received_tag, output, &written) != TC_OSDP_SC_AUTH)
        goto cleanup;
    puts("Command and reply verified. Changed tag rejected.");
    result = 0;

cleanup:
    TC_OSDP_SC_clear(&pd);
    TC_OSDP_SC_clear(&acu);
    return result;
}
```

Expect `Command and reply verified. Changed tag rejected.` The command's
length field counts eight prefix bytes, 16 ciphertext bytes, four tag
bytes and one checksum byte. The reply drops the ciphertext, leaving
13 bytes. Both peers use the exact prefix in the tag calculation. The
transport supplies and checks the link checksum separately.

A short buffer leaves the peripheral ready to open the same frame again.
A bad tag clears its session. Discard the frame and start a fresh handshake
after an authentication failure.
