<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check a PIV secure messaging exchange in C

A card can return a success status with no response data. The reader
checks the message authentication code (MAC) to confirm that the
status came from its peer. Here the
first response contains just the status object `99 02 90 00` and its
eight-byte tag. The second response carries encrypted data as well.

## Replay a synthetic card

Build the full profile or enable `TINY_CRYPTO_PIV_SM_ENABLE_RAW_CS2=ON` for the
standalone suite 2 API. This C99 program embeds the P-256 example from
`tests/vectors/piv/synthetic/sm/p256.txt`. It runs offline and prints the
authenticated text of the second synthetic response.

**Use the fixed scalar only in this test.** Both simulated peers use
scalar one, so their public keys happen to match. A reader needs fresh
cryptographic randomness for its own key and a separately authenticated
card public key. Validate the card verifiable certificate (CVC) against
your trust policy before calling `TC_PIV_SM_finish`. Pass the original encoded
CVC bytes into the handshake. The test supplies the expected peer key
directly and exercises key confirmation.

The program first cancels a handshake, then changes one byte of the
card's confirmation and checks that the session returns to idle.
The third handshake uses the recorded confirmation.

```c
#include <stdio.h>
#include <tiny_crypto/piv_sm.h>
#include <string.h>

static const uint8_t point[] = {
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6,
    0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33,
    0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42,
    0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
    0x68, 0x37, 0xbf, 0x51, 0xf5
};
static const uint8_t certificate[] = {
    0x7f, 0x21, 0x81, 0x91, 0x5f, 0x29, 0x01, 0x80, 0x42, 0x08, 0x00, 0x01,
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x5f, 0x20, 0x10, 0x00, 0x01, 0x02,
    0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
    0x0f, 0x7f, 0x49, 0x4d, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x86, 0x41, 0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42,
    0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d,
    0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb,
    0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e,
    0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5, 0x5f, 0x4c, 0x01,
    0x00, 0x5f, 0x37, 0x19, 0x30, 0x17, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x09, 0x00, 0x30, 0x06, 0x02,
    0x01, 0x01, 0x02, 0x01, 0x01
};
static const uint8_t nonce[] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f
};
static const uint8_t confirmation[] = {
    0xae, 0xe8, 0x3d, 0xea, 0xa0, 0x36, 0x12, 0x2a, 0x52, 0x8b, 0x59, 0x0c,
    0xa3, 0x1d, 0x6a, 0xcf
};
static const uint8_t command_tag[] = {
    0x79, 0xe3, 0x7a, 0x04, 0xa8, 0x7d, 0x44, 0xf7
};
static const uint8_t response_tag[] = {
    0x0e, 0x32, 0x78, 0x16, 0x94, 0x42, 0xf4, 0x61
};
static const uint8_t encrypted_command[] = {
    0xc8, 0x75, 0xf7, 0xfd, 0xe5, 0xa7, 0x05, 0xeb, 0xa2, 0xc9, 0x5c, 0xb0,
    0x58, 0xd3, 0x66, 0xfe
};
static const uint8_t next_tag[] = {
    0x04, 0x6c, 0x5a, 0xfe, 0xf5, 0x35, 0x7c, 0x58
};
static const uint8_t encrypted_response[] = {
    0x08, 0xa9, 0xb5, 0x5c, 0x84, 0xd3, 0xfd, 0x27, 0x22, 0xf3, 0xdb, 0x0a,
    0xbd, 0xf6, 0xaa, 0x7c
};
static const uint8_t reply_tag[] = {
    0xc4, 0x7f, 0x44, 0x65, 0x76, 0xb5, 0x69, 0x5c
};

/* Deterministic test input for P-256 only. */
static TC_status scalar_one(void *context, uint8_t *out, size_t n)
{
    (void)context;
    if (n != 32) return TC_ERROR;
    memset(out, 0, n);
    out[n - 1] = 1;
    return TC_OK;
}

static int run(TC_PIV_SM *s)
{
    TC_PIV_SM_workspace work;
    TC_PIV_SM_handshake hello;
    const uint8_t host[8] = {0};
    const TC_random_source rng = {scalar_one, NULL};
    const TC_bytes card_key = {point, sizeof point};
    uint8_t proof[sizeof confirmation];
    memcpy(proof, confirmation, sizeof proof);
    const TC_PIV_SM_peer peer = {
        {certificate, sizeof certificate}, {nonce, sizeof nonce},
        {proof, sizeof proof}, 0
    };

    for (int attempt = 0; attempt < 3; ++attempt) {
        if (TC_PIV_SM_begin(s, TC_PIV_SM_CS2, host, rng, &hello, &work) != TC_OK ||
            TC_PIV_SM_get_state(s) != TC_PIV_SM_ESTABLISHING ||
            hello.public_key.length != sizeof point ||
            memcmp(hello.public_key.data, point, sizeof point) != 0)
            return 1;
        if (attempt == 0) {
            TC_PIV_SM_clear(s);
            if (TC_PIV_SM_get_state(s) != TC_PIV_SM_IDLE) return 2;
            continue;
        }
        proof[0] ^= 1;  /* Change one bit, then restore it on the next attempt. */
        TC_status result = TC_PIV_SM_finish(s, &peer, card_key, &work);
        if (attempt == 1) {
            if (result != TC_MISMATCH || TC_PIV_SM_get_state(s) != TC_PIV_SM_IDLE)
                return 3;
        } else if (result != TC_OK || !TC_PIV_SM_peer_matches(s, peer.certificate)) {
            return 4;
        }
    }

    /* The first command carries only a padded header. */
    const uint8_t header[16] = {0x0c, 0x20, 0, 0x80, 0x80};
    const TC_bytes first = {header, sizeof header};
    const TC_PIV_SM_protect_request command = {
        {NULL, 0}, {NULL, 0}, &first, 1
    };
    uint8_t tag[8];
    size_t written = SIZE_MAX;
    if (TC_PIV_SM_protect(s, &command, &written, (TC_buffer){tag, sizeof tag}, &work) != TC_OK ||
        TC_PIV_SM_get_state(s) != TC_PIV_SM_PENDING ||
        written != 0 || memcmp(tag, command_tag, sizeof tag) != 0)
        return 5;

    const uint8_t status[] = {0x99, 2, 0x90, 0};
    const TC_bytes trailer = {status, sizeof status};
    const TC_PIV_SM_unprotect_request reply = {
        {NULL, 0}, {response_tag, sizeof response_tag}, &trailer, 1
    };
    written = SIZE_MAX;
    if (TC_PIV_SM_unprotect(s, &reply, (TC_buffer){NULL, 0}, &written, &work) != TC_OK ||
        written != 0 || TC_PIV_SM_get_state(s) != TC_PIV_SM_READY)
        return 6;

    /* The second MAC covers the prefix, encrypted data and suffix in order. */
    const uint8_t data[] = {0x5c, 3, 0x5f, 0xc1, 2};
    const uint8_t prefix[19] = {
        0x0c, 0xcb, 0x3f, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x87, 0x11, 1
    };
    const uint8_t suffix[] = {0x97, 1, 0};
    uint8_t cipher[16], plain[16];
    size_t needed;
    if (TC_PIV_SM_ciphertext_size(sizeof data, &needed) != TC_OK ||
        needed != sizeof cipher)
        return 7;
    const TC_bytes parts[] = {
        {prefix, sizeof prefix}, {cipher, sizeof cipher}, {suffix, sizeof suffix}
    };
    const TC_PIV_SM_protect_request next = {
        {data, sizeof data}, {cipher, sizeof cipher}, parts, 3
    };
    if (TC_PIV_SM_protect(s, &next, &written, (TC_buffer){tag, sizeof tag}, &work) != TC_OK ||
        written != needed || memcmp(cipher, encrypted_command, needed) != 0 ||
        memcmp(tag, next_tag, sizeof tag) != 0)
        return 8;

    const TC_bytes incoming = {encrypted_response, sizeof encrypted_response};
    const TC_bytes fields[] = {{prefix + 16, 3}, incoming, trailer};
    const TC_PIV_SM_unprotect_request response = {
        incoming, {reply_tag, sizeof reply_tag}, fields, 3
    };
    if (TC_PIV_SM_unprotect(s, &response, (TC_buffer){plain, sizeof plain},
                        &written, &work) != TC_OK ||
        written != 12 || memcmp(plain, "PIV response", written) != 0 ||
        TC_PIV_SM_get_state(s) != TC_PIV_SM_READY)
        return 9;
    printf("%.*s\n", (int)written, (const char*)plain);
    return 0;
}

int main(void)
{
    TC_PIV_SM session = {0};
    int result = run(&session);
    TC_PIV_SM_clear(&session);
    return result;
}
```

## Keep the command and response together

The handshake fields borrow session memory. Encode them before the next
state change. After a successful `TC_PIV_SM_protect`, send one command and wait
for its response. If delivery is uncertain, clear the session and establish
a new one. The example clears the session on every return path through main.

For the five-byte command, padding expands the ciphertext to 16 bytes.
The middle entry in `parts` points at the output buffer so the library
can authenticate the bytes it just encrypted. The response uses a shorter
prefix, the three bytes `87 11 01`, and ends with the status object.

Read status and plaintext only when `TC_PIV_SM_unprotect` returns `TC_OK`.
A tag mismatch returns `TC_MISMATCH` and ends the session. With
`TC_ERROR` and state `TC_PIV_SM_PENDING`, correct the buffer or argument
and retry the same response locally.
