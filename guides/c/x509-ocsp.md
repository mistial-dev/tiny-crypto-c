<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Request certificate status and handle a busy responder

A server that answers Online Certificate Status Protocol (OCSP) requests
can ask you to try again later. This example shows how to distinguish that
reply from a truncated message. Neither tells you whether the certificate
is still valid.

For a smaller build, enable `TINY_CRYPTO_ENABLE_X509_OCSP_REQUEST`
for the writer and `TINY_CRYPTO_ENABLE_X509_OCSP_READ` with DER and TLV
for the reader. The writer takes precomputed hashes.

## Build a request for one certificate

Run this [full build example](/c/examples/) offline. It uses made-up hashes
to request the status of certificate 7. For a real request, use the same
hash algorithm for two inputs.

1. Hash the issuer Name exactly as encoded in the certificate, including
   its DER tag and length.
2. Hash the issuer's public key bits. Skip the BIT STRING tag, length and
   initial byte that counts unused bits.

Keep the certificate serial number's leading zero byte when it makes
the integer positive. This example omits the optional nonce. If you send
one, generate 32 to 128 fresh random bytes and require the same bytes
when verifying the reply.

```c
#include <tiny_crypto/x509_ocsp.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t name[32], key[32], request[96];
    memset(name, 0x11, sizeof name);
    memset(key, 0x22, sizeof key);
    const uint8_t serial = 7;
    const TC_X509_ocsp_cert_id id = {
        TC_HASH_SHA256, {name, sizeof name}, {key, sizeof key}, {&serial, 1}
    };
    size_t length = 0;
    const TC_bytes nonce = {NULL, 0};
    const TC_buffer output = {request, sizeof request};
    if (TC_X509_ocsp_request_write(&id, nonce, output, &length) != TC_TLV_OK)
        return 1;

    const uint8_t reply[] = {0x30, 3, 0x0a, 1, 3};
    const TC_bytes message = {reply, sizeof reply};
    const TC_bytes truncated = {reply, sizeof reply - 1};
    const TC_TLV_limits limits = {256, 256, 128, 16};
    TC_TLV_frame storage[16];
    const TC_TLV_frames frames = {storage, 16};
    size_t work = 10000;
    TC_X509_ocsp_response response;
    if (TC_X509_ocsp_response_read(message, &limits, frames, 1, &work, &response) != TC_TLV_OK ||
        response.code != TC_X509_OCSP_TRY_LATER)
        return 2;
    if (TC_X509_ocsp_response_read(truncated, &limits, frames, 1, &work, &response) != TC_TLV_MORE)
        return 3;
    printf("OCSP: %zu request bytes, try later\n", length);
    return 0;
}
```

## Decide what to do with the reply

The 96-byte request fits this serial number and these hashes. For variable
inputs, call the writer with an empty output first. On `TC_TLV_LIMIT`,
allocate the reported length and call again.

The five-byte reply is complete. The reader succeeds and returns
`TC_X509_OCSP_TRY_LATER`. Schedule a retry within your application's time
limit. The four-byte reply ends before the status byte. The reader needs
more input, so discard the incomplete message if the transport has closed.

A successful OCSP reply carries signed data. Keep its bytes alive while
you check the responder's authority, signature, certificate identifier
and freshness. Use the verified status for the certificate decision.
