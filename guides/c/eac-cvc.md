<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read an EAC card verifiable certificate in C

Extended Access Control (EAC) uses card verifiable certificates to
associate a public key with a holder and a set of permissions. This
example reads the issuer and holder references, then checks the
certificate's structure against a separate issuer key.

## Find the bytes the issuer signed

Start at tag `7F21`, the complete certificate. Its first child, `7F4E`,
contains the body. Keep the tag and length with the body when you verify
the signature. The parser returns all 94 signed bytes in `signed_data`.
The following `5F37` field holds the signature itself.

Use the [full build](/c/api/) and save this as `read-eac.c`.
The example reserves eight frames for nested fields and limits the
reader to 64 elements. The key and signature are deliberately tiny
placeholders. The issuer key repeats the test certificate's key bytes
so both fit on this page. In a real chain, obtain the issuer key from
the trusted issuer.

```c
#include <tiny_crypto/eac_cvc.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t encoded[] = {
        0x7f, 0x21, 0x63, 0x7f, 0x4e, 0x5b, 0x5f, 0x29, 0x01, 0x00,
        0x42, 0x07, 0x44, 0x45, 0x30, 0x30, 0x30, 0x30, 0x31, 0x7f,
        0x49, 0x13, 0x06, 0x0a, 0x04, 0x00, 0x7f, 0x00, 0x07, 0x02,
        0x02, 0x02, 0x01, 0x01, 0x81, 0x02, 0x0c, 0xa1, 0x82, 0x01,
        0x11, 0x5f, 0x20, 0x07, 0x44, 0x45, 0x30, 0x30, 0x30, 0x30,
        0x32, 0x7f, 0x4c, 0x0e, 0x06, 0x09, 0x04, 0x00, 0x7f, 0x00,
        0x07, 0x03, 0x01, 0x02, 0x01, 0x53, 0x01, 0x00, 0x5f, 0x25,
        0x06, 0x02, 0x04, 0x00, 0x02, 0x02, 0x09, 0x5f, 0x24, 0x06,
        0x02, 0x09, 0x00, 0x01, 0x00, 0x01, 0x65, 0x09, 0x73, 0x07,
        0x06, 0x02, 0x2a, 0x03, 0x80, 0x01, 0x2a, 0x5f, 0x37, 0x02,
        0x78, 0x78,
    };
    const uint8_t issuer_key[] = {
        0x7f, 0x49, 0x13, 0x06, 0x0a, 0x04, 0x00, 0x7f, 0x00, 0x07,
        0x02, 0x02, 0x02, 0x01, 0x01, 0x81, 0x02, 0x0c, 0xa1, 0x82,
        0x01, 0x11,
    };
    TC_TLV_limits limits = {256, 256, 64, 8};
    TC_TLV_frame frames[8];
    const TC_EAC_CVC_workspace workspace = {{frames, 8}};
    const TC_bytes input = {encoded, sizeof encoded};
    TC_EAC_CVC cert;
    if (TC_EAC_CVC_read(input, &limits, &workspace, &cert) != TC_TLV_OK)
        return 1;
    if (cert.issuer.length != 7 || memcmp(cert.issuer.data, "DE00001", 7) ||
        cert.holder.length != 7 || memcmp(cert.holder.data, "DE00002", 7) ||
        cert.role != TC_EAC_TERMINAL || cert.signed_data.length != 94 ||
        cert.signature.length != 2 || cert.effective.year != 2024 ||
        cert.effective.month != 2 || cert.effective.day != 29 ||
        cert.expiration.year != 2029 || cert.expiration.month != 1 || cert.expiration.day != 1)
        return 2;

    TC_EAC_CVC_public_key issuer;
    const TC_bytes key = {issuer_key, sizeof issuer_key};
    if (TC_EAC_CVC_public_key_read(key, &limits, &issuer) != TC_TLV_OK ||
        issuer.algorithm != TC_EAC_RSA_V15 ||
        TC_EAC_CVC_check_encoding(&cert, &issuer, NULL) != TC_TLV_OK)
        return 3;

    TC_TLV_reader reader;
    TC_EAC_CVC_extension extension;
    const uint8_t oid[] = {0x2a, 3}, fields[] = {0x80, 1, 0x2a};
    if (TC_EAC_CVC_extensions_init(&reader, cert.extensions, &limits) != TC_TLV_OK ||
        TC_EAC_CVC_extension_next(&reader, &extension) != TC_TLV_OK ||
        extension.oid.length != sizeof oid || memcmp(extension.oid.data, oid, sizeof oid) ||
        extension.fields.length != sizeof fields ||
        memcmp(extension.fields.data, fields, sizeof fields) ||
        TC_EAC_CVC_extension_next(&reader, &extension) != TC_TLV_END)
        return 4;

    const TC_bytes truncated = {encoded, sizeof encoded - 1};
    if (TC_EAC_CVC_read(truncated, &limits, &workspace, &cert) != TC_TLV_INVALID)
        return 5;
    limits.max_elements = 2;
    if (TC_EAC_CVC_extensions_init(&reader, cert.extensions, &limits) != TC_TLV_OK ||
        TC_EAC_CVC_extension_next(&reader, &extension) != TC_TLV_LIMIT)
        return 6;
    puts("EAC: DE00002, 94 signed bytes, 1 extension");
    return 0;
}
```

## Interpret the result

The program prints `EAC: DE00002, 94 signed bytes, 1 extension`.
Each view borrows bytes from its original array. Keep those bytes
unchanged until you finish using the certificate and its key.

The extension consumes three elements, one template, one object
identifier and one tagged field. Reducing the budget to two forces
`TC_TLV_LIMIT`. Truncating the certificate instead produces
`TC_TLV_INVALID` and leaves the previous certificate intact.

The two-byte RSA signature has the same width as the issuer's modulus.
Any two bytes satisfy that length check. For an EC subject without
domain parameters, pass the inherited domain as the third argument to
`TC_EAC_CVC_check_encoding`. It checks the encoded point width against
the prime. Verify the [signature](/c/rsa/), chain, dates and permissions
separately before using the certificate.
