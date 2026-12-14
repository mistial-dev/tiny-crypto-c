<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Inspect a certificate revocation list

A certificate authority publishes a certificate revocation list (CRL)
to identify certificates it revoked. This sample contains two numbers
that answer different questions. Serial **1** identifies a certificate
in the list. CRL number **7** identifies this edition of the list.
Compare editions only for the same issuer and scope.

## Check the dates and read the list number

Run this program with the [full build](/cpp/examples/). The synthetic
list has a placeholder signature. Use it to learn which fields the
reader returns. The first call checks the list structure and reads the
update dates. The next call decodes the extensions, including the list
number and the identifier of the issuer's signing key.

```cpp
#include <tiny_crypto/x509_crl.hpp>
#include <stdio.h>

namespace x509 = tiny_crypto::x509;

int main()
{
    static const uint8_t encoded[] = {
        0x30, 0x75, 0x30, 0x69, 0x02, 0x01, 0x01, 0x30, 0x04, 0x06, 0x02, 0x2a,
        0x03, 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x01, 0x41, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x32,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x30,
        0x12, 0x02, 0x01, 0x01, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0xa0, 0x1c, 0x30, 0x1a, 0x30,
        0x0a, 0x06, 0x03, 0x55, 0x1d, 0x14, 0x04, 0x03, 0x02, 0x01, 0x07, 0x30,
        0x0c, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x05, 0x30, 0x03, 0x80, 0x01,
        0x42, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x03, 0x02, 0x00, 0x07,
    };
    const tiny_crypto::bytes input = {encoded, sizeof encoded};
    const TC_TLV_limits limits = {256, 256, 128, 16};
    TC_TLV_frame frames[16];
    tiny_crypto::bytes oids[8];
    const x509::workspace scratch = {{frames, 16}, oids, 8};
    size_t work = 10000;
    x509::crl list;
    if (x509::read_crl(input, limits, scratch.frames, work, list) != TC_TLV_OK ||
        list.version != 2 || !list.has_next_update ||
        list.this_update.month != 1 || list.next_update.month != 2)
        return 1;

    x509::crl_extensions fields;
    if (x509::read_crl_extensions(list.extensions, limits, scratch, work, fields)
            != TC_TLV_OK || fields.unknown_critical_oid.length != 0 ||
        fields.number.length != 1 || fields.number.data[0] != 7 ||
        fields.authority.key_identifier.length != 1 ||
        fields.authority.key_identifier.data[0] != 0x42)
        return 1;

    const tiny_crypto::bytes truncated = {encoded, sizeof encoded - 1};
    if (x509::read_crl(truncated, limits, scratch.frames, work, list) != TC_TLV_MORE)
        return 1;
    puts("CRL: version 2, list 7, key ID 42");
    return 0;
}
```

Expect `CRL: version 2, list 7, key ID 42`. The last call removes the
final signature byte. The reader reports `TC_TLV_MORE` for the truncated list even though
both update dates and the entire extension sequence are still present.

The views borrow the original bytes. Keep those bytes stable while
using the views. The readers share the work counter and reuse the same
frame storage. The extensions reader also needs one OID slot per extension.

For an actual revocation decision, verify the signature, check that
the issuer can sign lists for this certificate, and check the time and
scope. A matching key identifier helps select a candidate signer.
Stop if your reader cannot process a critical extension. See [certificate validation](/cpp/credential-validation/).
