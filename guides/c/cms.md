<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check the content of a CMS message in C

A Cryptographic Message Syntax (CMS) `SignedData` message can carry both
a document and a signer's description of it. In this example the document
is just three bytes, `abc`. The signer's attributes say what kind of data
to expect and give its SHA-256 digest. Change the last byte to `d` and
the comparison should fail.

The example uses a synthetic message with a one-byte placeholder signature.
A digest match tells you the document agrees with the attributes. Someone
could replace both. Verify the signature and establish trust in the signer
before accepting the document.

## Read the signer and check the attached content

The 176-byte sample contains the entire `ContentInfo` wrapper. This example
requires one signer, attached content of type `id-data` and SHA-256. The
expected type comes from those requirements. Its nine bytes encode the
identifier `1.2.840.113549.1.7.1` without the tag and length.

Save this as `content.c` and use the [full C build](/c/examples/).
The zero-initialized policy selects DER for the envelope and signed
attributes. The sample also rejects attributes outside the CMS set.

```c
#include <tiny_crypto/cms.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    static const uint8_t encoded[] = {
        0x30, 0x81, 0xad, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x07, 0x02, 0xa0, 0x81, 0x9f, 0x30, 0x81, 0x9c, 0x02, 0x01, 0x03, 0x31,
        0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x02, 0x01, 0x30, 0x12, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x07, 0x01, 0xa0, 0x05, 0x04, 0x03, 0x61, 0x62, 0x63, 0x31, 0x74,
        0x30, 0x72, 0x02, 0x01, 0x03, 0x80, 0x01, 0x41, 0x30, 0x0b, 0x06, 0x09,
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0xa0, 0x4b, 0x30,
        0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03,
        0x31, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
        0x01, 0x30, 0x2f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x09, 0x04, 0x31, 0x22, 0x04, 0x20, 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01,
        0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03,
        0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x01, 0x78,
    };
    static const uint8_t expected[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1};
    static const uint8_t changed[] = {4, 3, 'a', 'b', 'd'};
    const TC_bytes type = {expected, sizeof expected};
    const TC_TLV_limits limits = {512, 512, 64, 16};
    TC_TLV_frame storage[16];
    TC_TLV_frames frames = {storage, 16};
    size_t work = 100000;
    TC_CMS_verification_policy policy = {0};
    policy.other_attributes = TC_CMS_OTHER_ATTRIBUTES_REJECT;

    TC_CMS_signed_data message;
    const TC_bytes input = {encoded, sizeof encoded};
    if (TC_CMS_signed_data_read(input, &policy, &limits, frames, &work, &message) != TC_TLV_OK ||
        !message.has_content || message.content_type.length != type.length ||
        memcmp(message.content_type.data, type.data, type.length))
        return 1;

    TC_TLV_reader cursor;
    TC_CMS_signer_info member, signer, extra;
    if (TC_CMS_signers_init(message.signers, &policy, &limits, frames, &work, &cursor) != TC_TLV_OK ||
        TC_CMS_signer_next(&cursor, frames, &work, &member) != TC_TLV_OK ||
        TC_CMS_signer_next(&cursor, frames, &work, &extra) != TC_TLV_END)
        return 1;
    if (TC_CMS_signer_info_read(member.encoded, &policy, &limits, frames, &work, &signer) != TC_TLV_OK)
        return 1;

    TC_hash_algorithm algorithm;
    TC_CMS_signed_attributes attributes;
    if (TC_CMS_digest_algorithms_check(&message, &signer.digest_algorithm, &limits,
                                       frames, &work, &algorithm) != TC_TLV_OK ||
        algorithm != TC_HASH_SHA256 || !signer.signed_attributes.length ||
        TC_CMS_signed_attributes_read(signer.signed_attributes, &policy, &limits,
                                      frames, &work, &attributes) != TC_TLV_OK)
        return 1;

    uint8_t hash[32];
    const TC_bytes samples[] = {message.content, {changed, sizeof changed}};
    for (size_t i = 0; i < 2; ++i) {
        int matched;
        if (TC_CMS_content_digest(samples[i], algorithm, &limits, frames, &work,
                                  (TC_buffer){hash, sizeof hash}) != TC_TLV_OK ||
            TC_CMS_content_digest_check(&attributes, type, algorithm,
                                        (TC_bytes){hash, sizeof hash}, &work, &matched) != TC_TLV_OK ||
            matched != (i == 0))
            return 1;
    }
    puts("CMS: 1 signer, SHA-256 matches abc, changed content rejected");
    return 0;
}
```

Expect `CMS: 1 signer, SHA-256 matches abc, changed content rejected`.

## Follow the bytes through the checks

Each view borrows the original bytes. Keep the message unchanged until
you finish with the signer and attributes. The parser reuses 16 frames
for nesting and charges each step against the same work counter.

The first `TC_CMS_signer_next` must return `TC_TLV_OK` and the second
must return `TC_TLV_END`. An error on the second read would leave the
signer count unknown. `TC_CMS_signer_info_read` demonstrates how to
parse a standalone signer. When the cursor has already parsed the
member, you can use `member` directly.

The message lists its digest algorithms in a set. The signer also names
a digest algorithm. Check that the signer's choice appears in the set,
then require SHA-256 for this example. The membership check alone would
allow a different listed algorithm.

The attached value is `04 03 61 62 63`. The first byte identifies an
OCTET STRING and the second gives its length. Pass all five bytes to the
CMS digest helper. It hashes just `61 62 63`. The second pass supplies
`04 03 61 62 64` while keeping the original attributes. That comparison
must finish successfully and report a mismatch.

When signed attributes are present, the signature covers their encoded
set. The digest you just calculated covers the document. Keep the
original attribute bytes for the signature check. Re-encoding the
attributes could change what the verifier sees.

A detached message omits the OCTET STRING. An attached empty document
contains `04 00`. For detached input, obtain the original document from
its external source. See [signature and trust checks](/c/validation/).
