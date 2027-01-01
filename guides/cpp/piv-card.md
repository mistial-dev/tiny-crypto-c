<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Inspect PIV and TWIC card objects in C++

## Choose a catalog and inspect card metadata

A card application identifies an object by its tag. The Security Object
uses a container ID to tell you which object a digest covers. For example,
look up the tag `5F C1 02` in the PIV, TWIC Legacy or TWIC NEXGEN catalog.
In each case the Cardholder Unique Identifier (CHUID) has container ID
`3000` in hexadecimal. The required capacity depends on the profile.

A catalog describes what an application can hold. It works offline.
To learn what a particular card holds, read that card's responses.
For example, the NEXGEN catalog lists `DF C0 01` as optional personal
information. Its absence on a NEXGEN card is permitted. The Legacy
catalog has no entry for that tag.

### Check all three profiles

Use the [full native build](/cpp/examples/) and save this C++11 program
as `metadata.cpp`. It uses synthetic bytes. The loop checks every entry
in table order and finds the largest minimum capacity. Use that figure
as a starting point for a shared receive buffer. Allow for framing and
check actual response sizes separately.

```sh
c++ -std=c++11 -I"$prefix/include" metadata.cpp "$prefix/lib/libtiny-crypto-c.a" -o metadata
./metadata
```

```cpp
#include <tiny_crypto/piv_catalog.hpp>
#include <tiny_crypto/piv_objects.hpp>
#include <cstdio>

namespace tc = tiny_crypto;

static size_t check_catalog(tc::piv_application_id app, TC_PIV_card_profile profile)
{
    constexpr uint8_t tag[] = {0x5f, 0xc1, 0x02};
    tc::piv_object_info chuid{};
    if (tc::piv_catalog_lookup(app, profile, {tag, sizeof tag}, chuid) != TC_RESULT_OK ||
        chuid.kind != TC_PIV_KIND_CHUID || chuid.container != 0x3000)
        return 0;

    const size_t count = tc::piv_catalog_count(app, profile);
    size_t capacity = 0;
    for (size_t i = 0; i < count; ++i) {
        tc::piv_object_info entry{};
        if (tc::piv_catalog_get(app, profile, i, entry) != TC_RESULT_OK) return 0;
        if (entry.minimum_capacity > capacity) capacity = entry.minimum_capacity;
    }
    return capacity >= chuid.minimum_capacity ? count : 0;
}

int main()
{
    const size_t piv = check_catalog(TC_PIV_APPLICATION_PIV, TC_PIV_CARD);
    const size_t legacy = check_catalog(TC_PIV_APPLICATION_TWIC, TC_TWIC_LEGACY_CARD);
    const size_t nexgen = check_catalog(TC_PIV_APPLICATION_TWIC, TC_TWIC_NEXGEN_CARD);
    if (piv != 36 || legacy != 5 || nexgen != 12) return 1;

    const uint8_t tag[] = {0xdf, 0xc0, 0x01};
    const tc::bytes personal = {tag, sizeof tag};
    tc::piv_object_info entry{};
    if (tc::piv_catalog_lookup(TC_PIV_APPLICATION_TWIC, TC_TWIC_LEGACY_CARD, personal,
                               entry) != TC_RESULT_END)
        return 1;
    if (tc::piv_catalog_lookup(TC_PIV_APPLICATION_TWIC, TC_TWIC_NEXGEN_CARD, personal,
                               entry) != TC_RESULT_OK ||
        entry.requirement != TC_PIV_OPTIONAL)
        return 1;

    const uint8_t contents[] = {
        0xf0, 0, 0xf1, 0, 0xf2, 0, 0xf3, 0, 0xf4, 0, 0xf5, 1, 0x10,
        0xf6, 0, 0xf7, 0, 0xfa, 0, 0xfb, 0, 0xfc, 0, 0xfd, 0, 0xfe, 0
    };
    const uint8_t encoded[] = {0x53, 8, 0xc1, 1, 2, 0xc2, 1, 0, 0xfe, 0};
    const uint8_t group[] = {0x7f, 0x61, 3, 2, 1, 0};
    TC_PIV_CCC ccc{};
    TC_PIV_key_history history{};
    TC_PIV_bit_group bits{};
    if (tc::piv::read_ccc({contents, sizeof contents}, TC_PIV_CONTENTS, ccc) != TC_RESULT_OK ||
        ccc.data_model != 0x10)
        return 1;
    if (tc::piv::read_key_history({encoded, sizeof encoded}, TC_PIV_CONTAINER,
                                 history) != TC_RESULT_OK ||
        history.on_card != 2 || history.off_card != 0 || history.url.length != 0)
        return 1;
    if (tc::piv::read_bit_group({group, sizeof group}, bits) != TC_RESULT_OK ||
        bits.fingers != 0)
        return 1;

    const uint8_t missing_url[] = {0x53, 8, 0xc1, 1, 2, 0xc2, 1, 1, 0xfe, 0};
    TC_PIV_key_history rejected{};
    if (tc::piv::read_key_history({missing_url, sizeof missing_url}, TC_PIV_CONTAINER,
                                 rejected) != TC_RESULT_INVALID)
        return 1;

    std::printf("%zu PIV, %zu Legacy, %zu NEXGEN, %u on card\n",
                piv, legacy, nexgen, static_cast<unsigned>(history.on_card));
    return 0;
}
```

Expect `36 PIV, 5 Legacy, 12 NEXGEN, 2 on card`. The final count is
the number of retired key management keys with certificates on the
card.

`tc::piv_catalog_get` and `tc::piv_catalog_lookup` copy an entry into your
`tc::piv_object_info` and return a status. The copy stays valid for as long
as your variable does. `TC_RESULT_END` reports a tag the catalog lacks or
an index past the last entry. `TC_RESULT_UNSUPPORTED` reports an
application and profile pair without a catalog, whose count is zero.

### Decide where each object starts

- The **Card Capability Container** here starts at `F0`. Pass
  `TC_PIV_CONTENTS` because the example has already removed the
  outer `53` and length. The value of `F5` is the data model byte.
  An empty version field yields `-1`, distinct from an encoded zero.
- **Key History** begins with `53 08`, so use `TC_PIV_CONTAINER`.
  The counts in `C1` and `C2` describe certificates on and off the
  card respectively. Changing `C2` to one makes an `F3` URL mandatory.
  The last test leaves out that URL and expects `TC_RESULT_INVALID`.
- The **Biometric Information Template group** has its own `7F61`
  tag. Here `02 01 00` gives a count of zero. For a nonempty group,
  `bits.templates[0]` holds the first `7F60` value. Check the Discovery
  Object for on-card comparison support before using the templates.

The C++ readers fill the final argument by reference. Check
the return value before using the fields. Keep the original input
unchanged while using the borrowed spans. Authenticate card data
with the [Security Object](/cpp/validation/) before relying on it.

## Read the identifier and expiration

This synthetic Cardholder Unique Identifier (CHUID) has a 25-byte
Federal Agency Smart Credential Number (FASC-N) in tag `30`, a 16-byte
card UUID in `34` and the expiration date in `35`. Its signature field
contains a single placeholder byte. The example shows why successfully
reading a date and authenticating it are separate steps.

```cpp
#include <tiny_crypto/piv_objects.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    const uint8_t encoded[] = {
        0x53, 0x3c, 0x30, 0x19, 0xd0, 0x42, 0x18, 0x58, 0x21, 0x42,
        0x2c, 0x10, 0x87, 0x39, 0xcd, 0x89, 0x6a, 0xd8, 0x21, 0x08,
        0x42, 0x10, 0x84, 0x2d, 0xe0, 0x42, 0x11, 0x4f, 0xeb, 0x34,
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x35, 0x08, 0x32,
        0x30, 0x33, 0x36, 0x30, 0x32, 0x32, 0x39, 0x3e, 0x01, 0x78,
        0xfe, 0x00,
    };
    TC_PIV_CHUID value;
    if (tiny_crypto::piv::read_chuid({encoded, sizeof encoded}, TC_PIV_CHUID_CONTAINER,
                          TC_CHUID_PROFILE_PIV, value) != TC_TLV_OK)
        return 1;
    if (value.fascn.length != 25 || value.card_uuid.length != 16 ||
        value.signature.length != 1 || value.expiration.length != 8 ||
        std::memcmp(value.expiration.data, "20360229", 8))
        return 2;
    std::fwrite(value.expiration.data, 1, value.expiration.length, stdout);
    std::putchar('\n');
    return 0;
}
```

Expect `20360229`, February 29, 2036. Keep the original bytes intact
for [signature verification](/cpp/credential-validation/).

## Identify the application

The Discovery Object has its own tag, `7E`. Give the reader the entire
object. Inside it, tag `4F` holds the application identifier (AID).
Tag `5F2F` supplies the usage policy and preference. This example checks
the two AIDs against known test values and rejects a truncated object.

The TWIC profile can read either application's Discovery Object on a TWIC
card. Check the AID against the application you selected. Authenticate
the policy before relying on it. These samples only decode the bytes.

```cpp
#include <tiny_crypto/piv_objects.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    const uint8_t piv[] = {
        0x7e, 18, 0x4f, 11, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0x5f, 0x2f, 2, 0x60, 0x20
    };
    const uint8_t twic[] = {
        0x7e, 18, 0x4f, 11, 0xa0, 0, 0, 3, 0x67, 0x20, 0, 0, 1, 1, 3, 0x5f, 0x2f, 2, 0, 0
    };
    TC_PIV_discovery value;
    if (tiny_crypto::piv::read_discovery({piv, sizeof piv}, TC_PIV_DISCOVERY_PIV, value)
            != TC_TLV_OK ||
        value.aid.length != 11 || std::memcmp(value.aid.data, piv + 4, 11) ||
        tiny_crypto::piv::pin_reference(value) != 0)
        return 1;
    if (tiny_crypto::piv::read_discovery({piv, sizeof piv - 1}, TC_PIV_DISCOVERY_PIV, value)
            != TC_TLV_MORE)
        return 2;
    if (tiny_crypto::piv::read_discovery({twic, sizeof twic}, TC_PIV_DISCOVERY_TWIC, value)
            != TC_TLV_OK ||
        value.aid.length != 11 || std::memcmp(value.aid.data, twic + 4, 11))
        return 3;
    std::puts("Discovery: 2 application identifiers");
    return 0;
}
```

## Check the last day on a card

The same date appears three ways. In the PIV Printed Information object,
`2026SEP10` starts with the year. The decrypted TWIC record starts with
the day, `10SEP2026`. The Cardholder Unique Identifier (CHUID) uses
eight digits, `20260910`.

Use the object's source to select the profile. The first sample includes
its `53` wrapper. The second starts directly at the name field. The
reader borrows the text fields from those arrays, so keep the input
alive and unchanged while you inspect them.

```cpp
#include <tiny_crypto/piv_objects.hpp>
#include <cstdio>

static bool check_dates(const TC_PIV_printed& record)
{
    const uint8_t date[] = "20260910";
    const uint8_t mismatch[] = "20260911";
    const TC_X509_time last = {2026, 9, 10, 23, 59, 59};
    const TC_X509_time midnight = {2026, 9, 11, 0, 0, 0};
    int valid;
    return record.expiration.year == 2026 && record.expiration.month == 9 &&
           record.expiration.day == 10 &&
           tiny_crypto::piv::check_printed_expiration(record, {date, 8}, last, valid)
               == TC_TLV_OK && valid &&
           tiny_crypto::piv::check_printed_expiration(record, {date, 8}, midnight, valid)
               == TC_TLV_OK && !valid &&
           tiny_crypto::piv::check_printed_expiration(record, {mismatch, 8}, last, valid)
               == TC_TLV_OK && !valid;
}

int main()
{
    const uint8_t piv[] = {
        0x53, 41, 1, 4, 'T','E','S','T', 2, 0,
        4, 9, '2','0','2','6','S','E','P','1','0',
        5, 1, '1', 6, 15, '1','2','3','4','5','6','7','8','9','0','1','2','3','4','5',
        0xfe, 0
    };
    const uint8_t twic[] = {
        1, 4, 'T','E','S','T', 2, 0,
        4, 9, '1','0','S','E','P','2','0','2','6',
        5, 8, '1','2','3','4','5','6','7','8',
        6, 8, '7','0','9','9','1','2','3','4', 7, 0, 8, 0
    };
    TC_PIV_printed record;
    if (tiny_crypto::piv::read_printed({piv, sizeof piv}, TC_PIV_PRINTED_CONTAINER,
                            TC_PIV_PRINTED_PROFILE_PIV, record) != TC_TLV_OK ||
        !check_dates(record))
        return 1;
    if (tiny_crypto::piv::read_printed({twic, sizeof twic}, TC_PIV_PRINTED_CONTENTS,
                            TC_PIV_PRINTED_PROFILE_TWIC, record) != TC_TLV_OK ||
        !check_dates(record))
        return 2;
    if (tiny_crypto::piv::read_printed({twic, sizeof twic}, TC_PIV_PRINTED_CONTENTS,
                            TC_PIV_PRINTED_PROFILE_PIV, record) != TC_TLV_INVALID)
        return 3;
    std::puts("Printed: 2026-09-10, valid through 23:59:59 UTC");
    return 0;
}
```

Check the return status before reading `valid`. A well-formed date
mismatch and an expired date both return success with `valid` set to
zero. A malformed date returns an error. For real credentials,
[authenticate the card data](/cpp/credential-validation/) before using either date.

## Choose a reader for a biometric record

A card can wrap a record in a Common Biometric Exchange Formats Framework
(CBEFF) header. Start with the **value** of the `BC` field. The first
88 bytes describe the record. The record follows the header, then comes
the signature. Keep the header and record together for signature verification.

The sample below uses invented data. The header describes a fingerprint
template containing two views. Its two signature bytes are placeholders.
The two separate facial records contain only JPEG markers in their image
fields. You can use these fixtures to learn the layout without handling
anyone's biometric data.

```cpp
#include <tiny_crypto/piv_objects.hpp>
#include <cstdio>
#include <cstring>

namespace piv_objects = tiny_crypto::piv;

int main()
{
    const uint8_t bc[] = {
        0x03, 0x0d, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x02, 0x00, 0x1b,
        0x02, 0x01, 0x14, 0x18, 0x02, 0x1d, 0x0c, 0x1e, 0x00, 0x5a,
        0x14, 0x18, 0x02, 0x1d, 0x0c, 0x1e, 0x00, 0x5a, 0x14, 0x18,
        0x02, 0x1d, 0x0c, 0x1e, 0x00, 0x5a, 0x00, 0x00, 0x08, 0x80,
        0xfe, 0x54, 0x45, 0x53, 0x54, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46, 0x4d,
        0x52, 0x00, 0x20, 0x32, 0x30, 0x00, 0x00, 0x2c, 0x00, 0x01,
        0x00, 0x02, 0x80, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0xc5,
        0x00, 0xc5, 0x02, 0x00, 0x02, 0x00, 0x64, 0x01, 0x40, 0x0a,
        0x00, 0x14, 0x5a, 0x50, 0x00, 0x00, 0x07, 0x02, 0x64, 0x00,
        0x00, 0x00, 0x78, 0x78,
    };
    const tiny_crypto::bytes input = {bc, sizeof bc};
    TC_PIV_CBEFF block;
    TC_PIV_CBEFF_metadata header;
    if (piv_objects::read_cbeff(input, block) != TC_TLV_OK ||
        block.signed_content.length != 132 || block.signature.length != 2 ||
        piv_objects::read_cbeff_metadata(input, header) != TC_TLV_OK ||
        header.creator.length != 4 || std::memcmp(header.creator.data, "TEST", 4) ||
        header.quality != -2 || header.encrypted ||
        piv_objects::identify_cbeff_format(header) != TC_PIV_CBEFF_FINGERPRINT_TEMPLATE)
        return 1;

    TC_PIV_fingerprint_record fingers;
    if (piv_objects::read_fingerprint(block.record, fingers) != TC_TLV_OK ||
        fingers.view_count != 2 || fingers.width != 256 || fingers.height != 256)
        return 2;
    const tiny_crypto::bytes truncated = {bc, sizeof bc - 1};
    if (piv_objects::read_cbeff(truncated, block) != TC_TLV_INVALID)
        return 3;

    const uint8_t frontal[] = {
        0x46, 0x41, 0x43, 0x00, 0x30, 0x31, 0x30, 0x00, 0x00, 0x00,
        0x00, 0x32, 0x00, 0x01, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0xa5, 0x02, 0x58,
        0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0xff, 0xd8, 0xff, 0xd9,
    };
    const uint8_t basic[] = {
        0x46, 0x41, 0x43, 0x00, 0x30, 0x31, 0x30, 0x00, 0x00, 0x00,
        0x00, 0x32, 0x00, 0x01, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x12, 0x02, 0x58,
        0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0xff, 0xd8, 0xff, 0xd9,
    };
    const tiny_crypto::bytes piv = {frontal, sizeof frontal}, twic = {basic, sizeof basic};
    TC_PIV_face_record face;
    TC_PIV_face_image first, second;
    if (piv_objects::read_face(piv, TC_PIV_FACE_PROFILE_PIV, face) != TC_TLV_OK ||
        face.image_count != 1 || piv_objects::read_face_image(face, 0, first) != TC_TLV_OK ||
        first.width != 421)
        return 4;
    if (piv_objects::read_face(twic, TC_PIV_FACE_PROFILE_TWIC, face) != TC_TLV_OK ||
        face.image_count != 1 || piv_objects::read_face_image(face, 0, second) != TC_TLV_OK ||
        second.width != 274)
        return 5;
    if (piv_objects::read_face(twic, TC_PIV_FACE_PROFILE_PIV, face) != TC_TLV_INVALID)
        return 6;
    std::printf("Biometric records: %u views, widths %u and %u\n",
           static_cast<unsigned>(fingers.view_count), static_cast<unsigned>(first.width), static_cast<unsigned>(second.width));
    return 0;
}
```

Expect `Biometric records: 2 views, widths 421 and 274`. PIV requires
a Full Frontal image at least 421 pixels wide. The TWIC profile accepts
a Basic record. Select the profile from the source of the record.
The last call deliberately applies PIV rules to the TWIC fixture.

Read image zero while the record bytes are still available. Each lookup
scans the earlier image blocks. The returned image points into the input.
Keep biometric data out of logs. Parsing checks the layout. Authenticate
the signed bytes separately before relying on the fields.

## Recognize a certificate policy and a card identifier

An object identifier (OID) labels a field or a policy. Choose the profile
your application expects before looking up an identifier. For example,
the CIV profile recognizes the CertiPath content-signing policy. A reader
configured for federal PIV returns `TC_PIV_OID_UNKNOWN` for those same bytes.

Try the following as a separate program with the [full build](/cpp/examples/).
The policy accessor returns a read-only view with static lifetime.
The second identifier comes from a [DER field](/cpp/der/). Its first
byte, `06`, marks an OID. The next byte, `08`, gives its length.
The DER reader returns a view of just the eight bytes that follow.

```cpp
#include <tiny_crypto/der.hpp>
#include <tiny_crypto/piv_card.hpp>
#include <stdio.h>

namespace tc = tiny_crypto;

int main()
{
    const tc::bytes policy = tc::piv::civ_content_signing_policy();
    if (tc::piv::identify_oid(policy, TC_PIV_OIDS_CIV) != TC_PIV_OID_POLICY_CONTENT_SIGNING ||
        tc::piv::identify_oid(policy, TC_PIV_OIDS_ONLY) != TC_PIV_OID_UNKNOWN)
        return 1;

    const uint8_t encoded[] = {6, 8, 0x60, 0x86, 0x48, 1, 0x65, 3, 6, 6};
    const tc::bytes wrapped = {encoded, sizeof encoded};
    tc::bytes contents;
    if (tc::der::read_oid(wrapped, contents) != TC_TLV_OK ||
        tc::piv::identify_oid(contents, TC_PIV_OIDS_ONLY) != TC_PIV_OID_FASCN ||
        tc::piv::identify_oid(wrapped, TC_PIV_OIDS_ONLY) != TC_PIV_OID_UNKNOWN)
        return 1;
    puts("OID: CIV content signing, PIV FASC-N, wrapped input unknown");
    return 0;
}
```

Expect `OID: CIV content signing, PIV FASC-N, wrapped input unknown`.
The second identifier labels a Federal Agency Smart Credential Number
(FASC-N). The number itself lives in the associated field. Passing the
whole DER field to the classifier gives an unknown role because the tag
and length fall outside the identifier.

Keep the original signed bytes. Recognizing a policy tells you what the
issuer claims. [Check the signature and certificate path](/cpp/cms/)
before relying on that claim.

## Read a plain certificate and unpack a compressed one

A card can store a certificate inside a tag `53` container. Tag `70` holds
the bytes. Tag `71` tells you how to interpret them. A value of `00` means
plain bytes and `01` means GZIP. Choose the container profile from the
object you requested. A PIV slot requires the final empty `FE` field.
TWIC allows the field to be absent.

This [full build](/cpp/examples/) exercise uses a five-byte DER sequence,
`30 03 02 01 05`, in place of an X.509 certificate. Read it directly from
the slot, then recover it from the 25 compressed bytes in the TWIC object.
The slot also carries a legacy identifier, the MSCUID, in tag `72`.
It lies outside the signed certificate.

```cpp
#include <tiny_crypto/piv_objects.hpp>
#include <stdio.h>
#include <string.h>

namespace tc = tiny_crypto;

int main()
{
    static const uint8_t slot[] = {
        0x53, 15, 0x70, 5, 0x30, 3, 2, 1, 5, 0x71, 1, 0, 0x72, 1, 0x42, 0xfe, 0
    };
    static const uint8_t twic[] = {
        0x53, 30, 0x70, 25, 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 0xff, 0x33, 0x60,
        0x66, 0x62, 0x64, 5, 0, 0xd5, 0xf1, 0x43, 0x1f, 5, 0, 0, 0, 0x71, 1, 1
    };
    const tc::bytes plain = {slot, sizeof slot};
    const tc::bytes zipped = {twic, sizeof twic};
    const size_t limit = TC_PIV_CERTIFICATE_RECOMMENDED_BYTES;
    TC_PIV_certificate original, decoded;
    if (tc::piv::read_certificate(plain, TC_PIV_CERTIFICATE_SLOT, limit,
                                original) != TC_TLV_OK ||
        original.compression != TC_PIV_CERTIFICATE_PLAIN ||
        original.mscuid.length != 1 || original.mscuid.data[0] != 0x42)
        return 1;

    TC_GZIP_workspace gzip;
    size_t work = 100000;
    uint8_t der[5];
    const tc::buffer short_output = {der, sizeof der - 1};
    if (tc::piv::decode_certificate(zipped, TC_PIV_CERTIFICATE_TWIC, limit,
                                  gzip, work, short_output, decoded) != TC_TLV_LIMIT)
        return 1;

    work = 100000;
    const tc::buffer output = {der, sizeof der};
    if (tc::piv::decode_certificate(zipped, TC_PIV_CERTIFICATE_TWIC, limit,
                                  gzip, work, output, decoded) != TC_TLV_OK ||
        decoded.compression != TC_PIV_CERTIFICATE_GZIP ||
        decoded.certificate.data != der || decoded.certificate.length != sizeof der ||
        original.certificate.length != sizeof der ||
        memcmp(original.certificate.data, der, sizeof der) != 0)
        return 1;
    puts("Certificate: slot and TWIC agree, 5 DER bytes");
    return 0;
}
```

Expect `Certificate: slot and TWIC agree, 5 DER bytes`. The first decode
hits the four-byte destination limit. The second attempt gets its own
work budget so that you can compare the two buffer sizes independently.

For real inputs, set three limits. The recommended 1,856 bytes apply to
the stored value in tag `70`. The size of `der` bounds the decompressed
result. The work budget bounds the cost of decompression.

The reader borrows the slot bytes. The decoder borrows plain bytes too,
but a compressed certificate uses your output buffer. Keep both buffers
stable while using the views. Decoding checks for one complete DER
sequence. [Parse and validate the certificate](/cpp/x509/) before
using its public key.
