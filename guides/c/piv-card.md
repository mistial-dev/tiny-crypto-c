<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Inspect PIV and TWIC card objects in C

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

Use the [full native build](/c/examples/) and save this C99 program
as `metadata.c`. It uses synthetic bytes. The loop checks every entry
in table order and finds the largest minimum capacity. Use that figure
as a starting point for a shared receive buffer. Allow for framing and
check actual response sizes separately.

```sh
cc -std=c99 -I"$prefix/include" metadata.c "$prefix/lib/libtiny-crypto-c.a" -o metadata
./metadata
```

```c
#include <tiny_crypto/piv_catalog.h>
#include <tiny_crypto/piv_card_objects.h>
#include <stdio.h>

static size_t check_catalog(TC_PIV_application_id app, TC_PIV_card_profile profile)
{
    const uint8_t tag[] = {0x5f, 0xc1, 0x02};
    const TC_PIV_object_info *chuid =
        TC_PIV_catalog_find(app, profile, (TC_bytes){tag, sizeof tag});
    if (!chuid || chuid->kind != TC_PIV_KIND_CHUID || chuid->container != 0x3000)
        return 0;

    const size_t count = TC_PIV_catalog_count(app, profile);
    size_t capacity = 0;
    for (size_t i = 0; i < count; ++i) {
        const TC_PIV_object_info *entry = TC_PIV_catalog_at(app, profile, i);
        if (!entry) return 0;
        if (entry->minimum_capacity > capacity) capacity = entry->minimum_capacity;
    }
    return capacity >= chuid->minimum_capacity ? count : 0;
}

int main(void)
{
    const size_t piv = check_catalog(TC_PIV_APPLICATION_PIV, TC_PIV_CARD);
    const size_t legacy = check_catalog(TC_PIV_APPLICATION_TWIC, TC_TWIC_LEGACY_CARD);
    const size_t nexgen = check_catalog(TC_PIV_APPLICATION_TWIC, TC_TWIC_NEXGEN_CARD);
    if (piv != 36 || legacy != 5 || nexgen != 12) return 1;

    const uint8_t tag[] = {0xdf, 0xc0, 0x01};
    const TC_bytes personal = {tag, sizeof tag};
    if (TC_PIV_catalog_find(TC_PIV_APPLICATION_TWIC, TC_TWIC_LEGACY_CARD, personal))
        return 1;
    const TC_PIV_object_info *entry =
        TC_PIV_catalog_find(TC_PIV_APPLICATION_TWIC, TC_TWIC_NEXGEN_CARD, personal);
    if (!entry || entry->requirement != TC_PIV_OPTIONAL) return 1;

    const uint8_t contents[] = {
        0xf0, 0, 0xf1, 0, 0xf2, 0, 0xf3, 0, 0xf4, 0, 0xf5, 1, 0x10,
        0xf6, 0, 0xf7, 0, 0xfa, 0, 0xfb, 0, 0xfc, 0, 0xfd, 0, 0xfe, 0
    };
    const uint8_t encoded[] = {0x53, 8, 0xc1, 1, 2, 0xc2, 1, 0, 0xfe, 0};
    const uint8_t group[] = {0x7f, 0x61, 3, 2, 1, 0};
    TC_PIV_CCC ccc;
    TC_PIV_key_history history;
    TC_PIV_bit_group bits;
    if (TC_PIV_CCC_read((TC_bytes){contents, sizeof contents}, TC_PIV_CONTENTS, &ccc) != TC_TLV_OK ||
        ccc.data_model != 0x10)
        return 1;
    if (TC_PIV_key_history_read((TC_bytes){encoded, sizeof encoded}, TC_PIV_CONTAINER,
                                &history) != TC_TLV_OK ||
        history.on_card != 2 || history.off_card != 0 || history.url.length != 0)
        return 1;
    if (TC_PIV_bit_group_read((TC_bytes){group, sizeof group}, &bits) != TC_TLV_OK ||
        bits.fingers != 0)
        return 1;

    const uint8_t missing_url[] = {0x53, 8, 0xc1, 1, 2, 0xc2, 1, 1, 0xfe, 0};
    TC_PIV_key_history rejected;
    if (TC_PIV_key_history_read((TC_bytes){missing_url, sizeof missing_url}, TC_PIV_CONTAINER,
                                &rejected) != TC_TLV_INVALID)
        return 1;

    printf("%zu PIV, %zu Legacy, %zu NEXGEN, %u on card\n",
           piv, legacy, nexgen, (unsigned)history.on_card);
    return 0;
}
```

Expect `36 PIV, 5 Legacy, 12 NEXGEN, 2 on card`. The final count is
the number of retired key management keys with certificates on the
card. A disabled catalog has zero entries. An unknown tag or an index
past the last entry returns `NULL`. Catalog entries are read-only
and remain valid for the life of the program.

### Decide where each object starts

- The **Card Capability Container** here starts at `F0`. Pass
  `TC_PIV_CONTENTS` because the example has already removed the
  outer `53` and length. The value of `F5` is the data model byte.
  An empty version field yields `-1`, distinct from an encoded zero.
- **Key History** begins with `53 08`, so use `TC_PIV_CONTAINER`.
  The counts in `C1` and `C2` describe certificates on and off the
  card respectively. Changing `C2` to one makes an `F3` URL mandatory.
  The last test leaves out that URL and expects `TC_TLV_INVALID`.
- The **Biometric Information Template group** has its own `7F61`
  tag. Here `02 01 00` gives a count of zero. For a nonempty group,
  `bits.templates[0]` holds the first `7F60` value. Check the Discovery
  Object for on-card comparison support before using the templates.

Pass a pointer to a separate output structure for each reader. Check
the return value before using the fields. Keep the original input
unchanged while using the borrowed spans. Authenticate card data
with the [Security Object](/c/validation/) before relying on it.
