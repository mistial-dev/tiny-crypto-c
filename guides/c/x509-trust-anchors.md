<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Inspect a trust anchor list

A trust anchor tells a validator where a certificate path can end. A list
can also carry keys for other purposes. How can you tell which is which?

This example reads a synthetic RFC 5914 list with one `TrustAnchorInfo`.
The record contains a placeholder public key and a one-byte identifier,
`01`. It omits `certPath`, the field that would supply the authority's name
and path controls. You can read the key ID, but the validator has no name
to match against a certificate's issuer.

## Check whether an anchor can end a certificate path

Use the [full build](/c/examples/). Keep both scratch arrays available
until you finish reading the list. Each record points into the original
bytes, so keep those bytes unchanged as long as you use the record.

```c
#include <tiny_crypto/x509_trust_anchor.h>
#include <stdio.h>

int main(void)
{
    const uint8_t list[] = {
        0x30, 21, 0xa2, 19, 0x30, 17, 0x30, 12, 0x30, 5, 6, 3,
        0x2a, 3, 4, 3, 3, 0, 1, 2, 4, 1, 1
    };
    const uint8_t empty[] = {0x30, 0};
    const TC_bytes encoded = {list, sizeof list};
    const TC_bytes invalid = {empty, sizeof empty};
    const TC_TLV_limits limits = {256, 256, 128, 16};
    TC_TLV_frame frames[16];
    TC_bytes oids[4];
    const TC_X509_workspace scratch = {{frames, 16}, oids, 4};
    TC_X509_trust_anchor_reader reader;
    TC_X509_store_anchor anchor;
    if (TC_X509_trust_anchor_list_init(&reader, encoded, &limits, &scratch) != TC_TLV_OK)
        return 1;
    if (TC_X509_trust_anchor_next(&reader, &anchor) != TC_TLV_OK)
        return 2;
    if (!anchor.x509_unusable || anchor.trust.name.length != 0 ||
        anchor.key_id.length != 1 || anchor.key_id.data[0] != 1)
        return 3;
    if (TC_X509_trust_anchor_next(&reader, &anchor) != TC_TLV_END)
        return 4;
    if (TC_X509_trust_anchor_list_init(&reader, invalid, &limits, &scratch) != TC_TLV_INVALID)
        return 5;
    puts("Trust anchor: key ID 01, missing path controls");
    return 0;
}
```

## Decide whether to accept the list

The second read checks that the list ends cleanly. For a longer list,
process records until you get `TC_TLV_END`. Discard the batch if any
record fails. The final check rejects an empty list because a
`TrustAnchorList` must contain at least one entry.

Before you install any anchor, authenticate the source of the list and
confirm that your policy authorizes it. Keep any restrictions on names,
policies and path length with the key.
