<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Replace a TWIC canceled card list in C

A reader starts a lookup while an update arrives. The original Canceled
Card List (CCL) contains two identifiers. Its replacement contains only the
second one. The reader must repeat its lookup against the new publication
before it can use the result.

In this offline example, the first identifier consists of 25 bytes equal to
`0x11`, the second of 25 bytes equal to `0x22`. The CSV represents each
binary FASC-N identifier with 50 hexadecimal digits. The date on each row
tells you when that identifier was listed. The publication time comes from
separate, trusted metadata.

## Import two rows and replace the list

Use the full build or set `TINY_CRYPTO_ENABLE_TWIC_CCL=ON` with
`TINY_CRYPTO_TWIC_CCL_OPERATIONS=all-enabled`. This C99 example uses
synthetic data and timestamps in Unix seconds.

For a one-time lookup, `TC_TWIC_CCL_contains` checks the entire file,
including rows after the first match. Try lowering its record limit to one.
The call returns `TC_RESULT_LIMIT` and leaves `listed` unchanged.
For repeated lookups, stream the rows into staging storage. The split
after byte 61 falls between the carriage return and the line feed.

```c
#include <tiny_crypto/twic_ccl.h>
#include <stdio.h>
#include <string.h>

static const uint8_t csv[] =
    "11111111111111111111111111111111111111111111111111,29Feb2024\r\n"
    "22222222222222222222222222222222222222222222222222,01Mar2024\n";

typedef struct {
    uint8_t keys[2 * TC_TWIC_CCL_FASCN_BYTES];
    size_t count;
} Batch;

static TC_status collect(void *context, const TC_TWIC_CCL_record *row)
{
    Batch *batch = context;
    if (batch->count == 2) return TC_ERROR;
    memcpy(batch->keys + batch->count * 25, row->fascn, 25);
    ++batch->count;
    return TC_OK;
}

static TC_status fetch(void *context, size_t position, TC_bytes *out)
{
    const Batch *batch = context;
    if (position >= batch->count) return TC_ERROR;
    out->data = batch->keys + position * 25;
    out->length = 25;
    return TC_OK;
}

int main(void)
{
    const TC_bytes list = {csv, sizeof csv - 1};
    const TC_bytes line = {csv, TC_TWIC_CCL_RECORD_BYTES};
    TC_TWIC_CCL_record row;
    if (TC_TWIC_CCL_read(line, &row) != TC_OK ||
        row.year != 2024 || row.month != 2 || row.day != 29)
        return 1;
    const TC_bytes first = {row.fascn, sizeof row.fascn};
    int listed = 7;
    if (TC_TWIC_CCL_contains(list, first, 2, &listed) != TC_OK || listed != 1)
        return 2;

    Batch batch = {0};
    TC_TWIC_CCL_stream stream;
    const TC_bytes head = {csv, 61};
    const TC_bytes tail = {csv + head.length, list.length - head.length};
    if (TC_TWIC_CCL_stream_init(&stream, list.length, 2, collect, &batch) != TC_OK ||
        TC_TWIC_CCL_stream_update(&stream, head) != TC_OK ||
        TC_TWIC_CCL_stream_update(&stream, tail) != TC_OK ||
        TC_TWIC_CCL_stream_finish(&stream) != TC_OK || batch.count != 2)
        return 3;

    const TC_TWIC_CCL_source source = {&batch, batch.count, fetch};
    const TC_bytes second = {batch.keys + 25, 25};
    TC_TWIC_CCL_index original, replacement;
    if (TC_TWIC_CCL_index_prepare(&source, 2, &original) != TC_OK ||
        TC_TWIC_CCL_index_contains(&original, first, 2, &listed) != TC_OK || listed != 1 ||
        TC_TWIC_CCL_index_from_memory(&second, 1, &replacement) != TC_OK ||
        TC_TWIC_CCL_index_contains(&replacement, first, 1, &listed) != TC_OK || listed != 0)
        return 4;

    const TC_TWIC_CCL_metadata initial = {1709251200, 1709251210};
    const TC_TWIC_CCL_metadata newer = {1709251500, 1709251510};
    const TC_TWIC_CCL_freshness_policy policy = {1709251520, 600, 1709251200};
    if (TC_TWIC_CCL_check_freshness(&initial, &policy) != TC_OK ||
        TC_TWIC_CCL_check_freshness(&newer, &policy) != TC_OK)
        return 5;

    TC_TWIC_CCL_snapshot a = {0}, b = {0};
    TC_TWIC_CCL_store store = {0};
    TC_TWIC_CCL_snapshot *old, *current;
    if (TC_TWIC_CCL_store_prepare(&a, &original, &initial) != TC_OK ||
        TC_TWIC_CCL_store_publish(&store, 0, &a) != TC_OK ||
        TC_TWIC_CCL_store_acquire(&store, &old) != TC_OK)
        return 6;
    const size_t expected = store.revision;
    int updated = TC_TWIC_CCL_snapshot_contains(old, first, 2, &listed) == TC_OK &&
                  listed == 1 &&
                  TC_TWIC_CCL_store_prepare(&b, &replacement, &newer) == TC_OK &&
                  TC_TWIC_CCL_store_publish(&store, expected, &b) == TC_OK;
    listed = 7;
    int retired = updated &&
                  TC_TWIC_CCL_snapshot_contains(old, first, 2, &listed) == TC_RESULT_STALE &&
                  listed == 7;
    if (TC_TWIC_CCL_store_release(old) != TC_OK || !retired)
        return 7;

    if (TC_TWIC_CCL_store_acquire(&store, &current) != TC_OK)
        return 8;
    int checked = TC_TWIC_CCL_snapshot_contains(current, first, 1, &listed) == TC_OK &&
                  listed == 0 &&
                  TC_TWIC_CCL_snapshot_contains(current, second, 1, &listed) == TC_OK &&
                  listed == 1;
    if (TC_TWIC_CCL_store_release(current) != TC_OK || !checked)
        return 9;

    /* Cancel a proposed update in the freed slot. */
    if (TC_TWIC_CCL_store_prepare(&a, &replacement, &newer) != TC_OK ||
        TC_TWIC_CCL_store_discard(&a) != TC_OK)
        return 10;
    printf("%zu records, revision %zu\n", batch.count, store.revision);
    return 0;
}
```

The output is `2 records, revision 2`. The count describes the original
import. Revision 2 contains just one identifier.

## Choose an index and keep its data alive

The first index calls `fetch` to read keys by position. The second borrows
a packed image containing a single key. Keep the callback context, the
image descriptor and their bytes stable until the last slot using them
is free. Both indexes require ascending byte order. The two-row example
already has that order. For an unsorted feed, sort the staged keys after
the stream finishes successfully. Discard staging data on any import error.

## Decide which result to use

Authenticate the source and bind publication metadata to each downloaded
list before publishing it. The example checks both lists at the same
simulated time. A live reader checks the acquired list against its current
clock, maximum age and persisted minimum publication time.

Serialize store access, including releases.
Keep the revision you started from when preparing a replacement. If
another update wins, reconsider the proposed list before publishing.
A retired reader returns `TC_RESULT_STALE` and leaves the output unchanged.
Release it even on that path.

Use the authenticated card's 25-byte FASC-N for a real lookup.
A successful lookup with `listed == 1` means the card appears on that
list. Zero establishes absence from this publication only. Check card
authentication and certificate revocation separately.
