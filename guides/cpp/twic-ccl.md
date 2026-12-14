<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Replace a TWIC canceled card list in C++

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
`TINY_CRYPTO_TWIC_CCL_OPERATIONS=all-enabled`. This C++11 example uses
synthetic data and timestamps in Unix seconds.

For a one-time lookup, `ccl::contains` checks the entire file,
including rows after the first match. Try lowering its record limit to one.
The call returns `TC_RESULT_LIMIT` and leaves `listed` unchanged.
For repeated lookups, stream the rows into staging storage. The split
after byte 61 falls between the carriage return and the line feed.

```cpp
#include <tiny_crypto/twic_ccl.hpp>
#include <cstdio>
#include <cstring>

namespace ccl = tiny_crypto::twic_ccl;
using tiny_crypto::bytes;

static const uint8_t csv[] =
    "11111111111111111111111111111111111111111111111111,29Feb2024\r\n"
    "22222222222222222222222222222222222222222222222222,01Mar2024\n";

struct Batch {
    uint8_t keys[2 * TC_TWIC_CCL_FASCN_BYTES];
    size_t count;
};

static TC_status collect(void *context, const ccl::record *row)
{
    Batch *batch = static_cast<Batch*>(context);
    if (batch->count == 2) return TC_ERROR;
    std::memcpy(batch->keys + batch->count * 25, row->fascn, 25);
    ++batch->count;
    return TC_OK;
}

static TC_status fetch(void *context, size_t position, bytes *out)
{
    const Batch *batch = static_cast<Batch*>(context);
    if (position >= batch->count) return TC_ERROR;
    out->data = batch->keys + position * 25;
    out->length = 25;
    return TC_OK;
}

int main()
{
    const bytes list = {csv, sizeof csv - 1};
    const bytes line = {csv, TC_TWIC_CCL_RECORD_BYTES};
    ccl::record row;
    if (ccl::read(line, row) != TC_OK ||
        row.year != 2024 || row.month != 2 || row.day != 29)
        return 1;
    const bytes first = {row.fascn, sizeof row.fascn};
    int listed = 7;
    if (ccl::contains(list, first, 2, listed) != TC_OK || listed != 1)
        return 2;

    Batch batch = {};
    ccl::Stream stream;
    const bytes head = {csv, 61};
    const bytes tail = {csv + head.length, list.length - head.length};
    if (stream.init(list.length, 2, collect, &batch) != TC_OK ||
        stream.update(head) != TC_OK ||
        stream.update(tail) != TC_OK ||
        stream.finish() != TC_OK || batch.count != 2)
        return 3;

    const ccl::source source = {&batch, batch.count, fetch};
    const bytes second = {batch.keys + 25, 25};
    ccl::Index original, replacement;
    if (original.prepare(source, 2) != TC_OK ||
        original.contains(first, 2, listed) != TC_OK || listed != 1 ||
        replacement.from_memory(second, 1) != TC_OK ||
        replacement.contains(first, 1, listed) != TC_OK || listed != 0)
        return 4;

    const ccl::metadata initial = {1709251200, 1709251210};
    const ccl::metadata newer = {1709251500, 1709251510};
    const ccl::freshness_policy policy = {1709251520, 600, 1709251200};
    if (ccl::check_freshness(initial, policy) != TC_OK ||
        ccl::check_freshness(newer, policy) != TC_OK)
        return 5;

    ccl::Slot a, b;
    ccl::Store store;
    ccl::Reader old, current;
    if (a.prepare(original, initial) != TC_OK ||
        store.publish(0, a) != TC_OK || store.acquire(old) != TC_OK)
        return 6;
    const size_t expected = store.revision();
    if (old.contains(first, 2, listed) != TC_OK || listed != 1 ||
        b.prepare(replacement, newer) != TC_OK ||
        store.publish(expected, b) != TC_OK)
        return 7;

    listed = 7;
    if (old.contains(first, 2, listed) != TC_RESULT_STALE || listed != 7 ||
        old.release() != TC_OK)
        return 8;
    if (store.acquire(current) != TC_OK ||
        current.contains(first, 1, listed) != TC_OK || listed != 0 ||
        current.contains(second, 1, listed) != TC_OK || listed != 1 ||
        current.release() != TC_OK)
        return 9;

    // Cancel a proposed update in the freed slot.
    if (a.prepare(replacement, newer) != TC_OK || a.discard() != TC_OK)
        return 10;
    std::printf("%zu records, revision %zu\n", batch.count, store.revision());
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

Serialize store access, including releases and reader destruction.
Keep the revision you started from when preparing a replacement. If
another update wins, reconsider the proposed list before publishing.
A retired reader returns `TC_RESULT_STALE` and leaves the output unchanged.
Release it even on that path. A C++ reader releases any remaining acquisition when it leaves scope.

Use the authenticated card's 25-byte FASC-N for a real lookup.
A successful lookup with `listed == 1` means the card appears on that
list. Zero establishes absence from this publication only. Check card
authentication and certificate revocation separately.
