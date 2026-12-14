<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check the TWIC Canceled Card List in .NET

A reader needs to know whether a card appears on the current Canceled
Card List (CCL). Search with the [binary FASC-N](/dotnet/fascn/) from
the credential. A match means the card is canceled. An absent identifier
lets you continue the other credential checks once you have established
that the list is authentic and current.

## Read a row or scan the whole file

Each CSV row has 50 hexadecimal digits, a comma and the date the
identifier was added. Pass one row **without** its line ending to
`TwicCcl.Read`. For a single lookup, pass the entire line-terminated file
to `TwicCcl.Contains`. It validates every row, including rows after a match.

For repeated lookups, build a sorted index. The example imports two
synthetic records, then replaces that list with one containing only the
second identifier. A reader holding the old list must repeat its lookup
against the replacement.

## Import and replace a list

Run this [console program](/dotnet/examples/) with the full native build.
The first chunk ends between CR and LF. The importer waits for LF before
delivering the first record. The example uses fixed Unix timestamps in
seconds. Authenticate the list and its metadata before publishing a real
update.

```csharp
using System;
using System.Collections.Generic;
using System.Text;
using OpenPhysical.TinyCryptoNet;

byte[] csv = Encoding.ASCII.GetBytes(
    new string('1', 50) + ",29Feb2024\r\n" + new string('2', 50) + ",01Mar2024\n");
var first = TwicCcl.Read(csv.AsSpan(0, 60));
if (first.ListedOn != new DateOnly(2024, 2, 29) || !TwicCcl.Contains(csv, first.Fascn, maxRecords: 2))
    throw new InvalidOperationException("Expected a cancellation on February 29.");

var staged = new List<TwicCclRecord>();
bool Stage(TwicCclRecord row)
{
    staged.Add(row);
    return true;
}

using (var stream = new TwicCclStream(maxBytes: (nuint)csv.Length, maxRecords: 2))
{
    stream.AppendData(csv.AsSpan(0, 61), Stage);
    stream.AppendData(csv.AsSpan(61), Stage);
    stream.Finish();
}
if (staged.Count != 2 || staged[1].ListedOn != new DateOnly(2024, 3, 1))
    throw new InvalidOperationException("Incomplete import.");

staged.Sort((a, b) => a.Fascn.SequenceCompareTo(b.Fascn));
byte[] image = new byte[staged.Count * Fascn.EncodedSize];
for (int i = 0; i < staged.Count; ++i)
    staged[i].Fascn.CopyTo(image.AsSpan(i * Fascn.EncodedSize));
ReadOnlyMemory<byte> KeyAt(int i) => image.AsMemory(i * Fascn.EncodedSize, Fascn.EncodedSize);
var second = staged[1];

using (var packed = new TwicCclIndex(image, maxRecords: 2))
using (var sourced = new TwicCclIndex(staged.Count, maxRecords: 2, source: KeyAt))
{
    if (!packed.Contains(first.Fascn, maxReads: 2) || !sourced.Contains(second.Fascn, maxReads: 2))
        throw new InvalidOperationException("Index lookup failed.");
}

const ulong floor = 1735689600;
const ulong now = floor + 60;
using var store = new TwicCclStore(slots: 2, recordsPerSlot: 2);
using var initial = store.Prepare(0, image, publishedAt: floor, receivedAt: floor + 10);
if (!TwicCcl.IsFresh(floor, floor + 10, now, 300, floor) || !initial.Publish(expectedRevision: 0))
    throw new InvalidOperationException("Initial list unavailable.");

using (var old = store.Acquire() ?? throw new InvalidOperationException("No list."))
{
    if (!old.Contains(first.Fascn, maxReads: 2))
        throw new InvalidOperationException("Missing first cancellation.");

    using var replacement = store.Prepare(1, second.Fascn, publishedAt: floor + 20, receivedAt: floor + 30);
    if (!TwicCcl.IsFresh(floor + 20, floor + 30, now, 300, old.PublishedAt) ||
        !replacement.Publish(old.Revision))
        throw new InvalidOperationException("Review the update against the current revision.");

    try
    {
        old.Contains(first.Fascn, maxReads: 2);
        throw new InvalidOperationException("Retired reader returned a result.");
    }
    catch (TwicCclStaleException)
    {
        // Leaving this scope releases the retired slot.
    }
}

using var current = store.Acquire() ?? throw new InvalidOperationException("Missing replacement.");
if (!TwicCcl.IsFresh(current.PublishedAt, current.ReceivedAt, now, 300, floor + 20) ||
    current.Contains(first.Fascn, maxReads: 1) || !current.Contains(second.Fascn, maxReads: 1))
    throw new InvalidOperationException("Unexpected replacement list.");

using (var discarded = store.Prepare(0, image, publishedAt: floor + 40, receivedAt: floor + 50))
{
    // Disposing without Publish discards this proposal.
}
Console.WriteLine($"{staged.Count} records, revision {current.Revision}");
```

Expect `2 records, revision 2`. The count refers to the initial import.
The current list has one entry.

## Choose an index and a budget

The packed image contains consecutive 25-byte identifiers in ascending
byte order, without dates or delimiters. Duplicate identifiers are allowed.
Use the memory constructor when the image is available. With a file or
database, supply a callback that returns exactly 25 bytes at each zero-based
position. Both constructors copy all keys. The callback runs only during
construction, so you can release the source afterward.

`maxBytes` counts the line endings too. `maxRecords` bounds the rows
imported or indexed. A binary search of two keys needs at most two reads.
For a larger index, round `log2(count + 1)` up to set `maxReads`.

## Handle failures and competing updates

A truncated or malformed record raises `ArgumentException`. Exceeding
a budget raises `OverflowException`. Returning `false` from the visitor
rejects the import. A rejected visitor or failed key source raises
`InvalidOperationException`. Keep callbacks synchronous and avoid calling
the same stream from its visitor. If import fails, discard the staged
rows and start a fresh stream. Publish only after `Finish` succeeds.

Freshness uses the **publication** time. Each row’s date describes an
individual cancellation. Persist the accepted image and a minimum
publication time before publishing to guard against rollback after a restart.

`Acquire` returns `null` before the first publication. `Publish` returns
`false` if another writer changed the revision. An older publication
raises `TwicCclStaleException`. A lookup through a retired reader raises
the same exception. Release it, acquire the current list, check freshness
and repeat the lookup. Treat any failed check as an unresolved decision.
