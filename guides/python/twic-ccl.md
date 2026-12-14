<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Replace a TWIC canceled card list in Python

A reader starts a lookup while a new Canceled Card List (CCL) arrives.
The original list contains two identifiers. Its replacement contains only
the second. If a newer list appears during a decision, repeat the lookup
against the current publication.

Each CSV line stores a binary FASC-N as 50 hexadecimal digits and the date
the card was listed. A row dated 29 February can still be present in a
March publication. Check the age of the publication using its own trusted
timestamps.

## Import and publish a replacement

Run this script from the repository root with the [full Python build](/python/api/)
and the library path as the first argument. It uses two synthetic identifiers
and Unix timestamps in seconds.

```python
import sys
from tiny_crypto import Crypto, StaleCclError

crypto = Crypto(sys.argv[1])
first, second = bytes([0x11]) * 25, bytes([0x22]) * 25
row = first.hex().encode() + b",29Feb2024"
csv = row + b"\r\n" + second.hex().encode() + b",01Mar2024\n"

record = crypto.twic_ccl_read(row)
if record.fascn != first or record.listed_on.isoformat() != "2024-02-29":
    raise ValueError("Unexpected cancellation record")

# For one lookup, scan the entire CSV, including rows after a match.
if not crypto.twic_ccl_contains(csv, first, max_records=2):
    raise ValueError("Expected the first identifier")

# Stage partial reads. The first chunk ends between CR and LF.
rows = []
with crypto.twic_ccl_stream(len(csv), 2, rows.append) as stream:
    stream.update(csv[:61])
    stream.update(csv[61:])
    stream.finish()

keys = sorted(row.fascn for row in rows)
image = b"".join(keys)
with crypto.twic_ccl_index(image, max_records=2) as packed:
    if not packed.contains(first, max_reads=2):
        raise ValueError("Packed index lost the first key")
with crypto.twic_ccl_index_from_source(len(keys), 2, keys.__getitem__) as indexed:
    if not indexed.contains(second, max_reads=2):
        raise ValueError("Indexed source lost the second key")

def require_fresh(published, received, floor):
    if not crypto.twic_ccl_is_fresh(published_at=published, received_at=received,
                                    now=105, max_age=5, minimum_publication=floor):
        raise ValueError("Stale cancellation list")

with crypto.twic_ccl_store(slots=2, records_per_slot=2) as store:
    require_fresh(100, 102, 100)
    with store.prepare(0, image, published_at=100, received_at=102) as update:
        update.publish(0)

    with store.acquire() as old:
        if old is None or not old.contains(first, max_reads=2):
            raise RuntimeError("Missing initial cancellation")
        require_fresh(103, 104, old.published_at)
        with store.prepare(1, second, published_at=103, received_at=104) as update:
            update.publish(old.revision)
        try:
            old.contains(first, max_reads=2)
        except StaleCclError:
            pass  # Acquire the new publication below.
        else:
            raise RuntimeError("Superseded reader returned a decision")

    # Leaving a preparation block without publishing discards the candidate.
    with store.prepare(0, image, published_at=104, received_at=105):
        pass
    with store.acquire() as current:
        if current is None:
            raise RuntimeError("No published list")
        require_fresh(current.published_at, current.received_at, 103)
        if current.contains(first, 1) or not current.contains(second, 1):
            raise RuntimeError("Unexpected membership after replacement")
        print(f"{len(rows)} records, revision {current.revision}")
```

The output is `2 records, revision 2`. Each successful publish increments
the revision. Holding a reader keeps its slot occupied. Release it before
preparing another image in that slot.

## Choose a lookup method

Use `twic_ccl_contains` for a single scan. For repeated queries the index
validates the sorted keys once. The source form calls your function once per
position during construction. Both forms keep a private copy of the keys.
A read budget of `len(keys).bit_length()` suffices for a nonempty index.

A visitor can raise an exception to stop an import. Discard all staged
rows on failure. In a real application, verify the download's origin and
completeness and persist the new list with its publication floor before
publishing. A file cut short just after a newline can still parse.

## Treat unavailable evidence separately

Supply trusted Unix timestamps in seconds. At time 105 the list is five
seconds old, exactly the allowed age. At 106 the same list would be stale.
The reader received it at 102, but age starts at publication. Save the
newest accepted publication time as `minimum_publication` so a reader
can detect a return to an older list.

`max_records` limits the imported rows and `max_reads` limits a single
index search. Exceeding either raises `OverflowError`. Malformed input raises `ValueError`. Only a completed lookup
can return `False`, meaning the identifier was absent from that list.
Certificate revocation and live card authentication are separate checks.
