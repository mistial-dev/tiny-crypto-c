<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check a TWIC cancellation list in Python

Check the publication time of the Canceled Card List (CCL) before looking up
the card's binary FASC-N. This example uses synthetic timestamps and a one-row
list to exercise the age boundary and a cancellation match.

Use the [full Python build](/python/api/). From the repository root, run
`python twic-ccl.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
identifier = bytes(range(25))
csv = identifier.hex().encode("ascii") + b",29Feb2024\r\n"
fresh = crypto.twic_ccl_is_fresh(
    published_at=100, received_at=102, now=105,
    max_age=5, minimum_publication=100,
)
if not fresh:
    raise RuntimeError("Outdated cancellation list")
if crypto.twic_ccl_contains(csv, identifier, 1):
    print("Card cancelled")
else:
    raise RuntimeError("Expected a cancellation match")
```

## Treat unavailable evidence separately

Supply trusted Unix timestamps in seconds. At time 105 the list is five
seconds old, exactly the allowed age. At 106 the same list would be stale.
The reader received it at 102, but age starts at publication. Save the
newest accepted publication time as `minimum_publication` so a reader
can detect a return to an older list.

The final lookup argument limits the number of records. Exceeding it raises
`OverflowError`. Malformed input raises `ValueError`. Only a completed lookup
can return `False`, meaning the identifier was absent from that list.
Certificate revocation and live card authentication are separate checks.
