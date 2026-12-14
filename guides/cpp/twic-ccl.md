<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Authenticate the Canceled Card List (CCL) and check its publication time
before searching it. Pass the complete CSV and the card's authenticated
25-byte binary FASC-N. Set `max_records` to the largest list your reader
accepts and declare `int listed = 0` for the result.

```cpp
auto status = tiny_crypto::twic_ccl::contains(csv, fascn, max_records, listed);
```

Read `listed` only after `TC_OK`. A value of one means the card is
cancelled. Zero means the identifier was absent from this particular
list. Check the card's own authentication and certificate revocation
separately.

The scan validates every row, including those after a match. The test
sets `listed` to seven to show that exceeding the record limit leaves
it unchanged. For a streamed list, the same byte and record limits
apply across all chunks. Wait for `finish` to succeed before using any
staged records.

See the [C++ reference](/cpp/#twic-canceled-card-lists) for the surrounding API.
