<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Authenticate the list and check its publication time. Choose a record limit large enough for the accepted feed and pass the decoded FASC-N.

```cpp
auto status = tiny_crypto::twic_ccl::contains(csv, fascn, max_records, listed);
```

Read listed only after a successful scan. If the work limit interrupts the scan, propagate the error. A missing match applies only to this list snapshot.

See the [C++ reference](/cpp/#twic-canceled-card-lists) for the surrounding API.
