<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Enable `x509-store-snapshot` for applications that replace trust sources while a validation is in progress. Pass at least two caller-owned `Slot` values to `Store::new`. A reader can keep the current records in one slot while you prepare a replacement in the other. Store candidate certificates and approved anchors separately in a `CandidateSource`.

## Hold one publication

```rust
let reader = store.acquire()?;
```

After `?` propagates failures, `None` means the store is empty. For `Some(reader)`, pass `reader.records()` to `x509::path::discover`. Keep the reader until all uses of the path finish. Dropping the last reader frees a retired slot for reuse.

## Replace the source

Authorize and persist the candidate before `Store::publish`. Supply the revision you approved. A stale revision or a lack of free slots leaves the prior publication in place. Keep the backing record arrays and DER alive for the store's lifetime. Serialize operations on one thread.
