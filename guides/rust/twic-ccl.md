<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A canceled card list (CCL) pairs each 25-byte FASC-N with the date the card was added. The CSV encodes that identifier as 50 hexadecimal digits. For a single decision, `contains` checks every row, including those after a match. It returns a `Listing`, and `Listed` means the card is canceled. For many decisions, validate the publication once and search its sorted binary keys.

## Import two records and replace the list

In the `twic-check` project, enable every CCL operation.

```sh
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Replace `src/main.rs` with this program and run `cargo run`.

The first synthetic list cancels two cards. The replacement contains only the second. The dates in the rows describe the cards. The publication and retrieval times come separately, in Unix seconds.

The example feeds 17-byte chunks to the parser so that a record crosses several reads. Keep the keys in a staging area until `finish` succeeds. A damaged final line invalidates the entire import.

```rust
use tiny_crypto_rust::{
    twic_ccl::{
        contains, read_record, CclError, Fascn, Freshness, Index, KeySource, PackedKeys,
        Publication, Record, SnapshotSlot, SnapshotStore, SourceError, Stream,
    },
    Error,
};

struct Rows(Vec<Fascn>);

impl KeySource for Rows {
    fn read_key(&mut self, position: usize) -> Result<&Fascn, SourceError> {
        self.0.get(position).ok_or(SourceError)
    }
}

fn main() -> Result<(), CclError> {
    let csv = concat!(
        "11111111111111111111111111111111111111111111111111,29Feb2024\n",
        "22222222222222222222222222222222222222222222222222,01Mar2024\n",
    ).as_bytes();
    let first = [0x11; 25];
    let second = [0x22; 25];
    let row = read_record(&csv[..60])?;
    assert_eq!(row.fascn, first);
    assert_eq!((row.year, row.month, row.day), (2024, 2, 29));
    assert!(contains(csv, &first, 2)?.is_listed());
    assert!(!contains(csv, &[0x33; 25], 2)?.is_listed());
    assert_eq!(contains(csv, &first, 1), Err(CclError::Library(Error::Limit)));
    let malformed = [&csv[..61], b"invalid\n"].concat();
    assert_eq!(
        contains(&malformed, &first, 2),
        Err(CclError::Library(Error::Invalid))
    );

    let mut keys = Vec::new();
    let mut stage = |row: Record| {
        keys.push(row.fascn);
        Ok(())
    };
    let mut stream = Stream::new(&mut stage, 256, 2)?;
    for chunk in csv.chunks(17) {
        stream.update(chunk)?;
    }
    let count = stream.finish()?;
    assert_eq!(keys, [first, second]);

    // The fixture is already sorted. An index checks the key order.
    let image = keys.concat();
    let packed = PackedKeys::new(&image);
    let mut memory = Index::from_memory(&packed, 2)?;
    assert!(memory.contains(&first, 2)?.is_listed());
    let mut source = Rows(keys);
    let mut index = Index::from_source(&mut source, count, 2)?;
    assert!(index.contains(&second, 2)?.is_listed());

    let initial = Publication { published_at: 100, received_at: 101 };
    let update = Publication { published_at: 110, received_at: 111 };
    let mut policy = Freshness { now: 112, max_age: 20, minimum_publication: 100 };
    let mut slots = [SnapshotSlot::new(), SnapshotSlot::new()];
    let store = SnapshotStore::new(&mut slots);
    policy.check(initial)?;
    store.prepare(&image, 2, initial)?.publish(0)?;
    let old = store.acquire()?;
    assert!(old.contains(&first, 2)?.is_listed());

    // Dropping an unpublished candidate returns its slot for another import.
    drop(store.prepare(&second, 1, update)?);
    policy.check(update)?;
    store.prepare(&second, 1, update)?.publish(store.revision())?;
    assert_eq!(old.contains(&first, 2), Err(CclError::Stale));
    drop(old);

    policy.minimum_publication = update.published_at;
    assert_eq!(policy.check(initial), Err(CclError::Stale));
    let current = store.acquire()?;
    policy.check(current.publication())?;
    assert!(!current.contains(&first, 1)?.is_listed());
    assert!(current.contains(&second, 1)?.is_listed());
    let later = Freshness { now: 131, ..policy };
    assert_eq!(later.check(current.publication()), Err(CclError::Stale));
    drop(current);
    println!("{count} records, revision {}", store.revision());
    Ok(())
}
```

The program prints `2 records, revision 2`. The bound on `contains` for CSV counts records. The bound on an indexed lookup counts key reads. A limit error leaves membership undecided. A positive result identifies a canceled credential. A negative result establishes absence only from the publication you checked.

## Reuse an authenticated publication

The example accepts lists up to 20 seconds old. At time 112, both lists meet the age limit. Advancing the publication floor to 110 rejects the older list immediately. At time 131, the replacement is 21 seconds old and also fails. Check freshness at the time of each decision.

For repeated lookups, prepare a candidate in a `SnapshotStore` with at least two caller-owned slots. Authenticate the packed bytes together with their metadata. Persist the accepted image and publication floor before publishing. A reader becomes stale after replacement and retains its slot until dropped. Check for replacement before finishing an access decision.

The safe crate borrows packed images for the lifetime of the slots. A `KeySource` must keep serving the same keys during lookup. Use `prepare_source` to stage a snapshot directly from such a source.

In the [installed Rust host binding](/rust/operations/), `twic_ccl::read_record` decodes a line and `Stream` sends each decoded record to your callback. A rejected record ends the import. Both `Index::from_memory` and `Index::from_source` copy the keys. You can close the source as soon as construction succeeds.

Use `Store::new(2, 2)?` for two slots of two records each. Check `FreshnessPolicy::is_fresh` on the trusted `Metadata` before calling `store.prepare(slot, image, metadata)`. Always propagate errors and reject a freshness `Verdict` unless `passed()` returns `true`.

Publish slot 0 against revision zero, then acquire a reader. In this two-slot store, `1 - reader.slot()` identifies the other slot. Stage the update there and publish against `reader.revision()`. A retired slot remains busy until every reader holding it drops. Release each reader even when its lookup returns `TC_FFI_STALE`.

Run the binding tests for row parsing, incremental loading, indexed lookup and snapshot handling from the repository root.

```sh
cargo test --locked -p tiny-crypto-rust --features full --test twic_ccl
```
