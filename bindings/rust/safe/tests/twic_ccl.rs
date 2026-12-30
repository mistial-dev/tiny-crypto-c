// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_twic_ccl)]

#[cfg(any(
    tc_capability = "twic-ccl-csv-lookup",
    tc_twic_ccl_index,
    tc_capability = "twic-ccl-snapshot"
))]
use tiny_crypto_rust::twic_ccl::Listing;
use tiny_crypto_rust::{twic_ccl::CclError, Error};

#[cfg(any(
    tc_capability = "twic-ccl-row",
    tc_capability = "twic-ccl-stream",
    tc_capability = "twic-ccl-csv-lookup"
))]
const ROW: &[u8] = b"ababababababababababababababababababababababababab,29Feb2024";

#[cfg(tc_capability = "twic-ccl-row")]
#[test]
fn row_reads_a_leap_day_and_rejects_an_invalid_date() {
    use tiny_crypto_rust::twic_ccl::read_record;
    let row = read_record(ROW).unwrap();
    assert_eq!(row.fascn, [0xab; 25]);
    assert_eq!((row.year, row.month, row.day), (2024, 2, 29));
    let mut data = ROW.to_vec();
    data[59] = b'3';
    assert_eq!(read_record(&data), Err(CclError::Library(Error::Invalid)));
}

#[cfg(tc_capability = "twic-ccl-stream")]
#[test]
fn import_stages_split_rows_and_keeps_sink_errors_sticky() {
    use tiny_crypto_rust::twic_ccl::{Record, SinkError, Stream};
    let mut seen = Vec::new();
    let mut sink = |record: Record| {
        seen.push(record.fascn);
        Ok(())
    };
    let mut stream = Stream::new(&mut sink, ROW.len() + 2, 1).unwrap();
    stream.update(&ROW[..21]).unwrap();
    stream.update(&ROW[21..]).unwrap();
    stream.update(b"\r").unwrap();
    stream.update(b"\n").unwrap();
    assert_eq!(stream.finish(), Ok(1));
    assert_eq!(seen, [[0xab; 25]]);
    let mut sink = |_| Err(SinkError);
    let mut stream = Stream::new(&mut sink, ROW.len() + 1, 1).unwrap();
    stream.update(ROW).unwrap();
    assert_eq!(stream.update(b"\n"), Err(CclError::Sink));
    assert_eq!(stream.update(b""), Err(CclError::Sink));
    assert_eq!(stream.finish(), Err(CclError::Sink));
    let mut stream = Stream::new(&mut sink, ROW.len() + 1, 1).unwrap();
    stream.update(ROW).unwrap();
    assert_eq!(stream.finish(), Err(CclError::Library(Error::Invalid)));
}

#[cfg(tc_capability = "twic-ccl-csv-lookup")]
#[test]
fn csv_lookup_validates_rows_after_the_match() {
    use tiny_crypto_rust::twic_ccl::contains;
    let mut csv = ROW.to_vec();
    csv.push(b'\n');
    assert_eq!(contains(&csv, &[0xab; 25], 1), Ok(Listing::Listed));
    assert_eq!(contains(&csv, &[0x10; 25], 1), Ok(Listing::Absent));
    assert_eq!(
        contains(&csv, &[0xab; 25], 0),
        Err(CclError::Library(Error::Limit))
    );
    csv.extend_from_slice(b"invalid\n");
    assert_eq!(
        contains(&csv, &[0xab; 25], 2),
        Err(CclError::Library(Error::Invalid))
    );
}

#[cfg(tc_capability = "twic-ccl-index-memory")]
#[test]
fn packed_index_checks_order_and_bounds_binary_search() {
    use tiny_crypto_rust::twic_ccl::{Index, PackedKeys};
    let mut image = [0x50; 50];
    image[..25].fill(0x10);
    let keys = PackedKeys::new(&image);
    let mut index = Index::from_memory(&keys, 2).unwrap();
    assert_eq!(index.contains(&[0x10; 25], 2), Ok(Listing::Listed));
    assert_eq!(index.contains(&[0x20; 25], 2), Ok(Listing::Absent));
    assert_eq!(
        index.contains(&[0x10; 25], 1),
        Err(CclError::Library(Error::Limit))
    );
    let bad = PackedKeys::new(&[0x50; 49]);
    assert!(matches!(
        Index::from_memory(&bad, 2),
        Err(CclError::Library(Error::Invalid))
    ));
    image[..25].fill(0x99);
    let bad = PackedKeys::new(&image);
    assert!(matches!(
        Index::from_memory(&bad, 2),
        Err(CclError::Library(Error::Invalid))
    ));
}

#[cfg(tc_capability = "twic-ccl-index-source")]
#[test]
fn source_index_validates_keys_in_a_reusable_read_buffer() {
    use tiny_crypto_rust::twic_ccl::{Fascn, Index, KeySource, SourceError};
    struct Source {
        values: [u8; 2],
        buffer: Fascn,
        reads: usize,
    }
    impl KeySource for Source {
        fn read_key(&mut self, position: usize) -> Result<&Fascn, SourceError> {
            self.reads += 1;
            self.buffer
                .fill(*self.values.get(position).ok_or(SourceError)?);
            Ok(&self.buffer)
        }
    }
    let mut source = Source {
        values: [0x10, 0x50],
        buffer: [0; 25],
        reads: 0,
    };
    {
        let mut index = Index::from_source(&mut source, 2, 2).unwrap();
        assert_eq!(index.contains(&[0x10; 25], 2), Ok(Listing::Listed));
        assert_eq!(
            index.contains(&[0x10; 25], 0),
            Err(CclError::Library(Error::Limit))
        );
    }
    assert_eq!(source.reads, 4);
    assert!(matches!(
        Index::from_source(&mut source, 3, 3),
        Err(CclError::Source)
    ));
}

#[cfg(tc_capability = "twic-ccl-freshness")]
#[test]
fn freshness_checks_age_floor_and_timestamp_order() {
    use tiny_crypto_rust::twic_ccl::{Freshness, Publication};
    let policy = Freshness {
        now: 100,
        max_age: 10,
        minimum_publication: 90,
    };
    assert_eq!(
        policy.check(Publication {
            published_at: 90,
            received_at: 100
        }),
        Ok(())
    );
    assert_eq!(
        policy.check(Publication {
            published_at: 89,
            received_at: 100
        }),
        Err(CclError::Stale)
    );
    assert_eq!(
        policy.check(Publication {
            published_at: 90,
            received_at: 101
        }),
        Err(CclError::Library(Error::Invalid))
    );
}

#[cfg(tc_capability = "twic-ccl-snapshot")]
#[test]
fn publication_holds_retired_slots_and_preserves_current_on_failure() {
    use tiny_crypto_rust::twic_ccl::{Publication, SnapshotSlot, SnapshotStore};
    let a = [0x11; 25];
    let b = [0x22; 25];
    let mut slots = [SnapshotSlot::new(), SnapshotSlot::new()];
    let store = SnapshotStore::new(&mut slots);
    let initial = Publication {
        published_at: 10,
        received_at: 20,
    };
    let updated = Publication {
        published_at: 30,
        received_at: 40,
    };
    assert!(matches!(store.acquire(), Err(CclError::Unavailable)));
    store.prepare(&a, 1, initial).unwrap().publish(0).unwrap();
    let reader = store.acquire().unwrap();
    assert_eq!(reader.publication(), initial);
    assert_eq!(reader.contains(&a, 1), Ok(Listing::Listed));
    let wrong_revision = store.prepare(&b, 1, updated).unwrap();
    assert_eq!(
        wrong_revision.publish(0),
        Err(CclError::Library(Error::Invalid))
    );
    assert_eq!(reader.contains(&a, 1), Ok(Listing::Listed));
    store
        .prepare(&b, 1, updated)
        .unwrap()
        .publish(store.revision())
        .unwrap();
    assert_eq!(reader.contains(&a, 1), Err(CclError::Stale));
    assert!(matches!(
        store.prepare(&b, 1, updated),
        Err(CclError::Library(Error::Limit))
    ));
    drop(reader);
    assert_eq!(
        store
            .prepare(&a, 1, initial)
            .unwrap()
            .publish(store.revision()),
        Err(CclError::Stale)
    );
    assert_eq!(
        store.acquire().unwrap().contains(&b, 1),
        Ok(Listing::Listed)
    );
}

#[cfg(all(
    tc_capability = "twic-ccl-snapshot",
    tc_capability = "twic-ccl-index-source"
))]
mod source_snapshots {
    use super::{CclError, Error};
    use std::cell::Cell;
    use tiny_crypto_rust::twic_ccl::{
        Fascn, KeySource, Listing, Publication, SnapshotSlot, SnapshotStore, SourceError,
    };

    struct Source<'a> {
        keys: &'a [Fascn],
        buffer: Fascn,
        reads: &'a Cell<usize>,
        fail_at: &'a Cell<Option<usize>>,
    }

    impl KeySource for Source<'_> {
        fn read_key(&mut self, position: usize) -> Result<&Fascn, SourceError> {
            self.reads.set(self.reads.get() + 1);
            if self.fail_at.get() == Some(position) {
                return Err(SourceError);
            }
            self.buffer = *self.keys.get(position).ok_or(SourceError)?;
            Ok(&self.buffer)
        }
    }

    const OLD: Publication = Publication {
        published_at: 100,
        received_at: 101,
    };
    const NEW: Publication = Publication {
        published_at: 110,
        received_at: 111,
    };

    #[test]
    fn source_snapshot_checks_native_index_vectors_and_releases_failed_staging() {
        // Match the 128 even-valued keys in tests/twic/ccl.c.
        let mut keys = [[0; 25]; 128];
        for (position, key) in keys.iter_mut().enumerate() {
            key[24] = (2 * position) as u8;
        }
        let descending = [keys[1], keys[0]];
        let reads = Cell::new(0);
        let fail_at = Cell::new(None);
        let source = |keys| Source {
            keys,
            buffer: [0; 25],
            reads: &reads,
            fail_at: &fail_at,
        };
        let mut over_budget = source(&keys[..]);
        let mut unordered = source(&descending[..]);
        let mut unreadable = source(&keys[..]);
        let mut valid = source(&keys[..]);
        let mut slots = [SnapshotSlot::new()];
        let store = SnapshotStore::new(&mut slots);
        assert!(matches!(
            store.prepare_source(&mut over_budget, 128, 127, OLD),
            Err(CclError::Library(Error::Limit))
        ));
        assert_eq!(reads.get(), 0);
        assert!(matches!(
            store.prepare_source(&mut unordered, 2, 2, OLD),
            Err(CclError::Library(Error::Invalid))
        ));
        fail_at.set(Some(64));
        assert!(matches!(
            store.prepare_source(&mut unreadable, 128, 128, OLD),
            Err(CclError::Source)
        ));
        assert!(matches!(store.acquire(), Err(CclError::Unavailable)));
        fail_at.set(None);
        reads.set(0);
        store
            .prepare_source(&mut valid, 128, 128, OLD)
            .unwrap()
            .publish(0)
            .unwrap();
        assert_eq!(reads.get(), 128);

        let reader = store.acquire().unwrap();
        for value in 0..=u8::MAX {
            let mut query = [0; 25];
            query[24] = value;
            reads.set(0);
            assert_eq!(
                reader.contains(&query, 8),
                Ok(Listing::from_bool(value % 2 == 0))
            );
            assert!(reads.get() <= 8);
        }
        for budget in 0..8 {
            reads.set(0);
            assert_eq!(
                reader.contains(&keys[0], budget),
                Err(CclError::Library(Error::Limit))
            );
            assert_eq!(reads.get(), budget);
        }
        fail_at.set(Some(64));
        assert_eq!(reader.contains(&keys[0], 8), Err(CclError::Source));
        fail_at.set(None);
        assert_eq!(reader.contains(&keys[0], 8), Ok(Listing::Listed));
    }

    #[test]
    fn source_publication_retires_held_readers_and_can_be_replaced_by_packed_keys() {
        // Match the first two source snapshots in tests/twic/ccl.c.
        let old_keys = [[0; 25]];
        let mut new_keys = old_keys;
        new_keys[0][24] = 1;
        let packed = [2; 25];
        let old_reads = Cell::new(0);
        let new_reads = Cell::new(0);
        let fail_at = Cell::new(None);
        let mut old_source = Source {
            keys: &old_keys,
            buffer: [0; 25],
            reads: &old_reads,
            fail_at: &fail_at,
        };
        let mut new_source = Source {
            keys: &new_keys,
            buffer: [0; 25],
            reads: &new_reads,
            fail_at: &fail_at,
        };
        let mut slots = [SnapshotSlot::new(), SnapshotSlot::new()];
        let store = SnapshotStore::new(&mut slots);
        store
            .prepare_source(&mut old_source, 1, 1, OLD)
            .unwrap()
            .publish(0)
            .unwrap();
        let first = store.acquire().unwrap();
        let second = store.acquire().unwrap();
        assert_eq!(first.contains(&old_keys[0], 1), Ok(Listing::Listed));
        assert_eq!(old_reads.get(), 2);
        store
            .prepare_source(&mut new_source, 1, 1, NEW)
            .unwrap()
            .publish(1)
            .unwrap();
        assert_eq!(first.publication(), OLD);
        assert_eq!(first.contains(&old_keys[0], 1), Err(CclError::Stale));
        assert_eq!(second.contains(&old_keys[0], 1), Err(CclError::Stale));
        assert_eq!(old_reads.get(), 2);
        let current = store.acquire().unwrap();
        assert_eq!(current.publication(), NEW);
        assert_eq!(current.contains(&old_keys[0], 1), Ok(Listing::Absent));
        assert_eq!(current.contains(&new_keys[0], 1), Ok(Listing::Listed));
        drop(first);
        assert!(matches!(
            store.prepare(&packed, 1, NEW),
            Err(CclError::Library(Error::Limit))
        ));
        drop(second);
        assert_eq!(
            store.prepare(&packed, 1, OLD).unwrap().publish(2),
            Err(CclError::Stale)
        );
        assert_eq!(current.contains(&new_keys[0], 1), Ok(Listing::Listed));
        store.prepare(&packed, 1, NEW).unwrap().publish(2).unwrap();
        assert_eq!(current.contains(&new_keys[0], 1), Err(CclError::Stale));
        assert_eq!(
            store.acquire().unwrap().contains(&packed, 1),
            Ok(Listing::Listed)
        );
    }

    #[test]
    fn source_read_rejects_reentrant_operations() {
        struct SourceWithHook<'a> {
            check: &'a Cell<Option<&'a dyn Fn()>>,
            key: Fascn,
        }

        impl KeySource for SourceWithHook<'_> {
            fn read_key(&mut self, _: usize) -> Result<&Fascn, SourceError> {
                if let Some(check) = self.check.get() {
                    check();
                }
                Ok(&self.key)
            }
        }

        // The store borrows its source for as long as the store lives, so only
        // leaked storage can give a source callback a path back to the store.
        fn leak<T>(value: T) -> &'static T {
            Box::leak(Box::new(value))
        }
        type Hook = Cell<Option<&'static dyn Fn()>>;
        static PACKED: [u8; 25] = [1; 25];
        let hook: &'static Hook = leak(Cell::new(None));
        let observed = leak(Cell::new(None));
        let source = Box::leak(Box::new(SourceWithHook {
            check: hook,
            key: [0; 25],
        }));
        let slots = Box::leak(Box::new([SnapshotSlot::new(), SnapshotSlot::new()]));
        let store = leak(SnapshotStore::new(slots));
        store
            .prepare_source(source, 1, 1, OLD)
            .unwrap()
            .publish(0)
            .unwrap();
        let reader = leak(store.acquire().unwrap());
        let other_reader = leak(Cell::new(Some(store.acquire().unwrap())));
        let candidate = leak(Cell::new(Some(store.prepare(&PACKED, 1, NEW).unwrap())));
        let check = leak(move || {
            drop(other_reader.take());
            observed.set(Some([
                reader.contains(&[0; 25], 1).map(|_| ()),
                store.acquire().map(|_| ()),
                store.prepare(&PACKED, 1, NEW).map(|_| ()),
                candidate.take().map_or(Ok(()), |next| next.publish(1)),
            ]));
        });
        hook.set(Some(check));
        assert_eq!(reader.contains(&[0; 25], 1), Ok(Listing::Listed));
        assert_eq!(
            observed.get(),
            Some([Err(CclError::Library(Error::Argument)); 4])
        );
        hook.set(None);
        store.prepare(&PACKED, 1, NEW).unwrap().publish(1).unwrap();
        assert_eq!(reader.contains(&[0; 25], 1), Err(CclError::Stale));
    }
}
