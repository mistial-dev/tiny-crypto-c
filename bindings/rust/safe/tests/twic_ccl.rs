// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_twic_ccl)]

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
    assert_eq!(contains(&csv, &[0xab; 25], 1), Ok(true));
    assert_eq!(contains(&csv, &[0x10; 25], 1), Ok(false));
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
    assert_eq!(index.contains(&[0x10; 25], 2), Ok(true));
    assert_eq!(index.contains(&[0x20; 25], 2), Ok(false));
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
        assert_eq!(index.contains(&[0x10; 25], 2), Ok(true));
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
    assert_eq!(reader.contains(&a, 1), Ok(true));
    let wrong_revision = store.prepare(&b, 1, updated).unwrap();
    assert_eq!(
        wrong_revision.publish(0),
        Err(CclError::Library(Error::Invalid))
    );
    assert_eq!(reader.contains(&a, 1), Ok(true));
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
    assert_eq!(store.acquire().unwrap().contains(&b, 1), Ok(true));
}
