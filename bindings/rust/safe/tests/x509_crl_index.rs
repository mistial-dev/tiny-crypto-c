// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "x509-crl-index")]

#[path = "support/crl.rs"]
mod fixtures;

use fixtures::{crl, LIMITS, NAME};
use tiny_crypto_rust::{
    x509::{
        crl_index::{Index, RecordSlot},
        CertificateWorkspace,
    },
    Error,
};

#[test]
fn der_index_borrows_input_and_bounds_each_insertion() {
    let supported = crl(5, false);
    let unusable = crl(11, true);
    let invalid = [];
    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut index = Index::new(&mut slots);
    assert!(index.is_empty());
    let mut workspace = CertificateWorkspace::<16, 1>::new();
    let mut work = tiny_crypto_rust::WorkBudget::new(60_000);

    index
        .push_der(&supported, LIMITS, &mut workspace, &mut work)
        .unwrap();
    assert_eq!(index.len(), 1);
    let record = index.get(0).unwrap();
    assert_eq!(record.encoded().unwrap().as_ptr(), supported.as_ptr());
    assert_eq!(
        record.signed_bytes().unwrap().as_ptr(),
        supported[2..].as_ptr()
    );
    assert_eq!(record.issuer(), NAME);
    assert_eq!(record.this_update().unwrap().date(), (2026, 1, 1));
    assert_eq!(record.next_update(), Ok(None));
    assert_eq!(record.extension_policy(), Ok(()));

    assert_eq!(
        index.push_der(
            &unusable,
            LIMITS,
            &mut workspace,
            &mut tiny_crypto_rust::WorkBudget::new(0)
        ),
        Err(Error::Limit)
    );
    assert_eq!(
        index.push_der(
            &unusable,
            LIMITS,
            &mut CertificateWorkspace::<16, 0>::new(),
            &mut work
        ),
        Err(Error::Limit),
    );
    assert_eq!(
        index.push_der(&invalid, LIMITS, &mut workspace, &mut work),
        Err(Error::Invalid)
    );
    assert_eq!(index.len(), 1);
    assert_eq!(index.get(0).unwrap().issuer(), NAME);
    assert!(index.get(1).is_none());

    index
        .push_der(&unusable, LIMITS, &mut workspace, &mut work)
        .unwrap();
    assert_eq!(
        index.get(1).unwrap().extension_policy(),
        Err(Error::Unsupported)
    );
    let remaining = work.clone();
    assert_eq!(
        index.push_der(&supported, LIMITS, &mut workspace, &mut work),
        Err(Error::Limit)
    );
    assert_eq!(work, remaining);
    assert_eq!(index.len(), 2);
}

#[cfg(tc_capability = "x509-crl-prepare-sha256")]
#[test]
fn mixed_index_retains_prepared_evidence_without_reparsing() {
    use tiny_crypto_rust::x509::{
        crl_preparation::{prepare, MatchSlot, PrepareLimits, Scratch, State, Storage, Target},
        name::NameWorkspace,
    };

    let der = crl(5, false);
    let targets = [Target::new(&[7], NAME)];
    let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
    let mut metadata = [0; 256];
    let mut matches = [MatchSlot::new()];
    let mut workspace = CertificateWorkspace::<16, 8>::new();
    let prepared = prepare(
        &crl(11, true),
        &targets,
        PrepareLimits {
            parsing: LIMITS,
            max_input: 256,
            max_read_bytes: 4096,
            max_reads: 4096,
            max_entries: 4,
        },
        Storage {
            state: &mut state,
            metadata: &mut metadata,
            matches: &mut matches,
        },
        &mut Scratch {
            window: &mut [0; 16],
            entry: &mut [0; 128],
            issuer: &mut [0; 64],
            parsing: &mut workspace,
            names: NameWorkspace::new(&mut [0; 32], &mut [0; 32], &mut [0; 8]).unwrap(),
        },
        &mut tiny_crypto_rust::WorkBudget::new(60_000),
    )
    .unwrap();

    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut index = Index::new(&mut slots);
    index
        .push_der(
            &der,
            LIMITS,
            &mut workspace,
            &mut tiny_crypto_rust::WorkBudget::new(60_000),
        )
        .unwrap();
    index.push_prepared(&prepared).unwrap();
    assert_eq!(index.get(0).unwrap().prepared_digest(), Ok(None));
    let record = index.get(1).unwrap();
    assert_eq!(record.encoded(), None);
    assert_eq!(record.signed_bytes(), None);
    let (hash, bytes) = record.prepared_digest().unwrap().unwrap();
    let (expected_hash, expected_bytes) = prepared.signed_digest();
    assert_eq!(hash, expected_hash);
    assert_eq!(bytes.as_ptr(), expected_bytes.as_ptr());
    assert_eq!(
        record.issuer().as_ptr(),
        prepared.issuer().unwrap().as_ptr()
    );
    assert_eq!(record.extension_policy(), Err(Error::Unsupported));
    assert_eq!(index.push_prepared(&prepared), Err(Error::Limit));
}
