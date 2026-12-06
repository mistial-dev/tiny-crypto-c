// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "x509-store-snapshot")]

use tiny_crypto_rust::{
    x509::{
        store::{AnchorRecord, CandidateSource, CertificateDer, Slot, Store},
        trust_anchor::TrustAnchor,
        AlgorithmIdentifier, PublicKey, PublicKeyKind,
    },
    Error,
};

#[test]
fn old_readers_hold_a_slot_across_publication() {
    let first_der = [0x30, 0x01, 0x01];
    let second_der = [0x30, 0x01, 0x02];
    let first = [CertificateDer::new(&first_der)];
    let second = [CertificateDer::new(&second_der)];
    // Store publication preserves configured trust records without parsing DER.
    let key = PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: &[0x2a, 0x03],
            parameters: None,
        },
        kind: PublicKeyKind::Unknown,
        encoded_key: &[0x01],
        bits: None,
    };
    let anchors = [AnchorRecord::new(TrustAnchor::new(&[0x30, 0x00], key))];
    let first_source = CandidateSource {
        candidates: &first,
        anchors: &anchors,
    };
    let second_source = CandidateSource {
        candidates: &second,
        anchors: &[],
    };
    let mut slots = [Slot::new(), Slot::new()];
    let store = Store::new(&mut slots);
    assert!(store.acquire().unwrap().is_none());
    assert_eq!(store.revision(), 0);

    store.publish(0, first_source).unwrap();
    let old = store.acquire().unwrap().unwrap();
    let old_again = store.acquire().unwrap().unwrap();
    assert!(core::ptr::eq(old.records().candidates, &first[..]));
    assert!(core::ptr::eq(old.records().anchors, &anchors[..]));
    assert_eq!(store.publish(0, second_source), Err(Error::Invalid));
    assert_eq!(store.revision(), 1);

    store.publish(1, second_source).unwrap();
    let recent = store.acquire().unwrap().unwrap();
    assert!(recent.records().anchors.is_empty());
    assert!(core::ptr::eq(recent.records().candidates, &second[..]));
    assert!(core::ptr::eq(old.records().candidates, &first[..]));

    assert_eq!(store.publish(2, first_source), Err(Error::Limit));
    assert_eq!(store.revision(), 2);
    drop(old);
    assert_eq!(store.publish(2, first_source), Err(Error::Limit));
    assert!(core::ptr::eq(old_again.records().anchors, &anchors[..]));
    drop(old_again);
    store.publish(2, first_source).unwrap();
    assert_eq!(store.revision(), 3);
    assert!(core::ptr::eq(recent.records().candidates, &second[..]));
    let current = store.acquire().unwrap().unwrap();
    assert!(core::ptr::eq(current.records().candidates, &first[..]));
}

#[test]
fn publish_empty_and_reopen_caller_storage() {
    let empty = CandidateSource {
        candidates: &[],
        anchors: &[],
    };
    let mut slots = [Slot::new()];
    {
        let store = Store::new(&mut slots);
        store.publish(0, empty).unwrap();
        let read = store.acquire().unwrap().unwrap();
        assert!(read.records().candidates.is_empty());
        assert!(read.records().anchors.is_empty());
        assert_eq!(store.publish(1, empty), Err(Error::Limit));
    }
    let reopened = Store::new(&mut slots);
    assert_eq!(reopened.revision(), 0);
    assert!(reopened.acquire().unwrap().is_none());
    reopened.publish(0, empty).unwrap();
}
