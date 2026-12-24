mod common;

use common::keys::{OTHER as K2, RELEASE as K1, baseline, public, sign_store, store_of};
use common::unreadable::Unreadable;
use sha2::{Digest, Sha256};
use sl_core::mem_storage::MemStorage;
use sl_core::storage::{META_SLOTS, Storage, StorageError};
use sl_core::trust::{OfferError, OpenError, TRUST_SLOTS, TrustAnchor};
use sl_proto::refusal::Refusal;
use sl_proto::signed::{self, Kind};
use sl_proto::trust::{MAX_TRUST_STORE_BYTES, TrustStore};

#[test]
fn a_fresh_device_trusts_its_baseline() {
    let s = MemStorage::new(1 << 16);
    let a = TrustAnchor::open(&s, &baseline()).unwrap();
    assert_eq!(a.active().version, 1);
}

#[test]
fn a_broken_baseline_will_not_open() {
    let s = MemStorage::new(1 << 16);
    let bad = sign_store(&store_of(1, &[K1]), &[K2]);
    assert!(matches!(
        TrustAnchor::open(&s, &bad),
        Err(OpenError::Baseline(_))
    ));
}

#[test]
fn an_accepted_store_survives_a_reopen_and_chains() {
    let mut s = MemStorage::new(1 << 16);
    let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
    a.offer(&mut s, &sign_store(&store_of(2, &[K1, K2]), &[K1]))
        .unwrap();
    a.offer(&mut s, &sign_store(&store_of(3, &[K2]), &[K2]))
        .unwrap();
    // v4 overwrites v2's slot; v3, signed by a key only v2 introduced, still opens.
    a.offer(&mut s, &sign_store(&store_of(4, &[K2]), &[K2]))
        .unwrap();
    let a = TrustAnchor::open(&s, &baseline()).unwrap();
    assert_eq!(a.active().version, 4);
}

#[test]
fn refused_offers_change_nothing() {
    let mut s = MemStorage::new(1 << 16);
    let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
    let old = sign_store(&store_of(1, &[K1]), &[K1]);
    assert_eq!(
        a.offer(&mut s, &old),
        Err(OfferError::Refused(Refusal::NotNewer))
    );
    let foreign = sign_store(&store_of(2, &[K2]), &[K2]);
    assert_eq!(
        a.offer(&mut s, &foreign),
        Err(OfferError::Refused(Refusal::ThresholdNotMet))
    );
    for slot in TRUST_SLOTS {
        assert_eq!(s.read_meta(slot).unwrap(), None);
    }
    assert_eq!(a.active().version, 1);
}

#[test]
fn a_torn_write_leaves_the_previous_store() {
    let mut s = MemStorage::new(1 << 16);
    let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
    a.offer(&mut s, &sign_store(&store_of(2, &[K1]), &[K1]))
        .unwrap();
    s.cut_power_after(10);
    assert!(matches!(
        a.offer(&mut s, &sign_store(&store_of(3, &[K1]), &[K1])),
        Err(OfferError::Storage(_))
    ));
    assert_eq!(a.active().version, 2);
    s.power_on();
    assert_eq!(
        TrustAnchor::open(&s, &baseline()).unwrap().active().version,
        2
    );
}

#[test]
fn rotted_slots_fall_back_to_the_baseline() {
    let mut s = MemStorage::new(1 << 16);
    let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
    a.offer(&mut s, &sign_store(&store_of(2, &[K1]), &[K1]))
        .unwrap();
    a.offer(&mut s, &sign_store(&store_of(3, &[K1]), &[K1]))
        .unwrap();
    for slot in TRUST_SLOTS {
        let mut bytes = s.read_meta(slot).unwrap().unwrap();
        bytes[3] ^= 0x40;
        s.write_meta(slot, &bytes).unwrap();
    }
    assert_eq!(
        TrustAnchor::open(&s, &baseline()).unwrap().active().version,
        1
    );
}

#[test]
fn a_newer_baseline_wins_over_older_slots() {
    let mut s = MemStorage::new(1 << 16);
    let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
    a.offer(&mut s, &sign_store(&store_of(2, &[K1]), &[K1]))
        .unwrap();
    let firmware = sign_store(&store_of(5, &[K1]), &[K1]);
    assert_eq!(
        TrustAnchor::open(&s, &firmware).unwrap().active().version,
        5
    );
}

#[test]
fn the_log_metadata_slots_are_untouched() {
    let mut s = MemStorage::new(1 << 16);
    let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
    a.offer(&mut s, &sign_store(&store_of(2, &[K1]), &[K1]))
        .unwrap();
    assert_eq!(s.read_meta(0).unwrap(), None);
    assert_eq!(s.read_meta(1).unwrap(), None);
}

/// A storage whose trust slots hold stores 2 and 3, in that order.
fn holding_2_and_3() -> MemStorage {
    let mut s = MemStorage::new(1 << 16);
    let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
    for version in [2, 3] {
        a.offer(&mut s, &sign_store(&store_of(version, &[K1]), &[K1]))
            .unwrap();
    }
    s
}

#[test]
fn an_unreadable_slot_is_reported_and_the_newest_readable_store_is_used() {
    let s = holding_2_and_3();
    assert_eq!(TrustAnchor::open(&s, &baseline()).unwrap().fault(), None);
    let [first, second] = TRUST_SLOTS;
    let cases = [
        (vec![first], 3),
        (vec![second], 2),
        (vec![first, second], 1),
    ];
    for (slots, version) in cases {
        let s = Unreadable::new(s.clone(), &slots);
        let a = TrustAnchor::open(&s, &baseline()).unwrap();
        assert_eq!(a.active().version, version, "{slots:?}");
        assert_eq!(a.fault(), Some(StorageError::Io), "{slots:?}");
    }
}

#[test]
fn a_store_is_refused_when_the_only_free_slot_is_unreadable() {
    let held = holding_2_and_3();
    let [first, second] = TRUST_SLOTS;
    for (slots, version) in [
        (vec![first], 3),
        (vec![second], 2),
        (vec![first, second], 1),
    ] {
        let mut s = Unreadable::new(held.clone(), &slots);
        let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
        let next = sign_store(&store_of(4, &[K1]), &[K1]);
        assert_eq!(
            a.offer(&mut s, &next),
            Err(OfferError::Storage(StorageError::Io)),
            "{slots:?}"
        );
        assert_eq!(a.active().version, version, "{slots:?}");
        for slot in TRUST_SLOTS {
            assert_eq!(s.inner.read_meta(slot), held.read_meta(slot), "{slots:?}");
        }
        // Once the slots can be read again, a reopen finds what they held and takes the store.
        let mut s = s.inner;
        let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
        assert_eq!((a.active().version, a.fault()), (3, None));
        a.offer(&mut s, &next).unwrap();
        assert_eq!(a.active().version, 4);
    }
}

#[test]
fn a_store_goes_to_the_readable_slot_when_that_one_is_free() {
    for bad in TRUST_SLOTS {
        let mut s = Unreadable::new(MemStorage::new(1 << 16), &[bad]);
        let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
        a.offer(&mut s, &sign_store(&store_of(2, &[K1]), &[K1]))
            .unwrap();
        assert_eq!(s.inner.read_meta(bad), Ok(None));
        // It holds the only readable copy now, so the next store has nowhere to go.
        assert_eq!(
            a.offer(&mut s, &sign_store(&store_of(3, &[K1]), &[K1])),
            Err(OfferError::Storage(StorageError::Io))
        );
        let a = TrustAnchor::open(&s, &baseline()).unwrap();
        assert_eq!(a.active().version, 2, "slot {bad} unreadable");
    }
}

#[test]
fn a_rotted_slot_that_still_parses_is_not_believed() {
    let mut s = MemStorage::new(1 << 16);
    let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
    a.offer(&mut s, &sign_store(&store_of(2, &[K1]), &[K1]))
        .unwrap();
    let mut bytes = s.read_meta(TRUST_SLOTS[0]).unwrap().unwrap();
    let key = public(&K1).ed25519;
    let at = bytes.windows(32).position(|w| w == key).unwrap();
    bytes[at] ^= 1;
    // Only the checksum can tell: what is left is a store, holding a key nobody signed.
    let signed = &bytes[..bytes.len() - 32];
    let payload =
        signed::payload_unverified(signed, Kind::TrustStore, MAX_TRUST_STORE_BYTES).unwrap();
    let rotted = TrustStore::from_payload(&payload).unwrap();
    assert_eq!(rotted.version, 2);
    assert_ne!(rotted, *a.active());
    s.write_meta(TRUST_SLOTS[0], &bytes).unwrap();
    let a = TrustAnchor::open(&s, &baseline()).unwrap();
    assert_eq!(a.active().version, 1);
    // It was read, so it is no fault, and the slot is free.
    assert_eq!(a.fault(), None);
}

#[test]
fn malformed_slots_fall_back_to_the_baseline() {
    let junk = b"not a signed trust store".to_vec();
    let mut sealed = junk.clone();
    sealed.extend_from_slice(&Sha256::digest(&junk));
    // A format 1 store, as a device upgraded from it finds in its slot: protobuf, one signature.
    let mut format_1 = [&[0x0a, 4, 8, 9, 24, 1, 16, 1, 26, 64][..], &[7; 64]].concat();
    format_1.extend_from_slice(&Sha256::digest(&format_1));
    let cases: [(&str, Vec<u8>); 4] = [
        ("a format 1 store", format_1),
        ("valid digest over non-store bytes", sealed),
        ("shorter than a digest", vec![7; 31]),
        ("empty", vec![]),
    ];
    for (name, bytes) in cases {
        for slot in TRUST_SLOTS {
            let mut s = MemStorage::new(1 << 16);
            s.write_meta(slot, &bytes).unwrap();
            let a = TrustAnchor::open(&s, &baseline()).unwrap();
            assert_eq!(a.active().version, 1, "{name}, slot {slot}");
        }
    }
}

#[test]
fn mem_storage_rejects_meta_slots_out_of_range() {
    let mut s = MemStorage::new(1 << 16);
    assert_eq!(s.read_meta(META_SLOTS), Err(StorageError::Io));
    assert_eq!(s.write_meta(META_SLOTS, b"x"), Err(StorageError::Io));
}

#[test]
fn a_slot_holds_the_store_as_it_was_signed() {
    let mut s = MemStorage::new(1 << 16);
    let mut a = TrustAnchor::open(&s, &baseline()).unwrap();
    let next = sign_store(&store_of(2, &[K1]), &[K1]);
    a.offer(&mut s, &next).unwrap();
    let slot = s.read_meta(TRUST_SLOTS[0]).unwrap().unwrap();
    let (bytes, sum) = slot.split_at(slot.len() - 32);
    assert_eq!(bytes, next);
    assert_eq!(sum, &Sha256::digest(&next)[..]);
}
