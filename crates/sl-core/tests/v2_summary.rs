//! The recorder's declared-loss summary on format 2: two copies in metadata slots 4 and 5, and
//! which record carries which gap.
use proptest::prelude::*;
use sl_core::mem_storage::MemStorage;
use sl_core::storage::Storage;
use sl_core::v2::gaps::Dated;
use sl_core::v2::summary::{Carried, MAX_CARRIED, Summary};
use sl_proto::record::{Gap, GapReason};

fn loss(class: u8, first: u64) -> Dated {
    let gap = Gap {
        reason: GapReason::BufferEvicted,
        lost_class: class,
        from_boot: 1,
        from_mono_ms: 5,
        to_mono_ms: 6,
        lost_first_seq: first,
        lost_records: 3,
    };
    Dated { end_boot: 1, gap }
}

/// The outage between `boot` and the next.
fn outage(boot: u32) -> Dated {
    let gap = Gap {
        reason: GapReason::PowerOff,
        lost_class: 0,
        from_boot: boot,
        from_mono_ms: 900,
        to_mono_ms: 40,
        lost_first_seq: 0,
        lost_records: 0,
    };
    Dated {
        end_boot: boot + 1,
        gap,
    }
}

fn carried(carrier_seq: u64, gap: Dated) -> Carried {
    Carried {
        carrier_seq,
        since_seq: carrier_seq,
        gap,
    }
}

#[test]
fn a_summary_round_trips() {
    let summary = Summary {
        generation: 7,
        gaps: vec![carried(3, loss(2, 0)), carried(9, outage(4))],
        owed: vec![loss(1, 50)],
    };
    assert_eq!(Summary::decode(&summary.encode()), Some(summary));
}

#[test]
fn an_empty_store_has_an_empty_summary() {
    assert_eq!(Summary::load(&MemStorage::new(1_000)), Summary::default());
}

#[test]
fn the_newest_copy_wins_and_a_torn_one_falls_back_to_the_other() {
    let mut storage = MemStorage::new(1_000);
    let mut summary = Summary::default();
    summary.add(1, &[loss(2, 0)]);
    summary.store(&mut storage).unwrap();
    let older = summary.clone();
    summary.add(2, &[loss(2, 10)]);
    summary.store(&mut storage).unwrap();
    assert_eq!(Summary::load(&storage), summary);

    // The newer copy is torn by a power cut part way through its next rewrite.
    let slot = 4 + (summary.generation % 2) as usize;
    let bytes = storage.read_meta(slot).unwrap().unwrap();
    storage.write_meta(slot, &bytes[..bytes.len() / 2]).unwrap();
    assert_eq!(Summary::load(&storage), older);

    // The next store goes to the slot the older copy does not hold.
    let mut next = Summary::load(&storage);
    next.add(3, &[outage(1)]);
    next.store(&mut storage).unwrap();
    assert_eq!(Summary::load(&storage), next);
    assert_eq!(storage.read_meta(slot).unwrap().unwrap(), next.encode());
}

#[test]
fn a_rotted_copy_is_not_read() {
    let mut summary = Summary::default();
    summary.add(4, &[loss(2, 0)]);
    let mut bytes = summary.encode();
    bytes[10] ^= 1;
    assert_eq!(Summary::decode(&bytes), None);
}

#[test]
fn an_entry_below_the_backup_mark_goes_and_one_at_it_stays() {
    let mut summary = Summary::default();
    summary.add(4, &[outage(1)]);
    summary.add(5, &[outage(2)]);
    summary.trim(5);
    assert_eq!(summary.gaps, [carried(5, outage(2))]);
}

#[test]
fn a_lost_range_gives_back_only_what_it_carried() {
    let mut summary = Summary::default();
    summary.add(4, &[outage(1), loss(1, 7)]);
    summary.add(6, &[outage(2)]);
    summary.add(9, &[outage(3)]);
    assert_eq!(summary.carried_in(4, 6), [outage(1), loss(1, 7)]);
    assert_eq!(summary.carried_in(5, 9), [outage(2)]);
    assert_eq!(summary.carried_in(10, 90), []);
}

#[test]
fn a_gap_said_again_still_belongs_to_the_older_record_too() {
    let mut summary = Summary::default();
    summary.add(4, &[outage(1)]);
    // The record at 9 says it again, but may never become durable.
    summary.add(9, &[outage(1)]);
    assert_eq!(summary.carried_in(4, 5), [outage(1)]);
    assert_eq!(summary.carried_in(9, 10), [outage(1)]);
    // Trying the same record again adds nothing.
    let once = summary.clone();
    summary.add(9, &[outage(1)]);
    assert_eq!(summary, once);
}

#[test]
fn past_the_bound_every_outage_is_still_covered() {
    let mut summary = Summary::default();
    for boot in 1..=40 {
        summary.add(u64::from(boot) * 10, &[outage(boot)]);
    }
    assert_eq!(summary.gaps.len(), MAX_CARRIED);
    for boot in 1..=40u64 {
        // Losing the record that declared it gives back a gap that covers it.
        let back = summary.carried_in(boot * 10, boot * 10 + 1);
        let wanted = outage(boot as u32);
        assert!(back.iter().any(|gap| gap.covers(&wanted)), "boot {boot}");
    }
}

proptest! {
    #[test]
    fn the_bound_never_drops_a_gap(
        adds in proptest::collection::vec((0u8..4, 0u64..300, 1u64..3), 1..120),
    ) {
        let (mut summary, mut carrier, mut all) = (Summary::default(), 0, Vec::new());
        for (class, at, step) in adds {
            carrier += step;
            let gap = if class == 3 { outage(at as u32) } else { loss(class, at) };
            summary.add(carrier, &[gap]);
            all.push((carrier, gap));
            prop_assert!(summary.gaps.len() <= MAX_CARRIED);
        }
        for (carrier, gap) in all {
            let back = summary.carried_in(carrier, carrier + 1);
            prop_assert!(back.iter().any(|b| b.covers(&gap)), "{:?} at {}", gap, carrier);
        }
        prop_assert_eq!(Summary::decode(&summary.encode()), Some(summary));
    }

    #[test]
    fn arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..300), head in any::<bool>()) {
        let mut raw = raw;
        if head {
            let mut framed = b"SLG2".to_vec();
            framed.append(&mut raw);
            let crc = crc32fast::hash(&framed);
            framed.extend_from_slice(&crc.to_le_bytes());
            raw = framed;
        }
        let _ = Summary::decode(&raw);
    }
}
