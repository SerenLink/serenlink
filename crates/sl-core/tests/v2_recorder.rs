//! The recorder on format 2 (spec 4.2): what it seals, when, and what goes in. The first two parts
//! are ported from the v1 recorder's tests; what format 2 adds follows.
mod common;

use common::rig::*;
use proptest::prelude::*;
use sl_core::mem_storage::MemStorage;
use sl_core::storage::{Storage, StorageError};
use sl_core::v2::log::{DECLARATION_RESERVE, DurableLog, LostRange, Recovery};
use sl_core::v2::recorder::{EntryError, Recorder, RecorderConfig, Restart, Sealed};
use sl_proto::ids::Class;
use sl_proto::record::{AnchorSource, Gap, GapReason};
use sl_proto::v2::block::{Define, Entry, Leap, MAX_ATTACHMENTS, MAX_BLOB, TimeAnchor};
use sl_proto::v2::frame::block_hash;
use sl_proto::value::{Value, ValueType};

/// Room for `bytes` of ordinary frames, above the declaration reserve.
fn log_with_room(bytes: u64) -> DurableLog<MemStorage> {
    open(bytes + DECLARATION_RESERVE)
}

#[test]
fn blocks_seal_on_their_class_interval() {
    let mut log = open(100_000);
    let mut rec = Recorder::new(RecorderConfig::default(), 3);
    let mut sealed = Vec::new();
    rec.sample(Class::P0, &def(1, ValueType::F64), true, 0, Value::F64(1.0));
    rec.sample(
        Class::P1,
        &def(2, ValueType::F64),
        true,
        1_000,
        Value::F64(2.0),
    );

    rec.tick(4_999, &mut log, &mut sealed).unwrap();
    assert!(sealed.is_empty());
    rec.tick(5_000, &mut log, &mut sealed).unwrap();
    assert_eq!(
        sealed.iter().map(|s| s.class).collect::<Vec<_>>(),
        [Class::P0]
    );
    rec.tick(5_999, &mut log, &mut sealed).unwrap();
    assert_eq!(sealed.len(), 1);
    rec.tick(6_000, &mut log, &mut sealed).unwrap();
    assert_eq!(
        sealed.iter().map(|s| s.class).collect::<Vec<_>>(),
        [Class::P0, Class::P1]
    );
}

#[test]
fn a_sealed_block_matches_what_the_log_holds() {
    let mut log = open(100_000);
    let mut rec = Recorder::new(
        RecorderConfig {
            table_version: 14,
            ..RecorderConfig::default()
        },
        3,
    );
    let mut sealed = Vec::new();
    rec.sample(
        Class::P0,
        &def(1, ValueType::F64),
        true,
        10,
        Value::F64(1.0),
    );
    rec.sample(
        Class::P0,
        &def(1, ValueType::F64),
        true,
        20,
        Value::F64(1.5),
    );
    rec.flush(20, &mut log, &mut sealed).unwrap();

    let frame = &log.read_all(Class::P0).unwrap()[0];
    assert_eq!(
        sealed,
        [Sealed {
            class: Class::P0,
            first_seq: 0,
            count: 3,
            hash: block_hash(&frame.block)
        }]
    );
    assert_eq!((frame.header.count, frame.header.hash), (3, sealed[0].hash));
    let block = decode(&frame.block);
    assert_eq!((block.boot_id, block.table_version), (3, 14));
    assert_eq!(block.columns[0].samples.len(), 2);
}

#[test]
fn a_signal_is_defined_once_in_each_class_that_uses_it() {
    let mut log = open(100_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    let d = def(1, ValueType::F64);
    for t in 0..3 {
        rec.sample(Class::P0, &d, true, t, Value::F64(1.0));
        rec.sample(Class::P1, &d, true, t, Value::F64(1.0));
        rec.tick(t, &mut log, &mut sealed).unwrap();
    }
    for class in [Class::P0, Class::P1] {
        let defines: Vec<usize> = blocks(&log, class)
            .iter()
            .map(|b| b.defines.len())
            .collect();
        assert_eq!(defines, [1, 0, 0]);
    }
}

#[test]
fn a_large_block_seals_before_its_interval() {
    let mut log = open(1_000_000);
    let mut rec = Recorder::new(
        RecorderConfig {
            max_block_bytes: 1_000,
            ..RecorderConfig::default()
        },
        1,
    );
    let mut sealed = Vec::new();
    for t in 0..200 {
        rec.sample(Class::P1, &def(1, ValueType::F64), true, t, Value::F64(1.0));
    }
    rec.tick(200, &mut log, &mut sealed).unwrap();
    // 154 for the first sample with its definition, 104 for the first of each later block, 20
    // for every other: 43, then 45 a block. The last 22 stay open.
    assert_eq!(sealed.len(), 4);
}

#[test]
fn anchors_travel_in_the_first_class() {
    let mut log = open(100_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.anchor(anchor(5));
    rec.tick(5, &mut log, &mut sealed).unwrap();
    assert_eq!(blocks(&log, Class::P0)[0].anchors.len(), 1);
    assert!(blocks(&log, Class::P1).is_empty());
}

#[test]
fn a_full_store_evicts_the_lowest_class_and_records_the_gap() {
    let mut log = log_with_room(2_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    let raw = def(9, ValueType::Blob);
    let mut t = 0;
    while log.used() + 400 < 2_000 {
        rec.sample(Class::P2, &raw, true, t, Value::Blob(vec![0; 200]));
        rec.tick(t, &mut log, &mut sealed).unwrap();
        t += 1;
    }
    assert_eq!(log.first_retained_seq(Class::P2).unwrap(), 0);

    let position = def(1, ValueType::Blob);
    rec.sample(Class::P0, &position, true, t, Value::Blob(vec![1; 600]));
    rec.tick(t, &mut log, &mut sealed).unwrap();
    assert!(
        log.first_retained_seq(Class::P2).unwrap() > 0,
        "raw capture should have been evicted"
    );

    // The loss is declared in P0, which is evicted last, not in the class that lost data,
    // and before the block that needed the room.
    let p0 = blocks(&log, Class::P0);
    assert_eq!(p0.len(), 2);
    assert!(!p0[0].gaps.is_empty());
    assert!(
        p0[0]
            .gaps
            .iter()
            .all(|g| g.reason == GapReason::BufferEvicted
                && g.lost_class == 2
                && g.lost_records > 0)
    );
    assert_eq!(p0[1].columns.len(), 1, "then the block itself");
}

#[test]
fn a_lower_class_never_evicts_a_higher_one() {
    let mut log = log_with_room(1_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    let position = def(1, ValueType::F64);
    let mut t = 0;
    while log.used() + 300 < 1_000 {
        rec.sample(Class::P0, &position, true, t, Value::F64(1.0));
        rec.tick(t, &mut log, &mut sealed).unwrap();
        t += 1;
    }
    let kept = log.read_all(Class::P0).unwrap().len();
    sealed.clear();

    rec.sample(
        Class::P2,
        &def(9, ValueType::Blob),
        true,
        t,
        Value::Blob(vec![0; 600]),
    );
    rec.tick(t, &mut log, &mut sealed).unwrap();

    // Only the declaration of the dropped block was sealed, from the reserve; nothing in
    // P0 was evicted for it.
    assert_eq!(
        sealed.iter().map(|s| s.class).collect::<Vec<_>>(),
        [Class::P0]
    );
    assert_eq!(log.first_retained_seq(Class::P0).unwrap(), 0);
    assert_eq!(log.read_all(Class::P0).unwrap().len(), kept + 1);
    assert!(log.read_all(Class::P2).unwrap().is_empty());
    // The dropped block's two sequence numbers (definition and sample) are used up, and
    // the loss is declared against exactly that range.
    assert_eq!(log.next_seq(Class::P2), 2);
    let gap = blocks(&log, Class::P0).pop().unwrap().gaps[0];
    assert_eq!(
        (gap.lost_class, gap.lost_first_seq, gap.lost_records),
        (2, 0, 2)
    );
}

#[test]
fn a_definition_lost_to_eviction_is_written_again() {
    let mut log = log_with_room(20_000);
    // P0 stays open, so its only frames are declarations.
    let cfg = RecorderConfig {
        seal_ms: 0,
        ..RecorderConfig::default()
    };
    let mut rec = Recorder::new(cfg, 1);
    let mut sealed = Vec::new();
    let depth = def(2, ValueType::F64);
    let mut owed = false;
    for t in 0..200 {
        rec.sample(Class::P1, &depth, true, t, Value::F64(4.2));
        rec.tick(t, &mut log, &mut sealed).unwrap();
        let held = blocks(&log, Class::P1);
        if owed {
            assert_eq!(
                held.last().unwrap().defines.len(),
                1,
                "not defined again after eviction, t={t}"
            );
        }
        owed = held.iter().all(|b| b.defines.is_empty());
    }
    assert!(
        log.first_retained_seq(Class::P1).unwrap() > 0,
        "the test must evict"
    );
}

#[test]
fn a_block_too_big_for_the_store_is_dropped_without_emptying_it() {
    let mut log = log_with_room(1_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    let position = def(1, ValueType::F64);
    for t in 0..4 {
        rec.sample(Class::P0, &position, true, t, Value::F64(1.0));
        rec.tick(t, &mut log, &mut sealed).unwrap();
    }
    let kept = log.read_all(Class::P0).unwrap().len();
    let next = log.next_seq(Class::P0);
    sealed.clear();

    rec.sample(
        Class::P0,
        &def(8, ValueType::Blob),
        true,
        4,
        Value::Blob(vec![0; 5_000]),
    );
    rec.tick(4, &mut log, &mut sealed).unwrap();

    assert_eq!(sealed.len(), 1, "only the declaration of the loss");
    assert_eq!(log.first_retained_seq(Class::P0).unwrap(), 0);
    assert_eq!(
        log.read_all(Class::P0).unwrap().len(),
        kept + 1,
        "nothing may be evicted for a block that cannot fit"
    );
    // Two numbers for the dropped block, one for the gap that declares it.
    assert_eq!(log.next_seq(Class::P0), next + 3);
}

#[test]
fn a_block_too_large_for_the_format_is_dropped_and_reported() {
    // One megabyte is the most a frame may carry. Appending more would write a frame that
    // every reader takes for corruption: durable according to the recorder, and gone.
    let mut log = open(16 << 20);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.sample(
        Class::P2,
        &def(9, ValueType::Blob),
        true,
        1,
        Value::Blob(vec![0x5a; 1_200_000]),
    );
    rec.tick(1, &mut log, &mut sealed).unwrap();

    assert_eq!(
        sealed.iter().map(|s| s.class).collect::<Vec<_>>(),
        [Class::P0]
    );
    assert!(log.read_all(Class::P2).unwrap().is_empty());
    assert_eq!(log.next_seq(Class::P2), 2);
    assert_eq!(
        log.used(),
        log.storage().end(Class::P0),
        "only the declaration is stored"
    );
    let gap = blocks(&log, Class::P0).pop().unwrap().gaps[0];
    assert_eq!(
        (gap.lost_class, gap.lost_first_seq, gap.lost_records),
        (2, 0, 2)
    );
}

#[test]
fn a_failed_write_loses_the_block_but_not_the_record_of_it() {
    let mut log = open(100_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    let depth = def(5, ValueType::F64);
    rec.sample(Class::P1, &depth, true, 1, Value::F64(4.2));
    log.storage_mut().cut_power_after(10);
    assert_eq!(rec.tick(1, &mut log, &mut sealed), Err(StorageError::Io));
    assert!(sealed.is_empty());

    // The storage works again, as after a failed flash write. The block is gone; its two
    // sequence numbers are not reused, the definition goes out again, and the declaration
    // that could not be written then is written now, first.
    log.storage_mut().power_on();
    rec.sample(Class::P1, &depth, true, 2, Value::F64(4.3));
    rec.tick(2, &mut log, &mut sealed).unwrap();

    let frames = log.read_all(Class::P1).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].header.first_seq, 2);
    assert_eq!(blocks(&log, Class::P1)[0].defines.len(), 1);
    let gap = blocks(&log, Class::P0)[0].gaps[0];
    assert_eq!(
        (
            gap.reason,
            gap.lost_class,
            gap.lost_first_seq,
            gap.lost_records
        ),
        (GapReason::BufferEvicted, 1, 0, 2)
    );
}

#[test]
fn corruption_found_at_open_is_reported_to_the_server() {
    let mut log = open(100_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    let recovery = Recovery {
        corrupt: vec![LostRange {
            class: Class::P1,
            first_seq: 4,
            count: 2,
        }],
        ..Recovery::default()
    };
    rec.start(&recovery, Restart::PowerCut, 50, &mut log, &mut sealed)
        .unwrap();
    assert_eq!(
        blocks(&log, Class::P0)[0].gaps,
        [Gap {
            reason: GapReason::Corrupt,
            lost_class: 1,
            from_boot: 1,
            from_mono_ms: 50,
            to_mono_ms: 50,
            lost_first_seq: 4,
            lost_records: 2,
        }]
    );
}

fn anchor(mono_ms: u64) -> TimeAnchor {
    TimeAnchor {
        mono_ms,
        utc_ms: 1_794_487_144_000,
        source: AnchorSource::Gnss,
        quality: 2,
        valid: true,
        leap: Leap::None,
    }
}

/// A recorder that seals only on size.
fn by_size(max_block_bytes: usize) -> Recorder {
    Recorder::new(
        RecorderConfig {
            seal_ms: u64::MAX,
            max_block_bytes,
            ..RecorderConfig::default()
        },
        1,
    )
}

/// Whether one tick seals what `fill` recorded, with the size limit at `limit`.
fn seals_at(limit: usize, fill: impl Fn(&mut Recorder)) -> bool {
    let mut log = open(1 << 20);
    let mut rec = by_size(limit);
    fill(&mut rec);
    let mut sealed = Vec::new();
    rec.tick(1, &mut log, &mut sealed).unwrap();
    !sealed.is_empty()
}

/// Seals at exactly `estimate` bytes and not one byte later.
fn assert_estimate(estimate: usize, fill: impl Fn(&mut Recorder)) {
    assert!(seals_at(estimate, &fill), "should seal at {estimate}");
    assert!(
        !seals_at(estimate + 1, &fill),
        "should not seal at {}",
        estimate + 1
    );
}

#[test]
fn a_definition_and_a_sample_are_estimated_from_the_path_and_unit() {
    // 48 for the block, 48 per definition plus its path and unit, 36 per column, 20 per sample.
    let d = Define {
        path: "a.path.of.17bytes".into(),
        unit: "kn".into(),
        ..def(1, ValueType::F64)
    };
    assert_estimate(48 + 48 + 17 + 2 + 36 + 20, |rec| {
        rec.sample(Class::P1, &d, true, 0, Value::F64(1.0));
    });
    // A second sample of a defined signal adds only the sample.
    assert_estimate(48 + 48 + 17 + 2 + 36 + 20 + 20, |rec| {
        rec.sample(Class::P1, &d, true, 0, Value::F64(1.0));
        rec.sample(Class::P1, &d, true, 0, Value::F64(2.0));
    });
}

#[test]
fn a_blob_sample_is_estimated_with_its_length() {
    let d = def(1, ValueType::Blob);
    assert_estimate(48 + 48 + 2 + 36 + 20 + 300, |rec| {
        rec.sample(Class::P2, &d, true, 0, Value::Blob(vec![0; 300]));
    });
}

/// The name is v1's. An anchor of format 2 is larger, by its two flags and a wider time.
#[test]
fn an_anchor_is_estimated_at_twenty_bytes() {
    let anchor = anchor(0);
    assert_estimate(48 + 25, |rec| rec.anchor(anchor));
    assert_estimate(48 + 50, |rec| {
        rec.anchor(anchor);
        rec.anchor(anchor);
    });
}

/// Every declaration in P0, oldest first, as `(lost_class, first, count)` per gap.
fn declarations(log: &DurableLog<MemStorage>) -> Vec<Vec<(u8, u64, u64)>> {
    log.read_all(Class::P0)
        .unwrap()
        .iter()
        .map(|frame| {
            decode(&frame.block)
                .gaps
                .iter()
                .map(|g| {
                    assert_eq!(g.reason, GapReason::BufferEvicted);
                    (g.lost_class, g.lost_first_seq, g.lost_records)
                })
                .collect()
        })
        .collect()
}

#[test]
fn consecutive_evictions_from_one_class_are_reported_as_one_gap() {
    let mut log = log_with_room(1_000);
    let mut rec = eager(1);
    // Three P2 frames: sequences 0..2 (definition and sample), 2 and 3.
    for t in 0..3 {
        put(&mut rec, &mut log, Class::P2, t, 150);
    }
    assert_eq!(log.read_all(Class::P2).unwrap().len(), 3);
    // A P1 block that needs the room of at least two of them.
    put(&mut rec, &mut log, Class::P1, 3, 500);
    let evicted = log.first_retained_seq(Class::P2).unwrap();
    assert!(
        evicted >= 3,
        "the test must evict at least two frames, evicted to {evicted}"
    );

    assert_eq!(declarations(&log), [vec![(2, 0, evicted)]]);
}

#[test]
fn evictions_from_different_classes_are_not_merged_even_when_their_ranges_touch() {
    // Records: A about 435 bytes, B 271, C 772, D 185, E 221; a declaration of one gap about
    // 171.
    let mut log = log_with_room(1_440);
    let mut rec = eager(1);

    // P1: A = 0..2, B = 2. Then C, which evicts A while P2 is still empty.
    put(&mut rec, &mut log, Class::P1, 0, 250);
    put(&mut rec, &mut log, Class::P1, 1, 100);
    put(&mut rec, &mut log, Class::P1, 2, 600);
    assert_eq!(
        log.first_retained_seq(Class::P1).unwrap(),
        2,
        "A alone is evicted"
    );
    // P2: D = 0..2, which fits beside A's declaration.
    put(&mut rec, &mut log, Class::P2, 3, 10);
    assert_eq!(log.read_all(Class::P2).unwrap().len(), 1);
    // E needs room: D goes first (0..2 of P2), then B (2 of P1), which starts where D ended.
    put(&mut rec, &mut log, Class::P1, 4, 50);
    assert!(log.read_all(Class::P2).unwrap().is_empty());
    assert_eq!(
        log.first_retained_seq(Class::P1).unwrap(),
        3,
        "B is evicted too"
    );

    assert_eq!(
        declarations(&log),
        [vec![(1, 0, 2)], vec![(1, 2, 1), (2, 0, 2)]]
    );
}

// What format 2 adds

#[test]
fn a_changed_define_seals_the_block_first() {
    let (mut log, mut rec) = rig(1 << 20);
    let knots = Define {
        unit: "kn".into(),
        ..speed()
    };
    rec.sample(Class::P1, &speed(), false, 0, Value::F64(1.0));
    rec.sample(Class::P1, &knots, false, 1, Value::F64(1.0));
    rec.flush(10, &mut log, &mut vec![]).unwrap();
    let units: Vec<_> = blocks(&log, Class::P1)
        .iter()
        .map(|b| b.defines[0].unit.clone())
        .collect();
    assert_eq!(units, ["m/s", "kn"]);
}

#[test]
fn a_lost_block_brings_back_its_define_and_its_value() {
    let (mut log, mut rec) = rig(16_384);
    rec.sample(Class::P2, &speed(), false, 0, Value::F64(1.0));
    rec.flush(10, &mut log, &mut vec![]).unwrap();
    fill_p0_until_p2_is_gone(&mut rec, &mut log);
    rec.sample(Class::P2, &speed(), false, 20, Value::F64(1.0)); // unchanged, well within the heartbeat
    log.ack(Class::P0, log.next_seq(Class::P0), log.next_seq(Class::P0))
        .unwrap();
    rec.flush(30, &mut log, &mut vec![]).unwrap();
    let last = blocks(&log, Class::P2).pop().unwrap();
    assert_eq!((last.defines.len(), last.record_count()), (1, 2));
}

#[test]
fn an_entry_past_the_format_s_limits_never_reaches_a_block() {
    let (mut log, mut rec) = rig(1 << 20);
    assert_eq!(
        rec.entry(note(&"x".repeat(1_025))),
        Err(EntryError::TextTooLong)
    );
    rec.entry(note("engine serviced")).unwrap();
    rec.flush(10, &mut log, &mut vec![]).unwrap();
    assert_eq!(blocks(&log, Class::P0)[0].entries.len(), 1);
}

#[test]
fn an_entry_with_too_many_attachments_is_refused() {
    let (_, mut rec) = rig(1 << 20);
    let entry = |attachments| Entry {
        attachments: vec![[1; 32]; attachments],
        ..note("photos")
    };
    assert_eq!(
        rec.entry(entry(MAX_ATTACHMENTS + 1)),
        Err(EntryError::TooManyAttachments)
    );
    rec.entry(entry(MAX_ATTACHMENTS)).unwrap();
}

/// How many samples of `values`, one a second, are recorded.
fn recorded(position: bool, values: &[f64]) -> usize {
    let (mut log, mut rec) = rig(1 << 20);
    for (t, value) in (0u64..).zip(values) {
        rec.sample(Class::P1, &speed(), position, t * 1_000, Value::F64(*value));
    }
    rec.flush(1_000_000, &mut log, &mut vec![]).unwrap();
    let blocks = blocks(&log, Class::P1);
    blocks
        .iter()
        .flat_map(|b| &b.columns)
        .map(|c| c.samples.len())
        .sum()
}

#[test]
fn a_sample_that_says_nothing_new_is_not_recorded() {
    assert_eq!(recorded(false, &[1.0, 1.0, 1.0, 2.0, 2.0, 1.0]), 3);
    // `speed` has a heartbeat of a minute: at 0, 60 and 120 s.
    assert_eq!(recorded(false, &[1.0; 121]), 3);
    assert_eq!(
        recorded(true, &[1.0; 121]),
        121,
        "a position is always recorded"
    );
}

/// The format has no blob over 16 KiB. One is dropped and declared, and costs nothing else.
#[test]
fn a_blob_too_long_for_the_format_costs_only_itself() {
    let (mut log, mut rec) = rig(1 << 20);
    let raw = def(3, ValueType::Blob);
    rec.sample(Class::P2, &speed(), false, 0, Value::F64(1.0));
    rec.sample(Class::P2, &raw, false, 1, Value::Blob(vec![1; MAX_BLOB]));
    rec.sample(
        Class::P2,
        &raw,
        false,
        2,
        Value::Blob(vec![2; MAX_BLOB + 1]),
    );
    rec.sample(Class::P2, &raw, false, 3, Value::Blob(vec![3; 10]));
    rec.sample(Class::P2, &speed(), false, 4, Value::F64(2.0));
    rec.flush(10, &mut log, &mut vec![]).unwrap();

    let blocks = blocks(&log, Class::P2);
    let count = |id| {
        let columns = blocks.iter().flat_map(|b| &b.columns);
        let samples = columns
            .filter(|c| c.local_id == id)
            .map(|c| c.samples.len());
        samples.sum::<usize>()
    };
    assert_eq!((count(1), count(3)), (2, 2));
    let gaps = gaps_in(&log);
    assert_eq!(gaps.len(), 1);
    assert_eq!((gaps[0].1.lost_class, gaps[0].1.lost_records), (2, 1));
}

/// A sample of any kind, as `(signal, value, milliseconds since the last)`.
fn any_sample() -> impl Strategy<Value = (u32, Value, u64)> {
    let value = prop_oneof![
        4 => any::<f64>().prop_map(|v| (1, Value::F64(v))),
        4 => any::<i64>().prop_map(|v| (2, Value::I64(v))),
        1 => any::<bool>().prop_map(|v| (3, Value::Bool(v))),
        1 => prop::collection::vec(any::<u8>(), 0..300).prop_map(|v| (4, Value::Blob(v))),
        1 => any::<f32>().prop_map(|v| (5, Value::F32(v))),
    ];
    let step = prop_oneof![0u64..2_000, 0u64..1 << 54];
    (value, step).prop_map(|((id, value), step)| (id, value, step))
}

proptest! {
    /// A block closes before it would outgrow the limit, so an estimate that were too low would
    /// show as a block of several records over it.
    #[test]
    fn an_encoded_block_is_never_longer_than_its_estimate(
        samples in prop::collection::vec(any_sample(), 1..400),
        others in prop::collection::vec((0usize..1_024, 0usize..=8), 0..20),
        max_block_bytes in 300usize..3_000,
        text in 0usize..200,
    ) {
        let cfg = RecorderConfig { max_block_bytes, table_version: u32::MAX, ..RecorderConfig::default() };
        let mut rec = Recorder::new(cfg, u32::MAX);
        let mut log = open(1 << 24);
        let mut now = 1 << 50;
        let mut others = others.into_iter();
        for (id, value, step) in samples {
            now += step;
            let def = Define {
                local_id: u32::MAX - id,
                stable_key: u64::MAX,
                source: u64::MAX,
                heartbeat_ms: u32::MAX,
                path: "p".repeat(text + 1),
                scale: Some(-3),
                ..def(id, value.value_type())
            };
            rec.sample(Class::P0, &def, true, now, value);
            if let Some((text, attachments)) = others.next() {
                rec.anchor(TimeAnchor { utc_ms: u64::MAX, ..anchor(now) });
                let entry = Entry {
                    mono_ms: now,
                    utc_ms: u64::MAX,
                    attachments: vec![[7; 32]; attachments],
                    ..note(&"x".repeat(text))
                };
                rec.entry(entry).unwrap();
            }
        }
        rec.flush(now, &mut log, &mut vec![]).unwrap();
        for record in log.read_all(Class::P0).unwrap() {
            let block = decode(&record.block);
            let samples: usize = block.columns.iter().map(|c| c.samples.len()).sum();
            let items = samples + block.anchors.len() + block.entries.len();
            prop_assert!(items == 1 || record.block.len() <= max_block_bytes);
            prop_assert_eq!(record.header.count, block.record_count());
        }
    }
}

/// The same of blocks filled with the widest of one kind of record, where no other hides an
/// estimate that is a little low.
#[test]
fn the_widest_records_stay_within_their_estimates() {
    let widest = |local_id: u32| Define {
        local_id: u32::MAX - local_id,
        stable_key: u64::MAX,
        path: "p".into(),
        source: u64::MAX,
        scale: Some(-3),
        heartbeat_ms: u32::MAX,
        ..def(0, ValueType::F64)
    };
    // Times that swing as far as they can, and values that share no bits.
    let time = |n: u64| if n.is_multiple_of(2) { u64::MAX - n } else { n };
    let value = |n: u64| Value::F64(f64::from_bits(n.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
    let fill = |record: &dyn Fn(&mut Recorder, u64)| {
        let mut rec = by_size(16 * 1024);
        let mut log = open(1 << 24);
        for n in 0..2_000 {
            record(&mut rec, n);
        }
        rec.flush(0, &mut log, &mut vec![]).unwrap();
        let records = log.read_all(Class::P0).unwrap();
        assert!(records.len() > 1);
        records.iter().map(|r| r.block.len()).max().unwrap()
    };
    let samples = fill(&|rec, n| rec.sample(Class::P0, &widest(0), true, time(n), value(n)));
    let signals = fill(&|rec, n| {
        rec.sample(Class::P0, &widest(n as u32), true, time(n), value(n));
    });
    let anchors = fill(&|rec, n| {
        rec.anchor(TimeAnchor {
            utc_ms: u64::MAX,
            quality: u8::MAX,
            ..anchor(time(n))
        });
    });
    let entries = fill(&|rec, n| {
        let entry = Entry {
            mono_ms: time(n),
            utc_ms: u64::MAX,
            attachments: vec![[1; 32]],
            ..note(&"x".repeat(300))
        };
        rec.entry(entry).unwrap();
    });
    for (what, longest) in [
        ("samples", samples),
        ("signals", signals),
        ("anchors", anchors),
        ("entries", entries),
    ] {
        assert!(longest <= 16 * 1024, "a block of {what} takes {longest}");
    }
}
