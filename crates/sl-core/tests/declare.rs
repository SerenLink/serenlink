//! Declare before destroy on format 2 (spec 4.1, 4.2): no record goes before a durable gap
//! declares it, and no gap goes before another carries it. The first two parts are ported from the
//! v1 recorder's tests; what format 2 adds follows.
mod common;

use core::cell::{Cell, RefCell};

use common::rig::*;
use sl_core::log::{DECLARATION_RESERVE, DurableLog, LostRange, Recovery};
use sl_core::mem_storage::MemStorage;
use sl_core::record::{HEADER_LEN, OVERHEAD, build};
use sl_core::recorder::{DECLARATION_MAX, Recorder, Restart};
use sl_core::storage::{Storage, StorageError};
use sl_core::summary::Summary;
use sl_proto::block::{Block, Entry, Leap, TimeAnchor};
use sl_proto::ids::Class;
use sl_proto::record::{AnchorSource, Gap, GapReason};
use sl_proto::value::{Value, ValueType};

/// `MemStorage` that writes down every append and trim, in order.
struct Recording<'a> {
    inner: MemStorage,
    ops: &'a RefCell<Vec<String>>,
}

impl Storage for Recording<'_> {
    fn capacity(&self) -> u64 {
        self.inner.capacity()
    }
    fn start(&self, class: Class) -> u64 {
        self.inner.start(class)
    }
    fn end(&self, class: Class) -> u64 {
        self.inner.end(class)
    }
    fn append(&mut self, class: Class, data: &[u8]) -> Result<(), StorageError> {
        self.ops.borrow_mut().push(format!("append {class:?}"));
        self.inner.append(class, data)
    }
    fn read(&self, class: Class, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.inner.read(class, offset, buf)
    }
    fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
        self.ops.borrow_mut().push(format!("trim {class:?}"));
        self.inner.trim_front(class, new_start)
    }
    fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
        self.inner.truncate(class, new_end)
    }
    fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.read_meta(slot)
    }
    fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
        self.inner.write_meta(slot, data)
    }
}

#[test]
fn an_eviction_is_declared_before_anything_is_trimmed() {
    let ops = RefCell::new(Vec::new());
    let storage = Recording {
        inner: MemStorage::new(1_000 + DECLARATION_RESERVE),
        ops: &ops,
    };
    let (mut log, _) = DurableLog::open(storage).unwrap();
    let mut rec = eager(1);
    for t in 0..3 {
        put(&mut rec, &mut log, Class::P2, t, 200);
    }
    ops.borrow_mut().clear();
    let sealed = put(&mut rec, &mut log, Class::P1, 3, 400);

    let ops = ops.borrow().clone();
    assert_eq!(
        ops,
        ["append P0", "trim P2", "append P1"],
        "declare, destroy, write"
    );
    assert_eq!(sealed.len(), 2);
    assert_eq!(
        sealed[0].class,
        Class::P0,
        "the declaration is reported like any block"
    );
    assert!(is_declared(&log, Class::P2, 0));
}

#[test]
fn the_reserve_is_only_for_declarations() {
    let mut log = open(1_000 + DECLARATION_RESERVE);
    let frame = 1_000 - OVERHEAD;
    log.append(Class::P1, 1, 0, 1, &vec![1; frame]).unwrap();
    assert_eq!(
        log.append(Class::P1, 1, 0, 1, b"x"),
        Err(StorageError::Full)
    );
    let declaration = vec![0; DECLARATION_RESERVE as usize - OVERHEAD];
    assert_eq!(
        log.append_declaration(1, 0, 1, &declaration)
            .unwrap()
            .first_seq,
        0
    );
    assert_eq!(log.used(), 1_000 + DECLARATION_RESERVE);
}

#[test]
fn eviction_makes_progress_at_the_smallest_capacity() {
    // Room for one ordinary frame of this size beside one declaration. P0 is the hard case:
    // it evicts its own frames, earlier declarations among them, and carries their gaps.
    let mut rec = eager(1);
    let mut log = open(400 + 300 + DECLARATION_RESERVE);
    for t in 0..50 {
        let sealed = put(&mut rec, &mut log, Class::P0, t, 200);
        // The block itself, not only a declaration of its loss, is the newest frame.
        let newest = log.read_all(Class::P0).unwrap().pop().unwrap();
        assert!(newest.block.len() > 200, "tick {t} dropped its block");
        assert_eq!(
            Some(newest.header.first_seq),
            sealed.last().map(|s| s.first_seq)
        );
    }
    let first = log.first_retained_seq(Class::P0).unwrap();
    for seq in 0..first {
        assert!(
            is_declared(&log, Class::P0, seq),
            "P0 {seq} lost without a gap"
        );
    }
}

#[test]
fn gaps_are_carried_forward_through_a_chain_of_p0_evictions() {
    let mut rec = eager(1);
    let mut log = open(2_000 + DECLARATION_RESERVE);
    // P2 and P1 fill up and are evicted, then P0 alone evicts its own frames, including the
    // declarations that name those losses.
    for t in 0..10 {
        put(&mut rec, &mut log, Class::P2, t, 150);
        put(&mut rec, &mut log, Class::P1, t, 150);
    }
    for t in 10..200 {
        put(&mut rec, &mut log, Class::P0, t, 120);
    }
    assert!(
        log.first_retained_seq(Class::P0).unwrap() > 20,
        "P0 evicted its own frames"
    );
    for class in Class::ALL {
        let first = log.first_retained_seq(class).unwrap();
        for seq in 0..first {
            assert!(
                is_declared(&log, class, seq),
                "{class:?} {seq} lost without a held gap"
            );
        }
    }
}

#[test]
fn rot_found_at_run_time_blocks_the_trim_until_declared() {
    let mut log = open(100_000);
    for k in 0..3u8 {
        log.append(Class::P1, 1, 0, 1, &[k; 100]).unwrap();
    }
    let second_payload = (OVERHEAD + 100 + HEADER_LEN + 10) as u64;
    log.storage_mut().corrupt(Class::P1, second_payload);

    // Upload what reads: frames 0 and 2. The server's marks pass the rotted frame.
    while let Some(frame) = peek(&mut log, Class::P1) {
        log.mark_sent(Class::P1, frame.end_seq()).unwrap();
    }
    let rot = LostRange {
        class: Class::P1,
        first_seq: 1,
        count: 1,
    };
    assert_eq!(log.undeclared(), [rot]);
    log.ack(Class::P1, 3, 3).unwrap();
    assert_eq!(
        log.first_retained_seq(Class::P1).unwrap(),
        1,
        "kept from the rot on"
    );

    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.tick(5, &mut log, &mut sealed).unwrap();
    assert_eq!(sealed.len(), 1, "one declaration");
    assert!(log.undeclared().is_empty());
    let block = decode(&log.read_all(Class::P0).unwrap()[0].block);
    assert_eq!(block.gaps[0].reason, GapReason::Corrupt);
    assert_eq!(
        (block.gaps[0].lost_first_seq, block.gaps[0].lost_records),
        (1, 1)
    );

    log.ack(Class::P1, 3, 3).unwrap();
    assert_eq!(log.first_retained_seq(Class::P1).unwrap(), 3);
}

#[test]
fn open_keeps_a_rotted_tail_frame_and_moves_past_it() {
    let mut log = open(100_000);
    for k in 0..2u8 {
        log.append(Class::P2, 1, 0, 2, &[k; 100]).unwrap();
    }
    let end = log.storage().end(Class::P2);
    // The last byte of the block. Rot in the trailer behind it loses nothing.
    let trailer = (OVERHEAD - HEADER_LEN) as u64;
    log.storage_mut().corrupt(Class::P2, end - trailer - 1);

    let (mut log, recovery) = reopen(log);
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(
        recovery.corrupt,
        [LostRange {
            class: Class::P2,
            first_seq: 2,
            count: 2
        }]
    );
    assert_eq!(log.storage().end(Class::P2), end, "kept on disk");
    assert_eq!(log.append(Class::P2, 1, 0, 1, b"x").unwrap().first_seq, 4);
}

#[test]
fn open_repairs_one_flipped_bit_in_a_tail_header_to_find_what_was_lost() {
    let mut log = open(100_000);
    log.append(Class::P1, 1, 0, 3, &[1; 100]).unwrap();
    let newest = log.storage().end(Class::P1);
    log.append(Class::P1, 1, 0, 5, &[2; 100]).unwrap();
    // The magic byte of the newest frame; the metadata was never written.
    log.storage_mut().corrupt(Class::P1, newest);

    let (mut log, recovery) = reopen(log);
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(
        recovery.corrupt,
        [LostRange {
            class: Class::P1,
            first_seq: 3,
            count: 5
        }]
    );
    assert_eq!(log.append(Class::P1, 1, 0, 1, b"x").unwrap().first_seq, 8);
}

#[test]
fn open_still_truncates_a_torn_write() {
    let mut log = open(100_000);
    log.append(Class::P0, 1, 0, 1, &[1; 100]).unwrap();
    let frame = build(1, 0, 1, 1, [0; 32], [2; 32], &[2; 100]).1;
    log.storage_mut()
        .append(Class::P0, &frame[..HEADER_LEN + 40])
        .unwrap();

    let (mut log, recovery) = reopen(log);
    assert_eq!(recovery.truncated_bytes, [(HEADER_LEN + 40) as u64, 0, 0]);
    assert!(recovery.corrupt.is_empty());
    assert_eq!(
        log.append(Class::P0, 1, 0, 1, b"x").unwrap().first_seq,
        1,
        "never written, so reused"
    );
}

#[test]
fn recovery_is_declared_at_boot_and_then_trimmed_normally() {
    let mut log = open(100_000);
    for k in 0..3u8 {
        log.append(Class::P1, 1, 0, 1, &[k; 100]).unwrap();
    }
    log.storage_mut()
        .corrupt(Class::P1, (HEADER_LEN + 10) as u64);
    let (mut log, recovery) = reopen(log);

    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.start(&recovery, Restart::PowerCut, 0, &mut log, &mut sealed)
        .unwrap();
    assert_eq!(sealed.len(), 1);
    assert!(log.undeclared().is_empty());
    assert!(is_declared(&log, Class::P1, 0));

    log.ack(Class::P1, 3, 3).unwrap();
    assert_eq!(log.first_retained_seq(Class::P1).unwrap(), 3);
}

#[test]
fn a_declaration_with_no_room_is_owed_not_an_error() {
    let mut log = open(1_000 + DECLARATION_RESERVE);
    // Started first, as in a device: what this boot writes is not from before it.
    let mut rec = eager(1);
    start(&mut log, &mut rec, 0);
    // Ordinary frames fill their room, and declarations the whole reserve.
    log.append(Class::P0, 1, 0, 1, &vec![1; 1_000 - OVERHEAD])
        .unwrap();
    log.append_declaration(1, 0, 1, &vec![2; DECLARATION_RESERVE as usize - OVERHEAD])
        .unwrap();

    // A P2 block cannot evict P0, so it is dropped, and its loss cannot be written yet.
    let sealed = put(&mut rec, &mut log, Class::P2, 1, 100);
    assert!(sealed.is_empty());
    assert_eq!(
        log.next_seq(Class::P2),
        2,
        "its numbers are used up all the same"
    );

    // Once the server backs P0 up, the owed declaration goes out first.
    log.ack(Class::P0, 2, 2).unwrap();
    let sealed = put(&mut rec, &mut log, Class::P2, 2, 10);
    assert_eq!(sealed[0].class, Class::P0);
    assert!(is_declared(&log, Class::P2, 0) && is_declared(&log, Class::P2, 1));
}

#[test]
fn a_header_that_rots_at_run_time_is_found_by_the_upload_scan() {
    let mut log = open(100_000);
    log.append(Class::P2, 1, 0, 2, &[1; 100]).unwrap();
    let newest = log.storage().end(Class::P2);
    log.append(Class::P2, 1, 0, 3, &[2; 100]).unwrap();
    log.storage_mut().corrupt(Class::P2, newest + 20);

    while let Some(frame) = peek(&mut log, Class::P2) {
        log.mark_sent(Class::P2, frame.end_seq()).unwrap();
    }
    assert_eq!(
        log.undeclared(),
        [LostRange {
            class: Class::P2,
            first_seq: 2,
            count: 3
        }]
    );
}

/// `MemStorage` whose log metadata writes, summary writes, or P0 appends, can be made to fail.
struct Faulty<'a> {
    inner: MemStorage,
    fail_meta: &'a Cell<bool>,
    fail_summary: &'a Cell<bool>,
    fail_p0: &'a Cell<bool>,
}

impl Storage for Faulty<'_> {
    fn capacity(&self) -> u64 {
        self.inner.capacity()
    }
    fn start(&self, class: Class) -> u64 {
        self.inner.start(class)
    }
    fn end(&self, class: Class) -> u64 {
        self.inner.end(class)
    }
    fn append(&mut self, class: Class, data: &[u8]) -> Result<(), StorageError> {
        if class == Class::P0 && self.fail_p0.get() {
            return Err(StorageError::Io);
        }
        self.inner.append(class, data)
    }
    fn read(&self, class: Class, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.inner.read(class, offset, buf)
    }
    fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
        self.inner.trim_front(class, new_start)
    }
    fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
        self.inner.truncate(class, new_end)
    }
    fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.read_meta(slot)
    }
    fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
        // The log's own metadata (`Meta`, slots 0 and 1), not the recorder's summary.
        if self.fail_meta.get() && slot < 2 || self.fail_summary.get() && slot >= 4 {
            return Err(StorageError::Io);
        }
        self.inner.write_meta(slot, data)
    }
}

#[test]
fn rot_that_grows_past_a_declared_range_is_declared_before_it_is_trimmed() {
    // P1 holds A(0), B(1), C(2), D(3).
    let mut log = open(100_000);
    let frame = (OVERHEAD + 100) as u64;
    for k in 0..4u8 {
        log.append(Class::P1, 1, 0, 1, &[k; 100]).unwrap();
    }
    // B's header rots. The upload steps past it to C once a gap declares it; C waits for credit.
    log.storage_mut().corrupt(Class::P1, frame + 20);
    let a = peek(&mut log, Class::P1).unwrap();
    log.mark_sent(Class::P1, a.end_seq()).unwrap();
    assert_eq!(peek(&mut log, Class::P1), None);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.tick(1, &mut log, &mut sealed).unwrap();
    assert!(is_declared(&log, Class::P1, 1));
    let c = peek(&mut log, Class::P1).unwrap();
    assert_eq!(c.first_seq, 2);

    // C's header rots too. The scan now steps past B and C as one stretch, [1, 3), of which a
    // gap declares only a part.
    log.storage_mut().corrupt(Class::P1, 2 * frame + 20);
    assert_eq!(peek(&mut log, Class::P1), None);
    assert!(!log.undeclared().is_empty(), "C's loss is noted");
    rec.tick(2, &mut log, &mut sealed).unwrap();
    let d = peek(&mut log, Class::P1).unwrap();
    assert_eq!(d.first_seq, 3);
    log.mark_sent(Class::P1, d.end_seq()).unwrap();
    log.ack(Class::P1, 4, 4).unwrap();
    assert!(
        is_declared(&log, Class::P1, 2),
        "seq 2 trimmed without a durable gap"
    );
}

#[test]
fn declarations_that_free_nothing_leave_room_to_declare_an_eviction() {
    let mut log = open(2_000 + DECLARATION_RESERVE);
    let mut rec = eager(1);
    let mut t = 0;
    while log.used() + 300 < 2_000 {
        t += 1;
        put(&mut rec, &mut log, Class::P2, t, 200);
    }
    // Eight P2 blocks too large ever to fit: each is dropped, and its loss declared or owed.
    let dropped_from = log.next_seq(Class::P2);
    for _ in 0..8 {
        t += 1;
        put(&mut rec, &mut log, Class::P2, t, 3_000);
    }
    let dropped_to = log.next_seq(Class::P2);
    assert!(dropped_to > dropped_from);

    // A P0 block evicts old P2 to make room; it is not dropped.
    let p0_next = log.next_seq(Class::P0);
    t += 1;
    put(&mut rec, &mut log, Class::P0, t, 200);
    let stored = log.read_all(Class::P0).unwrap().iter().any(|frame| {
        frame.header.first_seq >= p0_next
            && Block::decode_bounded(&frame.block, 65_536)
                .is_ok_and(|block| !block.columns.is_empty())
    });
    assert!(stored, "P0 data dropped while old P2 data stayed");
    // What was owed went out with the eviction's declaration, not a later one.
    for seq in dropped_from..dropped_to {
        assert!(
            is_declared(&log, Class::P2, seq),
            "dropped P2 {seq} not declared"
        );
    }
}

#[test]
fn evicting_a_rotted_p0_declaration_declares_this_boots_losses_again() {
    let mut log = open(3_000 + DECLARATION_RESERVE);
    let mut rec = eager(1);
    // A P2 block too large ever to fit: dropped, and declared in P0 frame 0.
    put(&mut rec, &mut log, Class::P2, 1, 4_000);
    assert!(is_declared(&log, Class::P2, 0));
    // That declaration's payload rots, and P0 fills up offline until it is evicted.
    log.storage_mut().corrupt(Class::P0, HEADER_LEN as u64 + 5);
    for t in 2..42 {
        put(&mut rec, &mut log, Class::P0, t, 200);
    }
    assert!(
        log.first_retained_seq(Class::P0).unwrap() > 0,
        "frame 0 was evicted"
    );
    assert!(
        is_declared(&log, Class::P2, 0),
        "its only declaration was evicted"
    );
}

/// Residual 2 of declare-before-destroy: a declaration written in one boot, which rots in a
/// later one (`rot_after_restart`) or rots and is found only after a restart (otherwise).
fn a_declaration_rotted_across_a_restart_is_declared_again(rot_after_restart: bool) {
    let mut log = open(3_000 + DECLARATION_RESERVE);
    let mut rec = eager(1);
    // A P2 block too large ever to fit: dropped, and declared in P0 frame 0.
    put(&mut rec, &mut log, Class::P2, 1, 4_000);
    assert!(is_declared(&log, Class::P2, 0));
    let rot = |log: &mut DurableLog<MemStorage>| {
        log.storage_mut().corrupt(Class::P0, HEADER_LEN as u64 + 5)
    };
    if !rot_after_restart {
        rot(&mut log);
    }
    let (mut log, recovery) = reopen(log);
    let mut rec = eager(2);
    let mut sealed = Vec::new();
    rec.start(&recovery, Restart::PowerCut, 1, &mut log, &mut sealed)
        .unwrap();
    if rot_after_restart {
        rot(&mut log);
    }
    // P0 fills up offline until frame 0 is evicted, or the upload scan finds it rotted.
    upload(&mut log);
    for t in 2..42 {
        put(&mut rec, &mut log, Class::P0, t, 200);
    }
    assert!(
        log.first_retained_seq(Class::P0).unwrap() > 0,
        "frame 0 was evicted"
    );
    assert!(
        is_declared(&log, Class::P2, 0),
        "its only declaration rotted after the boot that wrote it"
    );
}

#[test]
fn a_declaration_that_rots_after_a_restart_is_declared_again() {
    a_declaration_rotted_across_a_restart_is_declared_again(true);
}

#[test]
fn a_declaration_that_rots_before_a_restart_and_is_found_after_it_is_declared_again() {
    a_declaration_rotted_across_a_restart_is_declared_again(false);
}

#[test]
fn the_summary_lets_go_of_declarations_the_server_has_backed_up() {
    let mut log = open(100_000);
    let mut rec = eager(1);
    // Two P2 blocks dropped while offline, each declared in a P0 frame of its own.
    let mut sealed = Vec::new();
    for t in 1..=2 {
        rec.sample(
            Class::P2,
            &def(3, ValueType::Blob),
            true,
            t,
            Value::Blob(vec![1; 200_000]),
        );
        rec.tick(t, &mut log, &mut sealed).unwrap();
    }
    let summary = Summary::load(log.storage());
    let newest = summary.gaps.iter().map(|c| c.carrier_seq).max();
    assert_eq!(newest, Some(1));
    assert!(
        summary
            .gaps
            .iter()
            .any(|c| c.gap.gap.lost_class == Class::P2 as u8),
        "{summary:?}"
    );
    // The server backs up both declarations; the next one need not repeat them.
    upload(&mut log);
    log.ack(Class::P0, 2, 2).unwrap();
    rec.sample(
        Class::P1,
        &def(2, ValueType::Blob),
        true,
        3,
        Value::Blob(vec![1; 200_000]),
    );
    rec.tick(3, &mut log, &mut sealed).unwrap();
    let summary = Summary::load(log.storage());
    let newest = summary.gaps.iter().map(|c| c.carrier_seq).max();
    assert_eq!(newest, Some(2));
    assert!(!summary.gaps.is_empty());
    assert!(
        summary
            .gaps
            .iter()
            .all(|c| c.gap.gap.lost_class == Class::P1 as u8),
        "{summary:?}"
    );
}

#[test]
fn the_summary_keeps_declarations_until_the_backup_mark_reaches_the_newest() {
    let mut log = open(100_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    for t in 1..=2 {
        rec.sample(
            Class::P2,
            &def(3, ValueType::Blob),
            true,
            t,
            Value::Blob(vec![1; 200_000]),
        );
        rec.tick(t, &mut log, &mut sealed).unwrap();
    }
    // The server has backed up the first declaration but not the second.
    upload(&mut log);
    log.ack(Class::P0, 1, 1).unwrap();
    rec.sample(
        Class::P1,
        &def(2, ValueType::Blob),
        true,
        3,
        Value::Blob(vec![1; 200_000]),
    );
    rec.tick(3, &mut log, &mut sealed).unwrap();
    let summary = Summary::load(log.storage());
    let newest = summary.gaps.iter().map(|c| c.carrier_seq).max();
    assert_eq!(newest, Some(2));
    assert!(
        summary
            .gaps
            .iter()
            .any(|c| c.gap.gap.lost_class == Class::P2 as u8),
        "{summary:?}"
    );
    assert!(
        summary
            .gaps
            .iter()
            .any(|c| c.gap.gap.lost_class == Class::P1 as u8),
        "{summary:?}"
    );
}

#[test]
fn a_declaration_whose_summary_cannot_be_written_is_owed_and_evicts_nothing() {
    let fail_summary = Cell::new(false);
    let no = Cell::new(false);
    let storage = Faulty {
        inner: MemStorage::new(3_000 + DECLARATION_RESERVE),
        fail_meta: &no,
        fail_summary: &fail_summary,
        fail_p0: &no,
    };
    let (mut log, _) = DurableLog::open(storage).unwrap();
    let mut rec = eager(1);
    for t in 1..=10 {
        put(&mut rec, &mut log, Class::P2, t, 200);
    }
    let used = log.used();
    let front = log.first_retained_seq(Class::P2).unwrap();
    // Filling the store needs an eviction, whose summary cannot be written.
    fail_summary.set(true);
    rec.sample(
        Class::P1,
        &def(2, ValueType::Blob),
        true,
        11,
        Value::Blob(vec![1; 2_000]),
    );
    let mut sealed = Vec::new();
    assert_eq!(rec.tick(11, &mut log, &mut sealed), Err(StorageError::Io));
    assert!(sealed.is_empty());
    assert_eq!(log.used(), used, "nothing appended");
    assert_eq!(
        log.first_retained_seq(Class::P2).unwrap(),
        front,
        "nothing evicted"
    );
    // Once it can be written, the eviction goes ahead, declared.
    fail_summary.set(false);
    rec.sample(
        Class::P1,
        &def(2, ValueType::Blob),
        true,
        12,
        Value::Blob(vec![1; 2_000]),
    );
    rec.tick(12, &mut log, &mut sealed).unwrap();
    assert!(log.first_retained_seq(Class::P2).unwrap() > front);
    assert!(is_declared(&log, Class::P2, front));
}

#[test]
fn a_dropped_block_is_reported_declared_even_when_its_skip_fails() {
    let fail_meta = Cell::new(false);
    let fail_p0 = Cell::new(false);
    let storage = Faulty {
        inner: MemStorage::new(3_000 + DECLARATION_RESERVE),
        fail_meta: &fail_meta,
        fail_summary: &Cell::new(false),
        fail_p0: &fail_p0,
    };
    let (mut log, _) = DurableLog::open(storage).unwrap();
    let mut rec = eager(1);
    rec.sample(
        Class::P2,
        &def(3, ValueType::Blob),
        true,
        1,
        Value::Blob(vec![1; 4_000]),
    );
    fail_meta.set(true);
    let mut sealed = Vec::new();
    assert_eq!(rec.tick(1, &mut log, &mut sealed), Err(StorageError::Io));
    // Declared now, the numbers could be handed out again after a power cut.
    assert!(sealed.is_empty() && !is_declared(&log, Class::P2, 0));
    fail_meta.set(false);
    rec.tick(2, &mut log, &mut sealed).unwrap();
    assert!(is_declared(&log, Class::P2, 0));
    assert_eq!(sealed.len(), 1, "the durable declaration is reported");
    assert_eq!(sealed[0].class, Class::P0);
}

#[test]
fn a_block_lost_while_making_room_is_accounted_for_like_any_dropped_block() {
    let fail_meta = Cell::new(false);
    let fail_p0 = Cell::new(false);
    let storage = Faulty {
        inner: MemStorage::new(1_000 + DECLARATION_RESERVE),
        fail_meta: &fail_meta,
        fail_summary: &Cell::new(false),
        fail_p0: &fail_p0,
    };
    let (mut log, _) = DurableLog::open(storage).unwrap();
    let mut rec = eager(1);
    for t in 0..3 {
        put(&mut rec, &mut log, Class::P2, t, 200);
    }
    // The eviction's declaration fails to write, so the P1 block is lost.
    rec.sample(
        Class::P1,
        &def(2, ValueType::Blob),
        true,
        3,
        Value::Blob(vec![3; 400]),
    );
    fail_p0.set(true);
    let mut sealed = Vec::new();
    assert_eq!(rec.tick(3, &mut log, &mut sealed), Err(StorageError::Io));
    fail_p0.set(false);
    assert!(log.next_seq(Class::P1) > 0, "its numbers are used up");

    // The next block of that signal carries its definition again, and the loss is declared.
    let sealed = put(&mut rec, &mut log, Class::P1, 4, 10);
    let block = sealed.iter().find(|s| s.class == Class::P1).unwrap();
    let frame = log
        .read_all(Class::P1)
        .unwrap()
        .into_iter()
        .find(|f| f.header.first_seq == block.first_seq)
        .unwrap();
    assert_eq!(decode(&frame.block).defines.len(), 1);
    assert!(is_declared(&log, Class::P1, 0));
}

#[test]
fn open_repairs_a_flipped_bit_in_each_of_the_two_newest_headers() {
    let mut log = open(100_000);
    log.append(Class::P1, 1, 0, 3, &[1; 100]).unwrap();
    let second = log.storage().end(Class::P1);
    log.append(Class::P1, 1, 0, 5, &[2; 100]).unwrap();
    let third = log.storage().end(Class::P1);
    log.append(Class::P1, 1, 0, 2, &[3; 100]).unwrap();
    // The metadata was never written, so only the frames say where the sequence stands.
    log.storage_mut().corrupt(Class::P1, second + 20);
    log.storage_mut().corrupt(Class::P1, third + 20);

    let (mut log, recovery) = reopen(log);
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(
        recovery.corrupt,
        [
            LostRange {
                class: Class::P1,
                first_seq: 3,
                count: 5
            },
            LostRange {
                class: Class::P1,
                first_seq: 8,
                count: 2
            }
        ]
    );
    assert_eq!(log.append(Class::P1, 1, 0, 1, b"x").unwrap().first_seq, 10);
}

#[test]
fn rot_found_in_a_full_store_is_declared_by_evicting_rather_than_left_blocking_the_trim() {
    // Ordinary frames fill their room; the oldest one rots.
    let mut log = open(1_000 + DECLARATION_RESERVE);
    for k in 0..5u8 {
        log.append(Class::P0, 1, 0, 1, &[k; 200 - OVERHEAD])
            .unwrap();
    }
    assert_eq!(log.used(), 1_000);
    log.storage_mut()
        .corrupt(Class::P0, (HEADER_LEN + 10) as u64);
    assert_eq!(peek(&mut log, Class::P0), None);
    assert_eq!(log.undeclared().len(), 1);

    // There is no room for the declaration above the part of the reserve kept for evictions,
    // so it goes out with one, and neither upload nor trim is held at the rot any longer.
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.tick(1, &mut log, &mut sealed).unwrap();
    assert_eq!(sealed.len(), 1);
    assert!(log.undeclared().is_empty());
    assert!(is_declared(&log, Class::P0, 0));
    assert!(peek(&mut log, Class::P0).is_some(), "the upload goes on");
    let first = log.first_retained_seq(Class::P0).unwrap();
    for seq in 0..first {
        assert!(
            is_declared(&log, Class::P0, seq),
            "P0 {seq} lost without a gap"
        );
    }
}

// The backup mark the log keeps never passes a loss that no durable gap declares
// (STOR-005). The server commits across a hole the upload stepped over, so its mark can lie
// above records it does not hold; and after a restart the stored mark is all that says where
// a loss at the very front of a class begins.

/// Five P2 frames of two records each and one P1 frame. The header of the second P2 frame
/// (records 2 and 3) has rotted.
fn log_with_a_rotted_header() -> DurableLog<MemStorage> {
    let mut log = open(100_000);
    for k in 0..5u8 {
        log.append(Class::P2, 1, 0, 2, &[k; 100]).unwrap();
    }
    log.append(Class::P1, 1, 0, 1, &[9; 100]).unwrap();
    log.storage_mut()
        .corrupt(Class::P2, (OVERHEAD + 100 + 20) as u64);
    log
}

const ROT: LostRange = LostRange {
    class: Class::P2,
    first_seq: 2,
    count: 2,
};

/// The server has committed and backed up everything it was sent. Emptying P1 is what makes
/// the log write its metadata. A failed write is a power cut.
fn ack_all<S: Storage>(log: &mut DurableLog<S>) -> Result<(), StorageError> {
    log.ack(Class::P2, 10, 10)?;
    log.ack(Class::P1, 1, 1)
}

/// A restart, as a device does it: open, declare what `open` found, then a new session whose
/// Welcome carries the server's marks. The rot must be declared, or still held, at every step.
fn restart_and_finish(log: DurableLog<MemStorage>, at: &str) {
    let mut storage = log.into_storage();
    storage.power_on();
    let (mut log, recovery) = DurableLog::open(storage).unwrap();
    let mut rec = eager(2);
    let mut sealed = Vec::new();
    rec.start(&recovery, Restart::PowerCut, 50, &mut log, &mut sealed)
        .unwrap();
    let covered = |log: &DurableLog<MemStorage>| {
        is_declared(log, Class::P2, 2) && is_declared(log, Class::P2, 3)
    };
    let held = |log: &DurableLog<MemStorage>| log.first_retained_seq(Class::P2).unwrap() <= 4;

    ack_all(&mut log).unwrap();
    assert!(
        covered(&log) || held(&log),
        "{at}: trimmed undeclared after the Welcome"
    );
    upload(&mut log);
    rec.tick(60, &mut log, &mut sealed).unwrap();
    assert!(covered(&log), "{at}: the rot was never declared");
    ack_all(&mut log).unwrap();
    assert_eq!(
        log.first_retained_seq(Class::P2).unwrap(),
        10,
        "{at}: the trim never resumed"
    );
    assert_eq!(
        log.backed_up_next(Class::P2),
        10,
        "{at}: the mark never caught up"
    );
}

#[test]
fn the_backup_mark_is_held_at_an_undeclared_loss() {
    let mut log = log_with_a_rotted_header();
    upload(&mut log);
    assert_eq!(log.undeclared(), [ROT]);

    ack_all(&mut log).unwrap();
    assert_eq!(
        log.first_retained_seq(Class::P2).unwrap(),
        4,
        "frame 0..2 went, the rot is in front"
    );
    assert_eq!(log.backed_up_next(Class::P2), 2, "held at the rot");
    assert_eq!(
        log.committed_next(Class::P2),
        10,
        "the commit mark is the server's"
    );
    assert_eq!(
        log.backed_up_next(Class::P1),
        1,
        "another class is not held"
    );

    // Once a durable gap declares the rot, the next ack moves the mark and trims.
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.tick(5, &mut log, &mut sealed).unwrap();
    assert_eq!(log.backed_up_next(Class::P2), 2, "only an ack moves it");
    ack_all(&mut log).unwrap();
    assert_eq!(log.backed_up_next(Class::P2), 10);
    assert_eq!(log.first_retained_seq(Class::P2).unwrap(), 10);
}

#[test]
fn rot_at_the_front_is_found_again_after_a_restart() {
    let mut log = log_with_a_rotted_header();
    upload(&mut log);
    ack_all(&mut log).unwrap();

    // The crash of STOR-005: the metadata was written by the P1 trim, nothing was declared.
    let (log, recovery) = reopen(log);
    assert_eq!(
        log.backed_up_next(Class::P2),
        2,
        "the stored mark is the held one"
    );
    assert_eq!(
        recovery.corrupt,
        [ROT],
        "open reports the front loss from the mark"
    );
    assert_eq!(log.undeclared(), [ROT]);
    assert_eq!(
        log.front_seq(Class::P2),
        2,
        "an eviction would declare from the rot on"
    );
}

#[test]
fn a_restart_at_any_point_between_rot_and_declaration_loses_nothing_silently() {
    // Before the upload has seen the rot.
    restart_and_finish(log_with_a_rotted_header(), "after the rot");

    // After the upload stepped over it.
    let mut log = log_with_a_rotted_header();
    upload(&mut log);
    restart_and_finish(log, "after the upload");

    // After the server's marks passed it.
    let mut log = log_with_a_rotted_header();
    upload(&mut log);
    ack_all(&mut log).unwrap();
    restart_and_finish(log, "after the ack");

    // After the declaration, before the ack that trims past it.
    let mut log = log_with_a_rotted_header();
    upload(&mut log);
    ack_all(&mut log).unwrap();
    let mut sealed = Vec::new();
    eager(1).tick(5, &mut log, &mut sealed).unwrap();
    restart_and_finish(log, "after the declaration");

    // After the rot itself has been trimmed.
    let mut log = log_with_a_rotted_header();
    upload(&mut log);
    ack_all(&mut log).unwrap();
    let mut sealed = Vec::new();
    eager(1).tick(5, &mut log, &mut sealed).unwrap();
    ack_all(&mut log).unwrap();
    assert_eq!(log.first_retained_seq(Class::P2).unwrap(), 10);
    restart_and_finish(log, "after the trim");
}

#[test]
fn a_power_cut_at_any_byte_of_the_ack_or_the_declaration_loses_nothing_silently() {
    // The acks write one copy of the metadata; the declaration is one P0 frame.
    for bytes in 0..=200u64 {
        let mut log = log_with_a_rotted_header();
        upload(&mut log);
        log.storage_mut().cut_power_after(bytes);
        let _ = ack_all(&mut log);
        restart_and_finish(log, &format!("ack cut after {bytes} bytes"));

        // The same cut with the previous copy of the metadata already carrying marks.
        let mut log = log_with_a_rotted_header();
        upload(&mut log);
        ack_all(&mut log).unwrap();
        log.storage_mut().cut_power_after(bytes);
        let _ = ack_all(&mut log);
        restart_and_finish(log, &format!("second ack cut after {bytes} bytes"));

        let mut log = log_with_a_rotted_header();
        upload(&mut log);
        ack_all(&mut log).unwrap();
        log.storage_mut().cut_power_after(bytes);
        let mut sealed = Vec::new();
        let _ = eager(1).tick(5, &mut log, &mut sealed);
        let _ = ack_all(&mut log);
        restart_and_finish(log, &format!("declaration cut after {bytes} bytes"));
    }
}

#[test]
fn rot_found_on_a_second_pass_holds_the_mark_and_the_trim() {
    let mut log = open(100_000);
    for k in 0..3u8 {
        log.append(Class::P1, 1, 0, 1, &[k; 100]).unwrap();
    }
    upload(&mut log);
    // The server holds all three and has backed up the first. The payload of the second
    // then rots, and a Rewind sends the upload over it again.
    log.ack(Class::P1, 3, 1).unwrap();
    log.storage_mut()
        .corrupt(Class::P1, (OVERHEAD + 100 + HEADER_LEN + 10) as u64);
    log.rewind(Class::P1, 0).unwrap();
    upload(&mut log);
    let rot = LostRange {
        class: Class::P1,
        first_seq: 1,
        count: 1,
    };
    assert_eq!(log.undeclared(), [rot]);
    log.ack(Class::P1, 3, 3).unwrap();
    assert_eq!(
        log.backed_up_next(Class::P1),
        1,
        "the mark does not pass it"
    );
    assert_eq!(
        log.first_retained_seq(Class::P1).unwrap(),
        1,
        "nor does the trim"
    );
}

/// Every gap held by a readable P0 block.
fn held_gaps(log: &DurableLog<MemStorage>) -> Vec<Gap> {
    let mut out = Vec::new();
    for frame in log.read_all(Class::P0).unwrap() {
        if let Ok(block) = Block::decode_bounded(&frame.block, 65_536) {
            out.extend(block.gaps);
        }
    }
    out
}

fn recovery(corrupt: Vec<LostRange>) -> Recovery {
    Recovery {
        truncated_bytes: [0; 3],
        corrupt,
    }
}

fn range(class: Class, first_seq: u64, count: u64) -> LostRange {
    LostRange {
        class,
        first_seq,
        count,
    }
}

/// Logical offset of the frame after `n` frames of `payload` bytes each.
fn at(n: u64, payload: usize) -> u64 {
    n * (OVERHEAD + payload) as u64
}

/// Flip two bits of a frame's header: more than the log repairs, so it no longer parses.
fn rot_header(log: &mut DurableLog<MemStorage>, class: Class, frame_offset: u64) {
    log.storage_mut().corrupt(class, frame_offset + 20);
    log.storage_mut().corrupt(class, frame_offset + 21);
}

fn raw_frame(log: &DurableLog<MemStorage>, class: Class, offset: u64, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    log.storage().read(class, offset, &mut bytes).unwrap();
    bytes
}

// log.rs: LostRange::contains

#[test]
fn a_rot_met_twice_is_noted_once() {
    let mut log = open(100_000);
    for k in 0..3u8 {
        log.append(Class::P1, 1, 0, 1, &[k; 100]).unwrap();
    }
    log.storage_mut()
        .corrupt(Class::P1, at(1, 100) + HEADER_LEN as u64 + 10);
    let first = peek(&mut log, Class::P1).unwrap();
    log.mark_sent(Class::P1, first.end_seq()).unwrap();
    assert_eq!(peek(&mut log, Class::P1), None);
    // What is asked for again leads to the same rotted frame again.
    log.rewind(Class::P1, 0).unwrap();
    assert_eq!(peek(&mut log, Class::P1).unwrap().first_seq, 0);
    log.mark_sent(Class::P1, first.end_seq()).unwrap();
    assert_eq!(peek(&mut log, Class::P1), None);
    assert_eq!(log.undeclared(), [range(Class::P1, 1, 1)]);
}

#[test]
fn equal_ranges_in_different_classes_are_different_losses() {
    let mut log = open(100_000);
    for class in [Class::P1, Class::P2] {
        for k in 0..3u8 {
            log.append(class, 1, 0, 1, &[k; 100]).unwrap();
        }
        log.storage_mut()
            .corrupt(class, at(1, 100) + HEADER_LEN as u64 + 10);
        while let Some(frame) = peek(&mut log, class) {
            log.mark_sent(class, frame.end_seq()).unwrap();
        }
    }
    let mut undeclared = log.undeclared();
    undeclared.sort_by_key(|lost| lost.class as u8);
    assert_eq!(undeclared, [range(Class::P1, 1, 1), range(Class::P2, 1, 1)]);
}

// log.rs: Scan::next_header

#[test]
fn a_stale_copy_between_contiguous_frames_loses_nothing() {
    let mut log = open(100_000);
    log.append(Class::P1, 1, 0, 1, &[0; 100]).unwrap();
    let copy = raw_frame(&log, Class::P1, 0, OVERHEAD + 100);
    log.storage_mut().append(Class::P1, &copy).unwrap();
    log.append(Class::P1, 1, 0, 1, &[1; 100]).unwrap();

    let first = peek(&mut log, Class::P1).unwrap();
    log.mark_sent(Class::P1, first.end_seq()).unwrap();
    let second = peek(&mut log, Class::P1).unwrap();
    assert_eq!(second.first_seq, 1);
    assert!(log.undeclared().is_empty(), "no sequence number is missing");

    let (log, recovery) = reopen(log);
    assert!(recovery.corrupt.is_empty());
    assert_eq!(log.first_retained_seq(Class::P1).unwrap(), 0);
}

#[test]
fn a_hole_is_reported_with_the_size_of_the_sequences_it_hides() {
    let mut log = open(100_000);
    log.append(Class::P1, 1, 0, 1, &[0; 100]).unwrap();
    log.append(Class::P1, 1, 0, 3, &[1; 100]).unwrap();
    log.append(Class::P1, 1, 0, 1, &[2; 100]).unwrap();
    rot_header(&mut log, Class::P1, at(1, 100));
    let (_, recovery) = reopen(log);
    assert_eq!(recovery.corrupt, [range(Class::P1, 1, 3)]);
}

// log.rs: repaired_header_at

#[test]
fn a_rotted_header_that_ends_the_log_exactly_is_still_repaired() {
    // A frame with no payload is a header and nothing else: its rot is found at the very end.
    let mut log = open(100_000);
    log.append(Class::P1, 1, 0, 1, &[0; 50]).unwrap();
    log.append(Class::P1, 1, 0, 1, &[]).unwrap();
    log.storage_mut().corrupt(Class::P1, at(1, 50) + 20);
    let (log, recovery) = reopen(log);
    assert_eq!(recovery.corrupt, [range(Class::P1, 1, 1)]);
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(log.next_seq(Class::P1), 2);
}

// log.rs: trim

#[test]
fn an_eviction_moves_the_cursor_and_its_floor_past_what_it_removes() {
    // A stale copy of the first frame lies after it. Once the first frame is gone the cursor
    // must still know that sequence 0 is behind it, or the copy reads as new data.
    let mut log = open(100_000);
    log.append(Class::P1, 1, 0, 1, &[0; 100]).unwrap();
    let copy = raw_frame(&log, Class::P1, 0, OVERHEAD + 100);
    log.storage_mut().append(Class::P1, &copy).unwrap();
    log.append(Class::P1, 1, 0, 1, &[1; 100]).unwrap();

    log.evict_through(Class::P1, at(1, 100)).unwrap();
    let next = peek(&mut log, Class::P1).unwrap();
    assert_eq!(next.first_seq, 1);
}

#[test]
fn trimming_one_class_keeps_the_rot_of_another() {
    let mut log = open(100_000);
    for k in 0..3u8 {
        log.append(Class::P1, 1, 0, 1, &[k; 100]).unwrap();
    }
    for k in 0..4u8 {
        log.append(Class::P2, 1, 0, 1, &[k; 100]).unwrap();
    }
    log.storage_mut()
        .corrupt(Class::P1, at(1, 100) + HEADER_LEN as u64 + 10);
    while let Some(frame) = peek(&mut log, Class::P1) {
        log.mark_sent(Class::P1, frame.end_seq()).unwrap();
    }
    log.ack(Class::P2, 4, 4).unwrap();
    assert_eq!(log.undeclared(), [range(Class::P1, 1, 1)]);
}

#[test]
fn removing_a_rotted_frame_removes_its_loss() {
    let mut log = open(100_000);
    for k in 0..3u8 {
        log.append(Class::P1, 1, 0, 1, &[k; 100]).unwrap();
    }
    log.storage_mut()
        .corrupt(Class::P1, at(1, 100) + HEADER_LEN as u64 + 10);
    while let Some(frame) = peek(&mut log, Class::P1) {
        log.mark_sent(Class::P1, frame.end_seq()).unwrap();
    }
    assert_eq!(log.undeclared().len(), 1);
    // The frame ends exactly where the removal does: nothing of it is left to declare.
    log.evict_through(Class::P1, at(2, 100)).unwrap();
    assert!(log.undeclared().is_empty());
}

// recorder.rs: declarations

#[test]
fn a_loss_of_no_records_declares_nothing() {
    let mut log = open(100_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.start(
        &recovery(vec![range(Class::P1, 5, 0)]),
        Restart::PowerCut,
        10,
        &mut log,
        &mut sealed,
    )
    .unwrap();
    assert!(sealed.is_empty());
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 0);
}

#[test]
fn many_losses_collapse_to_one_gap_that_over_reports() {
    let mut log = open(100_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    // Nine ranges that touch nothing: more than a declaration holds.
    let lost: Vec<LostRange> = (0..9).map(|k| range(Class::P2, 10 + 2 * k, 1)).collect();
    rec.start(
        &recovery(lost),
        Restart::PowerCut,
        10,
        &mut log,
        &mut sealed,
    )
    .unwrap();
    let gaps = held_gaps(&log);
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        gaps[0].reason,
        GapReason::BufferEvicted,
        "it no longer says what was lost to what"
    );
    assert_eq!(gaps[0].lost_class, Class::P2 as u8);
    assert_eq!(gaps[0].lost_first_seq, 10);
    assert_eq!(gaps[0].lost_records, 17);
}

#[test]
fn a_declaration_the_store_refuses_for_want_of_room_is_not_an_error() {
    struct Full<S>(S);
    impl<S: Storage> Storage for Full<S> {
        fn capacity(&self) -> u64 {
            self.0.capacity()
        }
        fn start(&self, class: Class) -> u64 {
            self.0.start(class)
        }
        fn end(&self, class: Class) -> u64 {
            self.0.end(class)
        }
        fn append(&mut self, _: Class, _: &[u8]) -> Result<(), StorageError> {
            Err(StorageError::Full)
        }
        fn read(&self, class: Class, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
            self.0.read(class, offset, buf)
        }
        fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
            self.0.trim_front(class, new_start)
        }
        fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
            self.0.truncate(class, new_end)
        }
        fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
            self.0.read_meta(slot)
        }
        fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
            self.0.write_meta(slot, data)
        }
    }
    let (mut log, _) = DurableLog::open(Full(MemStorage::new(100_000))).unwrap();
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    let result = rec.start(
        &recovery(vec![range(Class::P1, 0, 3)]),
        Restart::PowerCut,
        10,
        &mut log,
        &mut sealed,
    );
    assert_eq!(
        result,
        Ok(()),
        "the loss stays undeclared and is tried again"
    );
    assert!(sealed.is_empty());
}

#[test]
fn a_rotted_declaration_is_declared_again_with_what_it_carried() {
    let mut log = open(100_000);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.start(
        &recovery(vec![range(Class::P1, 0, 5)]),
        Restart::PowerCut,
        10,
        &mut log,
        &mut sealed,
    )
    .unwrap();
    assert!(is_declared(&log, Class::P1, 4));
    // The declaration rots in the payload. Reading it notes the loss of a P0 block.
    log.storage_mut().corrupt(Class::P0, HEADER_LEN as u64 + 3);
    assert!(peek(&mut log, Class::P0).is_none());
    assert_eq!(log.undeclared(), [range(Class::P0, 0, 1)]);
    rec.tick(20, &mut log, &mut sealed).unwrap();
    assert!(log.undeclared().is_empty());
    for seq in 0..5 {
        assert!(
            is_declared(&log, Class::P1, seq),
            "P1 {seq} lost with the rotted declaration"
        );
    }
}

// recorder.rs: carrying gaps through the eviction of P0 frames

#[test]
fn gaps_declared_before_a_reboot_are_carried_through_the_eviction_of_their_declaration() {
    let mut log = open(2_000 + DECLARATION_RESERVE);
    let mut rec = eager(1);
    for t in 0..4 {
        put(&mut rec, &mut log, Class::P1, t, 150);
    }
    // P0 grows until every P1 frame is evicted: the declaration is all that names them.
    let mut t = 4;
    while !log.read_all(Class::P1).unwrap().is_empty() {
        put(&mut rec, &mut log, Class::P0, t, 150);
        t += 1;
    }
    let lost = log.next_seq(Class::P1);
    assert!(lost > 0);
    // The new boot knows nothing of what the last one declared: only the frames say.
    let (mut log, _) = reopen(log);
    let mut rec = eager(2);
    let first_p0 = log.first_retained_seq(Class::P0).unwrap();
    for t in 100..300 {
        put(&mut rec, &mut log, Class::P0, t, 150);
        for seq in 0..lost {
            assert!(
                is_declared(&log, Class::P1, seq),
                "P1 {seq} undeclared after block {t}"
            );
        }
    }
    assert!(
        log.first_retained_seq(Class::P0).unwrap() > first_p0 + 5,
        "P0 evicted its own frames"
    );
}

/// A log whose P0 holds two declarations of this boot, then data: one rot in the first
/// declaration's header if `rot_first`, and in the second's if not. Returns the log and the
/// recorder.
fn two_declarations_then_data(rot_first: bool) -> (DurableLog<MemStorage>, Recorder) {
    let mut log = open(3_000 + DECLARATION_RESERVE);
    let mut rec = eager(1);
    let mut sealed = Vec::new();
    rec.start(
        &recovery(vec![range(Class::P1, 0, 5)]),
        Restart::PowerCut,
        10,
        &mut log,
        &mut sealed,
    )
    .unwrap();
    let second_at = log.storage().end(Class::P0);
    rec.start(
        &recovery(vec![range(Class::P2, 0, 3)]),
        Restart::PowerCut,
        11,
        &mut log,
        &mut sealed,
    )
    .unwrap();
    put(&mut rec, &mut log, Class::P0, 12, 100);
    rot_header(&mut log, Class::P0, if rot_first { 0 } else { second_at });
    (log, rec)
}

fn fill_p0_until_evicted(log: &mut DurableLog<MemStorage>, rec: &mut Recorder) {
    // Checked after every block once the eviction has begun: a gap may be restored later,
    // but it must never be missing from the held declarations in between.
    for t in 13..120 {
        put(rec, log, Class::P0, t, 100);
        // Until the rotted declaration is evicted nothing has read it, so nothing is owed yet.
        if log.first_retained_seq(Class::P0).unwrap() <= 2 {
            continue;
        }
        for seq in 0..5 {
            assert!(
                is_declared(log, Class::P1, seq),
                "P1 {seq} undeclared after block {t}"
            );
        }
        for seq in 0..3 {
            assert!(
                is_declared(log, Class::P2, seq),
                "P2 {seq} undeclared after block {t}"
            );
        }
    }
    assert!(
        log.first_retained_seq(Class::P0).unwrap() > 4,
        "P0 evicted its early frames"
    );
}

#[test]
fn a_rotted_header_before_the_first_evicted_frame_redeclares_this_boots_gaps() {
    let (mut log, mut rec) = two_declarations_then_data(true);
    fill_p0_until_evicted(&mut log, &mut rec);
    for seq in 0..5 {
        assert!(
            is_declared(&log, Class::P1, seq),
            "P1 {seq} lost with the rotted declaration"
        );
    }
    for seq in 0..3 {
        assert!(is_declared(&log, Class::P2, seq), "P2 {seq} lost");
    }
}

#[test]
fn a_rotted_header_between_evicted_frames_redeclares_this_boots_gaps() {
    let (mut log, mut rec) = two_declarations_then_data(false);
    fill_p0_until_evicted(&mut log, &mut rec);
    for seq in 0..5 {
        assert!(is_declared(&log, Class::P1, seq), "P1 {seq} lost");
    }
    for seq in 0..3 {
        assert!(
            is_declared(&log, Class::P2, seq),
            "P2 {seq} lost with the rotted declaration"
        );
    }
}

#[test]
fn the_largest_declaration_fits_the_bound_and_the_bound_is_not_slack() {
    let largest = largest_declaration_bytes();
    let bound = DECLARATION_MAX;
    assert!(
        largest <= bound,
        "a declaration of {largest} bytes outgrows the bound of {bound}"
    );
    assert!(
        bound - largest < 47,
        "the bound is a whole gap larger than it needs to be"
    );
}

// recorder.rs: where the declaration's room is drawn

/// P2 holds a frame of 455 bytes and one of 155, then a P1 block goes in. Returns whether the
/// block was stored, the bytes the declaration took, and the bytes the block took.
fn offer_a_block_to_a_store_with_two_victims(capacity: u64) -> (bool, u64, u64) {
    let mut log = open(capacity);
    log.append(Class::P2, 1, 0, 1, &[7; 300]).unwrap();
    log.append(Class::P2, 1, 0, 1, &[]).unwrap();
    let mut rec = eager(1);
    put(&mut rec, &mut log, Class::P1, 0, 600);
    let block = log.storage().end(Class::P1) - log.storage().start(Class::P1);
    let declaration = log.storage().end(Class::P0) - log.storage().start(Class::P0);
    (
        !log.read_all(Class::P1).unwrap().is_empty() && declaration > 0,
        declaration,
        block,
    )
}

#[test]
fn a_block_is_stored_exactly_when_the_evictions_free_room_for_it_and_its_declaration() {
    // With room to spare nothing is evicted; measure what the block takes.
    let mut log = open(100_000);
    let mut rec = eager(1);
    put(&mut rec, &mut log, Class::P1, 0, 600);
    let block = log.storage().end(Class::P1);
    let held = (OVERHEAD + 300 + OVERHEAD) as u64;
    let mut smallest = None;
    for capacity in (block + DECLARATION_RESERVE..held + block + DECLARATION_RESERVE).rev() {
        let (stored, declaration, _) = offer_a_block_to_a_store_with_two_victims(capacity);
        if !stored {
            break;
        }
        smallest = Some((capacity, declaration));
    }
    let (capacity, declaration) =
        smallest.expect("the block is stored when a victim can make room");
    assert_eq!(
        capacity,
        block + DECLARATION_RESERVE + declaration,
        "the smallest store that takes the block is the block, the reserve and one declaration"
    );
}

#[test]
fn a_declaration_may_only_use_the_reserve_down_to_the_size_of_the_largest() {
    // A declaration that frees nothing leaves `DECLARATION_MAX` of the reserve for the one
    // an eviction needs; one byte less room and it goes out with an eviction instead.
    let mut dry = open(100_000);
    let mut rec = eager(1);
    put(&mut rec, &mut dry, Class::P2, 0, 200);
    let used = dry.used();
    let mut sealed = Vec::new();
    rec.start(
        &recovery(vec![range(Class::P1, 0, 3)]),
        Restart::PowerCut,
        10,
        &mut dry,
        &mut sealed,
    )
    .unwrap();
    let declaration = dry.storage().end(Class::P0);

    let run = |capacity: u64| {
        let mut log = open(capacity);
        let mut rec = eager(1);
        put(&mut rec, &mut log, Class::P2, 0, 200);
        let mut sealed = Vec::new();
        rec.start(
            &recovery(vec![range(Class::P1, 0, 3)]),
            Restart::PowerCut,
            10,
            &mut log,
            &mut sealed,
        )
        .unwrap();
        assert_eq!(sealed.len(), 1);
        assert!(is_declared(&log, Class::P1, 2));
        log.read_all(Class::P2).unwrap().len()
    };
    let exact = used + declaration + DECLARATION_MAX;
    assert_eq!(
        run(exact),
        1,
        "the declaration fits without evicting anything"
    );
    assert_eq!(
        run(exact - 1),
        0,
        "one byte short, an eviction makes room for it"
    );
}

// What format 2 adds: outages

#[test]
fn an_outage_is_declared_before_anything_is_sealed() {
    let (mut log, mut rec) = rig(1 << 20);
    rec.sample(Class::P1, &speed(), false, 1_000, Value::F64(1.0));
    rec.flush(5_000, &mut log, &mut vec![]).unwrap();

    let (mut log, mut rec) = restart(log, 2);
    let mut sealed = vec![];
    rec.start(
        &Recovery::default(),
        Restart::PowerCut,
        40,
        &mut log,
        &mut sealed,
    )
    .unwrap();
    assert_eq!(sealed[0].class, Class::P0);
    let (boot, gap) = gaps_in(&log)[0];
    assert_eq!(
        (boot, gap.reason, gap.lost_records),
        (2, GapReason::PowerOff, 0)
    );
    assert_eq!(
        (gap.from_boot, gap.from_mono_ms, gap.to_mono_ms),
        (1, 0, 40),
        "boot 1 sealed at 5,000 ms, and had no time before 0"
    );
}

#[test]
fn a_second_power_cut_before_the_first_block_does_not_hide_the_first_outage() {
    let (mut log, mut rec) = rig(1 << 20);
    rec.sample(Class::P1, &speed(), false, 1_000, Value::F64(1.0));
    rec.flush(5_000, &mut log, &mut vec![]).unwrap();

    // Boot 2 dies at every byte of its first writes; boot 3 must account for boot 1's end.
    for bytes in 0..400 {
        let mut storage = log.storage().clone();
        storage.cut_power_after(bytes);
        let (mut l2, mut r2) = open_as(storage, 2);
        let durable = r2
            .start(
                &Recovery::default(),
                Restart::PowerCut,
                40,
                &mut l2,
                &mut vec![],
            )
            .is_ok();
        let mut storage = l2.into_storage();
        storage.power_on();
        let (mut l3, mut r3) = open_as(storage, 3);
        r3.start(
            &Recovery::default(),
            Restart::PowerCut,
            7,
            &mut l3,
            &mut vec![],
        )
        .unwrap();
        let from: Vec<_> = gaps_in(&l3)
            .iter()
            .map(|(_, g)| (g.from_boot, g.from_mono_ms))
            .collect();
        assert!(
            from.contains(&(1, 0)),
            "cut after {bytes}, durable {durable}: {from:?}"
        );
    }
}

#[test]
fn nothing_is_sealed_while_the_outage_cannot_be_declared() {
    let (mut log, mut rec) = after_an_outage();
    log.storage_mut().cut_power_after(0);
    rec.start(
        &Recovery::default(),
        Restart::PowerCut,
        40,
        &mut log,
        &mut vec![],
    )
    .unwrap_err();
    log.storage_mut().power_on();
    rec.sample(Class::P1, &speed(), false, 50, Value::F64(2.0));
    let mut sealed = vec![];
    rec.tick(6_000, &mut log, &mut sealed).unwrap();
    assert_eq!(
        sealed.iter().map(|s| s.class).collect::<Vec<_>>(),
        [Class::P0, Class::P1]
    );
}

#[test]
fn an_evicted_outage_is_declared_again_in_a_block_of_its_own_boot() {
    let (mut log, mut rec) = after_an_outage_with(16_384);
    rec.start(
        &Recovery::default(),
        Restart::PowerCut,
        40,
        &mut log,
        &mut vec![],
    )
    .unwrap(); // P0's first record
    fill_p0_until_it_evicts(&mut rec, &mut log);
    assert!(
        gaps_in(&log)
            .iter()
            .any(|(boot, g)| (*boot, g.from_boot, g.from_mono_ms) == (2, 1, 0))
    );
}

#[test]
fn rot_in_one_declaration_restates_only_what_it_carried() {
    let (mut log, mut rec) = after_two_outages(); // boots 1 -> 2 -> 3, each outage in its own P0 record
    rot_the_record_that_carries(&mut log, 1);
    let before = gaps_in(&log).len();
    rec.tick(10_000, &mut log, &mut vec![]).unwrap();
    let new = &gaps_in(&log)[before..];
    assert!(
        new.iter()
            .any(|(_, g)| g.from_boot == 1 && g.lost_records == 0)
    );
    assert!(
        !new.iter()
            .any(|(_, g)| g.from_boot == 2 && g.lost_records == 0)
    );
}

#[test]
fn the_largest_declaration_fits_the_reserve() {
    // 8 losses and 4 outages, every integer at its widest.
    assert!(
        largest_declaration_bytes() <= DECLARATION_MAX && DECLARATION_MAX <= DECLARATION_RESERVE
    );
}

/// Boot 2's outage gap, as `after_an_outage` leaves it to be declared.
fn first_outage(reason: GapReason, to_mono_ms: u64) -> (u32, Gap) {
    let gap = Gap {
        reason,
        lost_class: 0,
        from_boot: 1,
        from_mono_ms: 0,
        to_mono_ms,
        lost_first_seq: 0,
        lost_records: 0,
    };
    (2, gap)
}

#[test]
fn an_update_is_not_called_a_power_cut() {
    let (mut log, mut rec) = after_an_outage();
    rec.start(
        &Recovery::default(),
        Restart::Update,
        40,
        &mut log,
        &mut vec![],
    )
    .unwrap();
    assert_eq!(gaps_in(&log), [first_outage(GapReason::UpdateReboot, 40)]);
}

#[test]
fn a_first_boot_has_no_outage() {
    let (mut log, mut rec) = rig(1 << 20);
    start(&mut log, &mut rec, 40);
    assert!(blocks(&log, Class::P0).is_empty());
}

/// The outages the log declares: the boot each ended in and when, and from when.
fn outages(log: &DurableLog<MemStorage>) -> Vec<((u32, u64), (u32, u64))> {
    let gaps = gaps_in(log)
        .into_iter()
        .filter(|(_, g)| g.lost_records == 0);
    gaps.map(|(boot, g)| ((g.from_boot, g.from_mono_ms), (boot, g.to_mono_ms)))
        .collect()
}

/// Nothing was sealed, so no number was used: boot 1 dies with a sample in RAM, then at each byte
/// of its first record.
#[test]
fn a_log_that_never_held_a_record_declares_no_outage() {
    let whole = {
        let (log, _) = after_an_outage();
        log.used()
    };
    for bytes in 0..whole {
        let (mut log, mut rec) = rig(1 << 20);
        start(&mut log, &mut rec, 40);
        rec.sample(Class::P1, &speed(), false, 1_000, Value::F64(1.0));
        log.storage_mut().cut_power_after(bytes);
        rec.flush(5_000, &mut log, &mut vec![]).unwrap_err();
        let (mut log, mut rec) = restart(log, 2);
        start(&mut log, &mut rec, 40);
        assert!(blocks(&log, Class::P0).is_empty(), "cut after {bytes}");
    }
}

/// Boot 1 sealed one record in each of `classes`, and the headers of all of them rotted before
/// the metadata named one. Only the trailers are left, and they name no boot.
fn only_trailers_left(classes: &[Class]) -> MemStorage {
    let (mut log, mut rec) = rig(1 << 20);
    for &class in classes {
        rec.sample(class, &speed(), false, 1_000, Value::F64(1.0));
    }
    rec.flush(5_000, &mut log, &mut vec![]).unwrap();
    let mut storage = log.into_storage();
    for &class in classes {
        // Two bits, so that the header is not repaired.
        storage.corrupt(class, 10);
        storage.corrupt(class, 40);
    }
    storage
}

#[test]
fn an_outage_no_record_dates_is_declared_from_the_start_of_time() {
    for classes in [&[Class::P0][..], &[Class::P1], &[Class::P0, Class::P1]] {
        let (mut log, recovery) = DurableLog::open(only_trailers_left(classes)).unwrap();
        assert_eq!(
            (log.last_boot(), recovery.corrupt.len()),
            (None, classes.len())
        );
        let mut rec = eager(2);
        rec.start(&recovery, Restart::PowerCut, 40, &mut log, &mut vec![])
            .unwrap();
        assert_eq!(outages(&log), [((0, 0), (2, 40))], "{classes:?}");
        for &class in classes {
            assert!(is_declared(&log, class, 0), "{classes:?}");
        }

        // The next boot measures from that declaration, 40 ms into boot 2, and says nothing of the
        // first outage.
        let (mut log, mut rec) = restart(log, 3);
        start(&mut log, &mut rec, 7);
        let both = [((0, 0), (2, 40)), ((2, 0), (3, 7))];
        assert_eq!(outages(&log), both, "{classes:?}");
    }
}

/// Boot 2 dies at each byte of what it writes first. Either its declaration is durable, or boot 3
/// declares both outages as one.
#[test]
fn a_second_power_cut_does_not_hide_an_outage_no_record_dates() {
    let mut seen = [false; 2];
    for bytes in 0..600 {
        let (mut log, recovery) =
            DurableLog::open(only_trailers_left(&[Class::P0, Class::P1])).unwrap();
        log.storage_mut().cut_power_after(bytes);
        let started = eager(2).start(&recovery, Restart::PowerCut, 40, &mut log, &mut vec![]);
        let mut storage = log.into_storage();
        storage.power_on();
        let (mut log, recovery) = DurableLog::open(storage).unwrap();
        eager(3)
            .start(&recovery, Restart::PowerCut, 7, &mut log, &mut vec![])
            .unwrap();
        let expected = match started {
            Ok(()) => vec![((0, 0), (2, 40)), ((2, 0), (3, 7))],
            Err(_) => vec![((0, 0), (3, 7))],
        };
        assert_eq!(outages(&log), expected, "cut after {bytes}");
        seen[usize::from(started.is_ok())] = true;
    }
    assert_eq!(seen, [true; 2]);
}

/// A block was dropped before any was stored: only the metadata says that its numbers are used.
#[test]
fn an_outage_after_only_dropped_blocks_is_declared_from_the_start_of_time() {
    let (mut log, _) = rig(1 << 20);
    log.skip(Class::P2, 3).unwrap();
    let (mut log, mut rec) = restart(log, 2);
    assert_eq!((log.last_boot(), log.used()), (None, 0));
    start(&mut log, &mut rec, 40);
    assert_eq!(outages(&log), [((0, 0), (2, 40))]);
}

/// The metadata names the newest record before the last one goes, so no more is overstated.
#[test]
fn an_outage_after_every_record_was_uploaded_is_measured_from_the_newest_one() {
    let (mut log, mut rec) = rig(1 << 20);
    rec.sample(Class::P1, &speed(), false, 60_000, Value::F64(1.0));
    rec.flush(65_000, &mut log, &mut vec![]).unwrap();
    upload(&mut log);
    let end = log.next_seq(Class::P1);
    log.ack(Class::P1, end, end).unwrap();
    assert_eq!(log.used(), 0);
    let (mut log, mut rec) = restart(log, 2);
    start(&mut log, &mut rec, 40);
    assert_eq!(outages(&log), [((1, 55_000), (2, 40))]);
}

#[test]
fn the_outage_and_what_open_found_missing_go_in_one_block() {
    let (mut log, mut rec) = after_an_outage();
    let mut sealed = vec![];
    let found = recovery(vec![range(Class::P2, 4, 3)]);
    rec.start(&found, Restart::PowerCut, 40, &mut log, &mut sealed)
        .unwrap();
    assert_eq!(sealed.len(), 1);
    assert!(is_declared(&log, Class::P2, 4) && is_declared(&log, Class::P2, 6));
    assert!(gaps_in(&log).contains(&first_outage(GapReason::PowerOff, 40)));
}

#[test]
fn a_recorder_that_was_never_started_still_declares_the_outage_first() {
    let (mut log, mut rec) = after_an_outage();
    rec.sample(Class::P0, &speed(), false, 50, Value::F64(2.0));
    rec.flush(60, &mut log, &mut vec![]).unwrap();
    let blocks = blocks(&log, Class::P0);
    assert_eq!(gaps_in(&log), [first_outage(GapReason::PowerOff, 60)]);
    assert!(!blocks[0].gaps.is_empty() && !blocks[1].columns.is_empty());
}

/// A boot id used twice, by a device that could not store the next one: the clock seems to run
/// back, and no block may hold a gap that ends before it starts. It ends no earlier than the
/// record it is measured from.
#[test]
fn an_outage_within_one_boot_id_never_ends_before_it_starts() {
    let (mut log, mut rec) = rig(1 << 20);
    rec.sample(Class::P1, &speed(), false, 60_000, Value::F64(1.0));
    rec.flush(65_000, &mut log, &mut vec![]).unwrap();
    let (mut log, mut rec) = restart(log, 1);
    start(&mut log, &mut rec, 40);
    assert_eq!(outages(&log), [((1, 55_000), (1, 65_000))]);
}

/// Whether a declared outage holds `ms` of `boot`.
fn told(log: &DurableLog<MemStorage>, boot: u32, ms: u64) -> bool {
    let at = (boot, ms);
    outages(log)
        .iter()
        .any(|(from, to)| *from <= at && at <= *to)
}

/// The times of a class's samples that `boot` made durable.
fn stored(log: &DurableLog<MemStorage>, class: Class, boot: u32) -> Vec<u64> {
    let blocks = blocks(log, class).into_iter().filter(|b| b.boot_id == boot);
    let columns = blocks.flat_map(|b| b.columns);
    let samples = columns.flat_map(|c| c.samples);
    samples.map(|(ms, _)| ms).collect()
}

/// The power goes at each byte of what one tick writes, so also between two classes' blocks. What
/// each class lost is declared, though the block of a class above it is durable and newer (#206).
/// At the slowest tick the shell may keep, that is nearly 10 s: the gap may not start any later.
#[test]
fn a_cut_between_two_classes_writes_hides_nothing_of_either() {
    // Each class has a sample every second, 1 ms after it: just after a tick. At a tick a second
    // the blocks are sealed at 6, 12 and 18 s; at one every 5 s, at 10 and 20 s.
    for (tick_ms, last, oldest) in [(1_000, 18_000, 5_999), (5_000, 20_000, 9_999)] {
        let mut hidden_before = 0;
        for bytes in 0.. {
            let (mut log, mut rec) = rig(1 << 20);
            start(&mut log, &mut rec, 0);
            for second in 0..last / 1_000 {
                let value = Value::F64(second as f64);
                for class in Class::ALL {
                    rec.sample(class, &speed(), false, second * 1_000 + 1, value.clone());
                }
                let now = (second + 1) * 1_000;
                if now == last {
                    log.storage_mut().cut_power_after(bytes);
                }
                if now % tick_ms == 0 {
                    let ticked = rec.tick(now, &mut log, &mut vec![]);
                    assert!(ticked.is_ok() || now == last);
                }
            }
            let whole = !log.storage().is_dead();
            let (mut log, mut rec) = restart(log, 2);
            let newest = log.last_boot().unwrap().1;
            start(&mut log, &mut rec, 40);
            for class in Class::ALL {
                let stored = stored(&log, class, 1);
                for ms in (0..last).step_by(1_000).map(|s| s + 1) {
                    if stored.contains(&ms) {
                        continue;
                    }
                    assert!(told(&log, 1, ms), "cut after {bytes}: {class:?} lost {ms}");
                    hidden_before = hidden_before.max(newest.saturating_sub(ms));
                }
            }
            if whole {
                break;
            }
        }
        assert_eq!(hidden_before, oldest, "ticking every {tick_ms} ms");
    }
}

/// The device is suspended with samples in memory, and the power goes at each byte of the first tick
/// after it. The blocks from before are written first, dated before, so that a cut between two
/// classes' writes leaves a gap that holds what the others lost (#232).
#[test]
fn a_cut_after_a_jump_of_the_clock_hides_nothing_from_before_it() {
    // What first tells the recorder of the jump: a tick, a sample, an anchor, an entry or a flush.
    for first in 0..5 {
        let mut between = 0;
        for bytes in 0.. {
            let (mut log, mut rec) = rig(1 << 20);
            start(&mut log, &mut rec, 0);
            let given: Vec<u64> = (1_000..=8_000).step_by(1_000).collect();
            for &ms in &given {
                for class in Class::ALL {
                    rec.sample(class, &speed(), false, ms, Value::F64(ms as f64));
                }
                rec.tick(ms, &mut log, &mut vec![]).unwrap();
            }
            log.storage_mut().cut_power_after(bytes);
            let now = 3_600_000;
            match first {
                1 => rec.sample(Class::P0, &speed(), false, now, Value::F64(0.5)),
                2 => rec.anchor(TimeAnchor {
                    mono_ms: now,
                    utc_ms: 1_794_487_144_000,
                    source: AnchorSource::Gnss,
                    quality: 2,
                    valid: true,
                    leap: Leap::None,
                }),
                3 => {
                    let entry = Entry {
                        mono_ms: now,
                        ..note("awake")
                    };
                    rec.entry(entry).unwrap();
                }
                _ => {}
            }
            // The cut makes it fail.
            let _ = if first == 4 {
                rec.flush(now, &mut log, &mut vec![])
            } else {
                rec.tick(now, &mut log, &mut vec![])
            };
            let whole = !log.storage().is_dead();
            let (mut log, mut rec) = restart(log, 2);
            start(&mut log, &mut rec, 40);
            let kept = Class::ALL.map(|class| stored(&log, class, 1));
            between += usize::from(kept[0].len() > kept[2].len());
            for (class, kept) in Class::ALL.into_iter().zip(&kept) {
                for ms in &given {
                    assert!(
                        kept.contains(ms) || told(&log, 1, *ms),
                        "case {first}, cut after {bytes}: {class:?} lost {ms}"
                    );
                }
            }
            if whole {
                break;
            }
        }
        assert!(between > 0, "no cut fell between two classes");
    }
}

/// The outage before this boot could not be declared yet when the clock jumped. The declaration is
/// dated before the jump as well, like the oldest of the blocks that waited for it: it is written
/// before them.
#[test]
fn an_outage_declared_after_a_jump_is_dated_before_it() {
    for bytes in 0.. {
        let (mut log, mut rec) = after_an_outage();
        log.storage_mut().cut_power_after(0);
        let none = Recovery::default();
        rec.start(&none, Restart::PowerCut, 40, &mut log, &mut vec![])
            .unwrap_err();
        for ms in (1_000..=30_000).step_by(1_000) {
            rec.sample(Class::P1, &speed(), false, ms, Value::F64(ms as f64));
            rec.tick(ms, &mut log, &mut vec![]).unwrap_err();
        }
        log.storage_mut().power_on();
        log.storage_mut().cut_power_after(bytes);
        let whole = rec.tick(3_600_000, &mut log, &mut vec![]).is_ok();
        let (mut log, mut rec) = restart(log, 3);
        start(&mut log, &mut rec, 7);
        let stored = stored(&log, Class::P1, 2);
        for ms in (1_000..=30_000).step_by(1_000) {
            let kept = stored.contains(&ms);
            assert!(kept || told(&log, 2, ms), "cut after {bytes}: lost {ms}");
        }
        if whole {
            // The blocks of 6, 12, 18 and 24 s are written, and that of 30 s waits for the next tick.
            let both = [((1, 0), (2, 6_000)), ((2, 14_000), (3, 7))];
            assert_eq!(outages(&log), both);
            return;
        }
    }
}

/// A class that said nothing for hours does not lengthen the gap: it is measured from the newest
/// record of any class.
#[test]
fn a_quiet_class_does_not_lengthen_the_gap() {
    let hours = 3 * 3_600_000;
    // P2 speaks once at the start, and in one case once more, too late to be sealed.
    for speaks_again in [false, true] {
        let (mut log, mut rec) = rig(1 << 20);
        rec.sample(Class::P2, &speed(), false, 1_000, Value::F64(1.0));
        for ms in (1_000..=hours).step_by(1_000) {
            rec.sample(Class::P0, &speed(), true, ms, Value::F64(1.0));
            if speaks_again && ms == hours {
                rec.sample(Class::P2, &speed(), false, ms, Value::F64(2.0));
            }
            rec.tick(ms, &mut log, &mut vec![]).unwrap();
        }
        let (mut log, mut rec) = restart(log, 2);
        let (boot, newest) = log.last_boot().unwrap();
        assert!(boot == 1 && newest > hours - 6_000);
        start(&mut log, &mut rec, 40);
        assert_eq!(outages(&log), [((1, newest - 10_000), (2, 40))]);
        assert!(told(&log, 1, hours));
        assert_eq!(stored(&log, Class::P2, 1), [1_000]);
    }
}

/// The declaration fails for half a minute, and is then written. It ends where the oldest block that
/// waited for it was finished: the blocks go with a power cut before they are written, and the gap
/// after that starts only 10 s before the newest record.
#[test]
fn an_outage_declared_late_lasts_until_it_is_written() {
    for bytes in 0.. {
        let (mut log, mut rec) = after_an_outage();
        log.storage_mut().cut_power_after(0);
        rec.start(
            &Recovery::default(),
            Restart::PowerCut,
            40,
            &mut log,
            &mut vec![],
        )
        .unwrap_err();
        for ms in (1_000..30_000).step_by(1_000) {
            rec.sample(Class::P1, &speed(), false, ms, Value::F64(ms as f64));
            rec.tick(ms, &mut log, &mut vec![]).unwrap_err();
        }
        log.storage_mut().power_on();
        log.storage_mut().cut_power_after(bytes);
        let whole = rec.tick(30_000, &mut log, &mut vec![]).is_ok();
        let (mut log, mut rec) = restart(log, 3);
        start(&mut log, &mut rec, 7);
        let stored = stored(&log, Class::P1, 2);
        for ms in (1_000..30_000).step_by(1_000) {
            let kept = stored.contains(&ms);
            assert!(kept || told(&log, 2, ms), "cut after {bytes}: lost {ms}");
        }
        if whole {
            let both = [((1, 0), (2, 6_000)), ((2, 20_000), (3, 7))];
            assert_eq!(outages(&log), both);
            return;
        }
    }
}

/// A declaration of several records fails after the first, which holds this boot's outage. That is
/// durable, so the next try, later, does not declare a longer one beside it.
#[test]
fn an_outage_in_a_half_written_declaration_is_not_declared_again() {
    let mut halves = 0;
    for bytes in 0..1_500 {
        // The record that declares boot 1's outage, in boot 2, is gone: boot 4 says it again.
        let (log, _) = after_two_outages();
        let (mut log, mut rec) = restart(log, 4);
        let found = recovery(vec![range(Class::P0, 0, 1)]);
        log.storage_mut().cut_power_after(bytes);
        let started = rec.start(&found, Restart::PowerCut, 40, &mut log, &mut vec![]);
        log.storage_mut().power_on();
        let ours = |log: &_| outages(log).iter().filter(|(_, to)| to.0 == 4).count();
        halves += usize::from(started.is_err() && ours(&log) == 1);
        rec.tick(9_000, &mut log, &mut vec![]).unwrap();
        assert_eq!(ours(&log), 1, "cut after {bytes}");
        assert!(told(&log, 3, 5_000) && told(&log, 4, 40));
    }
    assert!(halves > 0, "no cut fell between the two records");
}

/// Boots that each die within 10 s of their start, with samples in memory. No gap reaches back
/// past the 0 ms of the boot it starts in, and together they hold everything that was lost.
#[test]
fn several_short_boots_in_a_row_hide_nothing() {
    let (mut log, mut rec) = after_an_outage();
    for boot in 2..=6 {
        if boot > 2 {
            (log, rec) = restart(log, boot);
        }
        start(&mut log, &mut rec, 40);
        for ms in (1_000..=4_000).step_by(1_000) {
            rec.sample(Class::P1, &speed(), false, ms, Value::F64(ms as f64));
            rec.tick(ms, &mut log, &mut vec![]).unwrap();
        }
    }
    let each: Vec<_> = (2..=6).map(|boot| ((boot - 1, 0), (boot, 40))).collect();
    assert_eq!(outages(&log), each);
    for boot in 2..=5 {
        assert!([1_000, 4_000].iter().all(|ms| told(&log, boot, *ms)));
    }
}

#[test]
fn a_full_store_still_declares_the_outage_before_the_new_boots_first_block() {
    let (mut log, mut rec) = rig(8_192);
    for t in 0..60 {
        rec.entry(note(&"x".repeat(900))).unwrap();
        rec.flush(t, &mut log, &mut vec![]).unwrap();
    }
    // The last boot used the reserve as well, down to what the largest declaration needs.
    while log.used() + 300 < log.storage().capacity() - DECLARATION_MAX {
        log.append_declaration(1, 60, 1, &[0; 100]).unwrap();
    }
    let (mut log, mut rec) = restart(log, 2);
    let mut sealed = vec![];
    rec.start(
        &Recovery::default(),
        Restart::PowerCut,
        40,
        &mut log,
        &mut sealed,
    )
    .unwrap();
    assert!(!sealed.is_empty());
    let outage = |(boot, g): &(u32, Gap)| *boot == 2 && (g.from_boot, g.from_mono_ms) == (1, 0);
    assert!(gaps_in(&log).iter().any(outage));
}

// What format 2 adds: the front of a class, and what is owed

/// `evict_through` leaves a record that rotted at the very front out of the range it returns.
#[test]
fn a_rotted_header_at_the_very_front_is_declared_with_the_eviction_that_removes_it() {
    let ops = RefCell::new(Vec::new());
    let storage = Recording {
        inner: MemStorage::new(3_000 + DECLARATION_RESERVE),
        ops: &ops,
    };
    let (mut log, _) = DurableLog::open(storage).unwrap();
    let mut rec = eager(1);
    for t in 0..3 {
        put(&mut rec, &mut log, Class::P2, t, 600);
    }
    log.storage_mut().inner.corrupt(Class::P2, 10);
    assert_eq!(log.front_seq(Class::P2), 0);
    assert_eq!(log.first_retained_seq(Class::P2).unwrap(), 2);

    ops.borrow_mut().clear();
    put(&mut rec, &mut log, Class::P1, 3, 1_500);
    assert_eq!(ops.borrow()[..2], ["append P0", "trim P2"]);
    for seq in 0..log.first_retained_seq(Class::P2).unwrap() {
        assert!(is_declared(&log, Class::P2, seq), "P2 {seq} undeclared");
    }
}

/// Each failed trim leaves a durable declaration behind. The next try must not need another.
#[test]
fn declaring_an_eviction_that_keeps_failing_does_not_use_the_reserve_up() {
    struct NoTrim<'a> {
        inner: MemStorage,
        broken: &'a Cell<bool>,
    }
    impl Storage for NoTrim<'_> {
        fn capacity(&self) -> u64 {
            self.inner.capacity()
        }
        fn start(&self, class: Class) -> u64 {
            self.inner.start(class)
        }
        fn end(&self, class: Class) -> u64 {
            self.inner.end(class)
        }
        fn append(&mut self, class: Class, data: &[u8]) -> Result<(), StorageError> {
            self.inner.append(class, data)
        }
        fn read(&self, class: Class, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
            self.inner.read(class, offset, buf)
        }
        fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
            if self.broken.get() {
                return Err(StorageError::Io);
            }
            self.inner.trim_front(class, new_start)
        }
        fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
            self.inner.truncate(class, new_end)
        }
        fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.read_meta(slot)
        }
        fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
            self.inner.write_meta(slot, data)
        }
    }
    let broken = Cell::new(false);
    let storage = NoTrim {
        inner: MemStorage::new(4_000 + DECLARATION_RESERVE),
        broken: &broken,
    };
    let (mut log, _) = DurableLog::open(storage).unwrap();
    let mut rec = eager(1);
    let blob = def(3, ValueType::Blob);
    for t in 0..5 {
        put(&mut rec, &mut log, Class::P2, t, 600);
    }
    broken.set(true);
    for t in 5..60 {
        rec.sample(Class::P2, &blob, true, t, Value::Blob(vec![9; 600]));
        let _ = rec.tick(t, &mut log, &mut vec![]);
    }
    broken.set(false);
    // Once the flash works again the device records again, and every loss is known. P2 may not:
    // the declarations have its room until the server has them.
    put(&mut rec, &mut log, Class::P0, 60, 600);
    // A tick takes a few of the blocks that waited, the oldest first.
    for t in 61.. {
        if Class::ALL.iter().all(|&class| rec.waiting(class) == 0) {
            break;
        }
        rec.tick(t, &mut log, &mut vec![]).unwrap();
    }
    let recorded = |b: &Block| !b.columns.is_empty();
    assert!(blocks(&log, Class::P0).iter().any(recorded));
    // Declared, or owed in the metadata until there is room to.
    let owed = Summary::load(log.storage()).owed;
    let is_owed = |seq| {
        let mut gaps = owed.iter().map(|d| d.gap);
        gaps.any(|g| (g.lost_first_seq..g.lost_first_seq + g.lost_records).contains(&seq))
    };
    let held: Vec<_> = log.read_all(Class::P2).unwrap();
    for seq in 0..log.next_seq(Class::P2) {
        let kept =
            |r: &sl_core::log::Outgoing| (r.header.first_seq..r.header.end_seq()).contains(&seq);
        assert!(
            held.iter().any(kept) || is_declared(&log, Class::P2, seq) || is_owed(seq),
            "P2 {seq} undeclared"
        );
    }
}

/// The numbers of a dropped block may only be written down as used once its gap is.
#[test]
fn a_dropped_blocks_numbers_are_not_used_up_before_its_gap_is_stored() {
    let (mut log, mut rec) = rig(100_000);
    rec.sample(Class::P1, &speed(), true, 0, Value::F64(1.0));
    log.storage_mut().cut_power_after(0);
    rec.flush(1, &mut log, &mut vec![]).unwrap_err();
    log.storage_mut().power_on();
    log.set_epoch([1; 16]).unwrap(); // writes the metadata, and the next number with it
    // The power goes before the recorder runs again.
    let (log, _) = restart(log, 2);
    assert_eq!(log.next_seq(Class::P1), 0);
}

#[test]
fn a_gap_that_is_owed_survives_a_restart() {
    // No block may hold so long a blob. The power goes at each byte of what dropping it writes.
    let clean = open(100_000).into_storage();
    let mut found = false;
    for bytes in 0..600 {
        let (mut log, mut rec) = open_as(clean.clone(), 1);
        rec.sample(
            Class::P1,
            &def(2, ValueType::Blob),
            true,
            0,
            Value::Blob(vec![0; 20_000]),
        );
        log.storage_mut().cut_power_after(bytes);
        let _ = rec.flush(1, &mut log, &mut vec![]);
        let (mut log, mut rec) = restart(log, 2);
        start(&mut log, &mut rec, 5);
        for seq in 0..log.next_seq(Class::P1) {
            found = true;
            assert!(
                is_declared(&log, Class::P1, seq),
                "cut after {bytes}: P1 {seq}"
            );
        }
    }
    assert!(
        found,
        "no cut fell between the owed gap and its declaration"
    );
}

/// A store this small has no room for the outage beside the record it holds.
#[test]
fn nothing_is_sealed_while_there_is_no_room_to_declare_the_outage() {
    let (mut log, mut rec) = after_an_outage_with(1_700);
    let mut sealed = vec![];
    rec.start(
        &Recovery::default(),
        Restart::PowerCut,
        40,
        &mut log,
        &mut sealed,
    )
    .unwrap();
    rec.sample(Class::P1, &speed(), false, 50, Value::F64(2.0));
    rec.flush(60, &mut log, &mut sealed).unwrap();
    assert!(sealed.is_empty());
    assert_eq!(
        log.next_seq(Class::P1),
        2,
        "the block is neither sealed nor dropped"
    );
}

/// Rot after the last record of a class that reads holds its bytes until something is evicted:
/// they go with the eviction, declared, or a store full of them would never record again.
#[test]
fn rotted_records_that_no_sound_one_follows_are_evicted() {
    for class in Class::ALL {
        let mut log = open(4_000 + DECLARATION_RESERVE);
        let mut rec = eager(1);
        for t in 0..3 {
            put(&mut rec, &mut log, class, t, 1_000);
        }
        let held = log.read_all(class).unwrap();
        for record in &held {
            // Two bits of the header, so that it is not repaired.
            log.storage_mut().corrupt(class, record.offset + 10);
            log.storage_mut().corrupt(class, record.offset + 40);
        }
        let numbered = log.next_seq(class);
        let (mut log, recovery) = DurableLog::open(log.into_storage()).unwrap();
        assert_eq!(recovery.corrupt.len(), 1);
        assert!(log.read_all(class).unwrap().is_empty());
        let mut rec = eager(2);
        rec.start(&recovery, Restart::PowerCut, 5, &mut log, &mut vec![])
            .unwrap();
        put(&mut rec, &mut log, Class::P0, 10, 2_500);
        let recorded = |b: &Block| !b.columns.is_empty();
        assert!(blocks(&log, Class::P0).iter().any(recorded), "{class:?}");
        for seq in 0..numbered {
            assert!(is_declared(&log, class, seq), "{class:?} {seq} undeclared");
        }
    }
}

/// A record that rotted at the front goes with the eviction, and what it defined goes with it.
#[test]
fn a_definition_in_a_rotted_front_record_is_written_again_once_that_is_evicted() {
    let mut log = open(3_000 + DECLARATION_RESERVE);
    let mut rec = eager(1);
    rec.sample(Class::P2, &speed(), false, 0, Value::F64(1.0));
    rec.tick(0, &mut log, &mut vec![]).unwrap();
    put(&mut rec, &mut log, Class::P2, 1, 1_500);
    log.storage_mut().corrupt(Class::P2, 10);
    put(&mut rec, &mut log, Class::P1, 2, 1_500);
    assert!(log.read_all(Class::P2).unwrap().is_empty());
    upload(&mut log);
    let end = log.next_seq(Class::P1);
    log.ack(Class::P1, end, end).unwrap();

    rec.sample(Class::P2, &speed(), false, 3, Value::F64(1.0));
    rec.tick(3, &mut log, &mut vec![]).unwrap();
    let last = blocks(&log, Class::P2).pop().unwrap();
    assert_eq!((last.defines.len(), last.record_count()), (1, 2));
}

/// Nobody read the record between its rot and its eviction.
#[test]
fn an_outage_in_rot_at_the_end_of_p0_is_declared_again_when_that_is_evicted() {
    let (mut log, mut rec) = after_an_outage_with(3_000 + DECLARATION_RESERVE);
    rec.start(
        &Recovery::default(),
        Restart::PowerCut,
        40,
        &mut log,
        &mut vec![],
    )
    .unwrap();
    let outage = log.read_all(Class::P0).unwrap()[0].offset;
    log.storage_mut().corrupt(Class::P0, outage + 10);
    log.storage_mut().corrupt(Class::P0, outage + 40);
    assert!(gaps_in(&log).is_empty());
    put(&mut rec, &mut log, Class::P0, 50, 2_550);
    rec.flush(60, &mut log, &mut vec![]).unwrap();
    assert!(log.read_all(Class::P1).unwrap().is_empty());
    let from: Vec<_> = gaps_in(&log)
        .iter()
        .map(|(boot, g)| (*boot, g.from_boot, g.from_mono_ms))
        .collect();
    assert!(from.contains(&(2, 1, 0)), "{from:?}");
}

/// What a failed append left is cut before the declaration is written, which then begins where
/// that did.
#[test]
fn evicting_what_a_failed_append_left_spares_the_declaration() {
    let mut log = open(2_000 + DECLARATION_RESERVE);
    let mut rec = eager(1);
    let def = def(1, ValueType::Blob);
    rec.sample(Class::P0, &def, false, 1, Value::Blob(vec![7; 1_780]));
    log.storage_mut().cut_power_after(1_920);
    rec.tick(1, &mut log, &mut vec![]).unwrap_err();
    log.storage_mut().power_on();
    assert_eq!(log.used(), 1_920);

    rec.tick(2, &mut log, &mut vec![]).unwrap();
    rec.tick(3, &mut log, &mut vec![]).unwrap();
    assert!(is_declared(&log, Class::P0, 0));
}

/// Whichever write fails: once the gap of a dropped block is declared, no later boot hands out
/// the numbers it names.
#[test]
fn a_declared_number_is_not_used_again_after_a_failed_write() {
    let def = def(1, ValueType::Blob);
    for bytes in 0..1_200 {
        let mut log = open(4_000 + DECLARATION_RESERVE);
        let mut rec = eager(1);
        // It never fits, so it is dropped.
        rec.sample(Class::P1, &def, false, 1, Value::Blob(vec![7; 5_000]));
        log.storage_mut().cut_power_after(bytes);
        let _ = rec.tick(1, &mut log, &mut vec![]);
        log.storage_mut().power_on();
        rec.tick(2, &mut log, &mut vec![]).unwrap();
        assert!(is_declared(&log, Class::P1, 0), "failed after {bytes}");
        let (log, _) = DurableLog::open(log.into_storage()).unwrap();
        assert_eq!(log.next_seq(Class::P1), 2, "failed after {bytes}");
    }
}
