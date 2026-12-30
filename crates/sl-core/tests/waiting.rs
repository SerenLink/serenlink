//! Finished blocks that wait in memory while the storage refuses (#264): how many may, what becomes
//! of the rest, and how they reach the log once the storage works again.
mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::rig::*;
use proptest::prelude::*;
use sl_core::log::{DECLARATION_RESERVE, DurableLog, Recovery};
use sl_core::mem_storage::MemStorage;
use sl_core::record::{HEADER_LEN, Header, MAX_RECORD_BLOCK};
use sl_core::recorder::{
    MAX_BACKLOG_PER_TICK, MAX_WAITING_BLOCKS, MAX_WAITING_BYTES, Recorder, RecorderConfig, Restart,
};
use sl_core::storage::{Storage, StorageError};
use sl_core::summary::Summary;
use sl_proto::block::{Define, Leap, TimeAnchor};
use sl_proto::ids::Class;
use sl_proto::record::{AnchorSource, Gap};
use sl_proto::value::{Value, ValueType};

const HOUR: u64 = 3_600_000;

fn anchor(mono_ms: u64) -> TimeAnchor {
    TimeAnchor {
        mono_ms,
        utc_ms: 1_794_487_144_000 + mono_ms,
        source: AnchorSource::Gnss,
        quality: 2,
        valid: true,
        leap: Leap::None,
    }
}

fn refuse(log: &mut MemLog) {
    log.storage_mut().cut_power_after(0);
}

fn allow(log: &mut MemLog) {
    log.storage_mut().power_on();
}

/// The time and value of every sample that a class holds of `boot`, oldest first.
fn samples<S: Storage>(log: &DurableLog<S>, class: Class, boot: u32) -> Vec<(u64, Value)> {
    let blocks = blocks(log, class).into_iter().filter(|b| b.boot_id == boot);
    let columns = blocks.flat_map(|b| b.columns);
    columns.flat_map(|c| c.samples).collect()
}

fn times<S: Storage>(log: &DurableLog<S>, class: Class, boot: u32) -> BTreeSet<u64> {
    let samples = samples(log, class, boot).into_iter();
    samples.map(|(ms, _)| ms).collect()
}

/// The gaps that name lost records of a class.
fn losses<S: Storage>(log: &DurableLog<S>, class: Class) -> Vec<Gap> {
    let gaps = gaps_in(log).into_iter().map(|(_, gap)| gap);
    gaps.filter(|g| g.lost_records > 0 && g.lost_class == class as u8)
        .collect()
}

/// Whether one of `gaps`, each with the boot it ends in, says that a sample of `class` at `ms` of
/// `boot` may be lost.
fn covers(gaps: &[(u32, Gap)], class: Class, boot: u32, ms: u64) -> bool {
    gaps.iter().any(|(end_boot, g)| {
        let ours = g.lost_records == 0 || g.lost_class == class as u8;
        ours && (g.from_boot, g.from_mono_ms) <= (boot, ms)
            && (boot, ms) <= (*end_boot, g.to_mono_ms)
    })
}

fn told<S: Storage>(log: &DurableLog<S>, class: Class, boot: u32, ms: u64) -> bool {
    covers(&gaps_in(log), class, boot, ms)
}

/// Every number of a class is used once, and is either held or declared lost, not both.
fn check_numbers<S: Storage>(log: &DurableLog<S>, class: Class) {
    let mut held = BTreeSet::new();
    for record in log.read_all(class).unwrap() {
        for seq in record.header.first_seq..record.header.end_seq() {
            assert!(held.insert(seq), "{class:?} {seq} is used twice");
        }
    }
    let gaps = losses(log, class);
    for seq in 0..log.next_seq(class) {
        let numbers = |g: &Gap| g.lost_first_seq..g.lost_first_seq + g.lost_records;
        let lost = gaps.iter().any(|g| numbers(g).contains(&seq));
        let held = held.contains(&seq);
        assert!(held != lost, "{class:?} {seq}: held {held}, lost {lost}");
    }
}

/// Every column of a boot has its definition in its own block or in one before it, and that is the
/// one it was recorded with: `unit_at` gives the unit of a signal at a time.
fn check_definitions<S: Storage>(log: &DurableLog<S>, unit_at: impl Fn(Class, u32, u64) -> String) {
    for class in Class::ALL {
        let mut known: BTreeMap<(u32, u32), Define> = BTreeMap::new();
        for block in blocks(log, class) {
            for def in &block.defines {
                known.insert((block.boot_id, def.local_id), def.clone());
            }
            for column in &block.columns {
                let Some(def) = known.get(&(block.boot_id, column.local_id)) else {
                    panic!(
                        "{class:?} has a signal {} without a define",
                        column.local_id
                    );
                };
                assert_eq!(def.value_type, column.value_type);
                for (ms, _) in &column.samples {
                    assert_eq!(def.unit, unit_at(class, block.boot_id, *ms));
                }
            }
        }
    }
}

/// Tick once a second until nothing waits. Returns the time then.
fn drain(log: &mut MemLog, rec: &mut Recorder, mut now: u64) -> u64 {
    while Class::ALL.iter().any(|&class| rec.waiting(class) > 0) {
        now += 1_000;
        rec.tick(now, log, &mut vec![]).unwrap();
    }
    now
}

/// The storage refuses everything for four hours. What waits stays within the limit, and what was
/// dropped for that is declared once the storage works again: exactly that, and its time.
#[test]
fn what_waits_for_a_storage_that_refuses_has_a_limit_and_the_rest_is_declared() {
    let (mut log, mut rec) = rig(64 << 20);
    start(&mut log, &mut rec, 0);
    refuse(&mut log);
    let given: Vec<u64> = (1_000..=4 * HOUR).step_by(1_000).collect();
    for &ms in &given {
        for class in Class::ALL {
            rec.sample(class, &speed(), false, ms, Value::F64(ms as f64));
        }
        assert!(rec.tick(ms, &mut log, &mut vec![]).is_err() || ms < 6_000);
        for class in Class::ALL {
            assert!(rec.waiting(class) <= MAX_WAITING_BLOCKS);
        }
    }
    allow(&mut log);
    let now = drain(&mut log, &mut rec, 4 * HOUR);
    rec.flush(now, &mut log, &mut vec![]).unwrap();
    for class in Class::ALL {
        check_numbers(&log, class);
        // Half an hour is kept, and the newest of it.
        let kept = times(&log, class, 1);
        let oldest = *kept.first().unwrap();
        assert!(
            (1_790_000..=2_200_000).contains(&(4 * HOUR - oldest)),
            "{oldest}"
        );
        assert!(kept.iter().eq(given.iter().filter(|ms| **ms >= oldest)));
        // The gap holds what was lost and nothing that was kept.
        let lost = given.iter().filter(|ms| **ms < oldest).count() as u64;
        let gaps = losses(&log, class);
        // The definitions are handed on, but for one: when the first write failed, no other block
        // of P0 was in memory yet.
        let defines = u64::from(class == Class::P0);
        let records: u64 = gaps.iter().map(|g| g.lost_records).sum();
        assert_eq!(records, lost + defines);
        assert_eq!(gaps.iter().map(|g| g.from_mono_ms).min(), Some(1_000));
        let last = gaps.iter().map(|g| g.to_mono_ms).max().unwrap();
        assert!((oldest - 1_000..=oldest + 5_000).contains(&last), "{last}");
    }
    check_definitions(&log, |_, _, _| "m/s".into());
}

/// After the storage is back, a tick writes only some of what waits, the oldest first over all
/// classes, and dates it with the tick that left it. A flush writes all.
#[test]
fn one_tick_seals_a_limited_number_of_blocks() {
    for flush in [false, true] {
        let (mut log, mut rec) = rig(1 << 20);
        start(&mut log, &mut rec, 0);
        refuse(&mut log);
        for ms in (1_000..=600_000).step_by(1_000) {
            for class in [Class::P1, Class::P2] {
                rec.sample(class, &speed(), false, ms, Value::F64(ms as f64));
            }
            let _ = rec.tick(ms, &mut log, &mut vec![]);
        }
        let waited = rec.waiting(Class::P1) + rec.waiting(Class::P2);
        assert!(waited >= 190);
        allow(&mut log);
        if flush {
            rec.flush(600_500, &mut log, &mut vec![]).unwrap();
            assert_eq!(rec.waiting(Class::P1) + rec.waiting(Class::P2), 0);
        }
        let (mut now, mut calls) = (600_000, 0);
        while rec.waiting(Class::P1) + rec.waiting(Class::P2) > 0 {
            now += 1_000;
            calls += 1;
            // The device goes on recording.
            rec.sample(Class::P1, &speed(), false, now, Value::F64(now as f64));
            let mut sealed = Vec::new();
            rec.tick(now, &mut log, &mut sealed).unwrap();
            assert!(sealed.len() <= MAX_BACKLOG_PER_TICK + 1, "{}", sealed.len());
        }
        assert!(flush || calls >= waited / (MAX_BACKLOG_PER_TICK + 1));
        rec.flush(now, &mut log, &mut vec![]).unwrap();
        let mut dates = Vec::new();
        for class in Class::ALL {
            check_numbers(&log, class);
            // The block whose write failed first is lost, and no other.
            let lost: u64 = losses(&log, class).iter().map(|g| g.lost_records).sum();
            assert_eq!(lost, if class == Class::P1 { 7 } else { 0 });
            for r in log.read_all(class).unwrap() {
                let block = decode(&r.block);
                let samples = block.columns.iter().flat_map(|c| &c.samples);
                let Some(newest) = samples.map(|(ms, _)| *ms).max() else {
                    continue; // a declaration
                };
                assert!(
                    r.header.sealed_at_ms - newest <= 1_000,
                    "dated when it was finished"
                );
                dates.push(r.header.sealed_at_ms);
            }
        }
        assert!(dates.len() >= waited);
        assert_eq!(times(&log, Class::P2, 1).len(), 600);
    }
}

/// What came since the last tick is written whatever its number: a storage that works leaves
/// nothing waiting, and a device that finishes many blocks between two ticks loses none.
#[test]
fn a_storage_that_works_leaves_nothing_waiting() {
    let (mut log, mut rec) = rig(64 << 20);
    start(&mut log, &mut rec, 0);
    let blob = def(1, ValueType::Blob);
    for tick in 1..=5u64 {
        // Each takes most of a block, and together more than a class may hold.
        for n in 0..100 {
            let value = Value::Blob(vec![n; 16_000]);
            rec.sample(Class::P1, &blob, true, tick * 1_000, value);
        }
        rec.tick(tick * 1_000, &mut log, &mut vec![]).unwrap();
        assert_eq!(rec.waiting(Class::P1), 0);
    }
    rec.flush(6_000, &mut log, &mut vec![]).unwrap();
    assert_eq!(samples(&log, Class::P1, 1).len(), 500);
    assert_eq!(gaps_in(&log), []);
}

/// Each class has a limit of its own, in bytes too: one that is busy pushes out nothing of another.
#[test]
fn a_busy_class_pushes_out_only_its_own() {
    let (mut log, mut rec) = rig(64 << 20);
    start(&mut log, &mut rec, 0);
    refuse(&mut log);
    rec.sample(Class::P2, &speed(), false, 500, Value::F64(1.0));
    rec.entry(note("engine serviced")).unwrap();
    let blob = def(1, ValueType::Blob);
    for ms in (1_000..=600_000).step_by(1_000) {
        rec.sample(Class::P1, &blob, true, ms, Value::Blob(vec![1; 16_000]));
        let _ = rec.tick(ms, &mut log, &mut vec![]);
        assert!(rec.waiting(Class::P1) <= MAX_WAITING_BYTES / 16_000);
    }
    allow(&mut log);
    let now = drain(&mut log, &mut rec, 600_000);
    rec.flush(now, &mut log, &mut vec![]).unwrap();
    assert_eq!(samples(&log, Class::P2, 1), [(500, Value::F64(1.0))]);
    assert_eq!(
        blocks(&log, Class::P0)
            .iter()
            .map(|b| b.entries.len())
            .sum::<usize>(),
        1
    );
    assert!(losses(&log, Class::P0).is_empty() && losses(&log, Class::P2).is_empty());
    assert!(!losses(&log, Class::P1).is_empty());
    for class in Class::ALL {
        check_numbers(&log, class);
    }
}

/// The power goes at each byte of what is written after the storage is back, some ticks long. What
/// still waited, in whatever class, lies in a gap: the newest record is never dated later.
#[test]
fn a_cut_while_the_backlog_is_written_hides_nothing() {
    let given: Vec<u64> = (1_000..=60_000).step_by(1_000).collect();
    let mut hid = 0;
    for bytes in (0..).step_by(7) {
        let (mut log, mut rec) = rig(1 << 20);
        start(&mut log, &mut rec, 0);
        refuse(&mut log);
        for &ms in &given {
            for class in Class::ALL {
                rec.sample(class, &speed(), false, ms, Value::F64(ms as f64));
            }
            let _ = rec.tick(ms, &mut log, &mut vec![]);
        }
        allow(&mut log);
        log.storage_mut().cut_power_after(bytes);
        for ms in (61_000..=80_000).step_by(1_000) {
            let _ = rec.tick(ms, &mut log, &mut vec![]);
        }
        let whole = !log.storage().is_dead();
        let (mut log, mut rec) = restart(log, 2);
        start(&mut log, &mut rec, 40);
        if log.last_boot().is_none_or(|(boot, _)| boot != 1) && gaps_in(&log).is_empty() {
            continue; // Not one record was written: the device has no history yet.
        }
        for class in Class::ALL {
            let kept = times(&log, class, 1);
            for ms in given.iter().filter(|ms| !kept.contains(ms)) {
                assert!(
                    told(&log, class, 1, *ms),
                    "cut after {bytes}: {class:?} lost {ms}"
                );
                hid += 1;
            }
        }
        if whole {
            break;
        }
    }
    assert!(hid > 0);
}

/// The device restarts while the storage still refuses. What the first boot held in memory is gone
/// and lies in the outage; what the second dropped is declared by number.
#[test]
fn a_restart_while_the_storage_refuses_hides_nothing() {
    let (mut log, mut rec) = after_an_outage();
    refuse(&mut log);
    for ms in (1_000..=HOUR).step_by(1_000) {
        rec.sample(Class::P1, &speed(), false, ms, Value::F64(ms as f64));
        rec.tick(ms, &mut log, &mut vec![]).unwrap_err();
    }
    let (mut log, mut rec) = restart(log, 3);
    refuse(&mut log);
    let none = Recovery::default();
    rec.start(&none, Restart::PowerCut, 0, &mut log, &mut vec![])
        .unwrap_err();
    for ms in (1_000..=HOUR).step_by(1_000) {
        rec.sample(Class::P1, &speed(), false, ms, Value::F64(ms as f64));
        rec.tick(ms, &mut log, &mut vec![]).unwrap_err();
    }
    allow(&mut log);
    let now = drain(&mut log, &mut rec, HOUR);
    rec.flush(now, &mut log, &mut vec![]).unwrap();
    check_numbers(&log, Class::P1);
    let kept = times(&log, Class::P1, 3);
    assert!(kept.len() >= 1_790);
    for ms in (1_000..=HOUR).step_by(1_000) {
        assert!(told(&log, Class::P1, 2, ms), "boot 2 lost {ms}");
        assert!(
            kept.contains(&ms) || told(&log, Class::P1, 3, ms),
            "boot 3 lost {ms}"
        );
    }
}

/// A block that is dropped may hold what later ones need: the definition of a signal that does not
/// come again, and the only time anchor. Both are in the log, and are not declared lost.
#[test]
fn what_later_blocks_need_of_a_dropped_one_is_kept() {
    let (mut log, mut rec) = rig(64 << 20);
    start(&mut log, &mut rec, 0);
    refuse(&mut log);
    rec.anchor(anchor(500));
    let quiet = Define {
        unit: "K".into(),
        ..def(2, ValueType::F64)
    };
    let end = 2 * HOUR;
    for ms in (1_000..=end).step_by(1_000) {
        rec.sample(Class::P0, &speed(), false, ms, Value::F64(ms as f64));
        // It speaks at the start, then not until its block is kept, and then no more.
        if ms == 2_000 || ms == end - 600_000 {
            rec.sample(Class::P0, &quiet, true, ms, Value::F64(280.0));
        }
        let _ = rec.tick(ms, &mut log, &mut vec![]);
    }
    allow(&mut log);
    let now = drain(&mut log, &mut rec, end);
    rec.flush(now, &mut log, &mut vec![]).unwrap();
    check_numbers(&log, Class::P0);
    let held = blocks(&log, Class::P0);
    let anchors: Vec<_> = held.iter().flat_map(|b| &b.anchors).collect();
    assert_eq!(anchors, [&anchor(500)]);
    let mut units = BTreeMap::new();
    for block in &held {
        units.extend(block.defines.iter().map(|d| (d.local_id, d.unit.clone())));
        for column in &block.columns {
            let unit = if column.local_id == 1 { "m/s" } else { "K" };
            assert_eq!(units.get(&column.local_id).map(String::as_str), Some(unit));
        }
    }
    let quiet = held.iter().flat_map(|b| &b.columns);
    assert_eq!(quiet.filter(|c| c.local_id == 2).count(), 1);
}

/// The storage refuses the block that holds a time anchor and nothing else. The anchor is kept, so
/// nothing is declared, neither a loss nor a time in which something may be missing.
#[test]
fn a_dropped_block_that_lost_nothing_is_not_declared() {
    let (mut log, mut rec) = rig(64 << 20);
    start(&mut log, &mut rec, 0);
    rec.flush(10, &mut log, &mut vec![]).unwrap();
    let before = gaps_in(&log);
    refuse(&mut log);
    rec.anchor(anchor(500));
    rec.flush(600, &mut log, &mut vec![]).unwrap_err();
    allow(&mut log);
    rec.flush(700, &mut log, &mut vec![]).unwrap();
    let held = blocks(&log, Class::P0);
    let anchors: Vec<_> = held.iter().flat_map(|b| &b.anchors).collect();
    assert_eq!(anchors, [&anchor(500)]);
    assert_eq!(gaps_in(&log), before);
    check_numbers(&log, Class::P0);
}

/// The blocks after a dropped one are as large as the log takes. Its anchor goes to the first one
/// that has room.
#[test]
fn an_anchor_goes_past_the_blocks_that_are_full() {
    let (mut log, _) = rig(64 << 20);
    let cfg = RecorderConfig {
        max_block_bytes: MAX_RECORD_BLOCK,
        ..RecorderConfig::default()
    };
    let mut rec = Recorder::new(cfg, 1).unwrap();
    start(&mut log, &mut rec, 0);
    refuse(&mut log);
    rec.sample(Class::P0, &speed(), false, 100, Value::F64(1.0));
    rec.flush(200, &mut log, &mut vec![]).unwrap_err();
    // This one waits, since the loss of the one before it cannot be stored.
    rec.anchor(anchor(500));
    rec.flush(600, &mut log, &mut vec![]).unwrap_err();
    assert_eq!(rec.waiting(Class::P0), 1);
    let blob = def(3, ValueType::Blob);
    let mut ms = 1_000;
    while rec.waiting(Class::P0) < 5 {
        ms += 1;
        assert!(ms < 10_000, "no block is ever full");
        // The last bytes of a block go to values that take less than an anchor does.
        if ms % 1_000 < 17 {
            rec.sample(Class::P0, &blob, true, ms, Value::Blob(vec![1; 16_000]));
        } else {
            rec.sample(Class::P0, &speed(), true, ms, Value::F64(ms as f64));
        }
    }
    for _ in 0..3 {
        ms += 1;
        rec.flush(ms, &mut log, &mut vec![]).unwrap_err();
    }
    allow(&mut log);
    let now = drain(&mut log, &mut rec, ms);
    rec.flush(now, &mut log, &mut vec![]).unwrap();
    let held = blocks(&log, Class::P0);
    let anchors: Vec<_> = held.iter().flat_map(|b| &b.anchors).collect();
    assert_eq!(anchors, [&anchor(500)]);
    check_numbers(&log, Class::P0);
}

/// Dropping an old block does not make the signals in it say again what a newer block holds: a
/// signal that stays the same is recorded once a heartbeat, however long the storage refuses.
#[test]
fn a_dropped_block_does_not_bring_back_what_was_said_since() {
    let (mut log, mut rec) = rig(64 << 20);
    start(&mut log, &mut rec, 0);
    refuse(&mut log);
    let same = def(2, ValueType::F64);
    for ms in (1_000..=2 * HOUR).step_by(1_000) {
        rec.sample(Class::P1, &speed(), false, ms, Value::F64(ms as f64));
        rec.sample(Class::P1, &same, false, ms, Value::F64(7.0));
        let _ = rec.tick(ms, &mut log, &mut vec![]);
    }
    allow(&mut log);
    drain(&mut log, &mut rec, 2 * HOUR);
    let samples = samples(&log, Class::P1, 1);
    let said = samples.iter().filter(|(_, v)| *v == Value::F64(7.0));
    let said = said.count() as u64;
    let heartbeat = u64::from(same.heartbeat_ms);
    assert!((25..=2_200_000 / heartbeat).contains(&said), "{said}");
}

/// The log is full, and the block in it that defines a signal is evicted to write what waited. The
/// next block that waits and uses the signal then defines it.
#[test]
fn a_block_that_waits_gets_the_definition_that_an_eviction_took() {
    let (mut log, mut rec) = rig(16_384);
    start(&mut log, &mut rec, 0);
    rec.sample(Class::P2, &speed(), false, 0, Value::F64(1.0));
    rec.flush(10, &mut log, &mut vec![]).unwrap();
    refuse(&mut log);
    for n in 0..20 {
        rec.entry(note(&"x".repeat(1_024))).unwrap();
        rec.flush(20 + n, &mut log, &mut vec![]).unwrap_err();
    }
    rec.sample(Class::P2, &speed(), false, 100, Value::F64(2.0));
    rec.flush(110, &mut log, &mut vec![]).unwrap_err();
    allow(&mut log);
    // Written up to where P2 is evicted; the block of P2 still waits.
    let mut now = 200;
    while !blocks(&log, Class::P2).is_empty() {
        now += 1;
        assert!(now < 300, "P2 is never evicted while its block waits");
        rec.tick(now, &mut log, &mut vec![]).unwrap();
    }
    assert_eq!(rec.waiting(Class::P2), 1);
    // The server takes what P0 holds, and there is room again.
    while rec.waiting(Class::P2) > 0 {
        now += 1;
        assert!(now < 300, "the block is never written");
        let next = log.next_seq(Class::P0);
        log.ack(Class::P0, next, next).unwrap();
        rec.tick(now, &mut log, &mut vec![]).unwrap();
    }
    let last = blocks(&log, Class::P2).pop().unwrap();
    assert_eq!(last.defines, [speed()]);
    assert_eq!(last.columns[0].samples, [(100, Value::F64(2.0))]);
}

// Random refusals

/// A sample: its class, its boot and its time.
type Sample = (u8, u32, u64);

/// A store whose appends, metadata writes, trims and truncations each can refuse by themselves.
struct Flaky {
    inner: MemStorage,
    /// One bit for each of the four.
    refuses: u8,
    /// Every sample that was ever durable, and the first number of its record.
    written: BTreeMap<Sample, u64>,
}

impl Flaky {
    fn may(&self, bit: u8) -> Result<(), StorageError> {
        if self.refuses & 1 << bit == 0 {
            Ok(())
        } else {
            Err(StorageError::Io)
        }
    }
}

impl Storage for Flaky {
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
        self.may(0)?;
        self.inner.append(class, data)?;
        let header = Header::parse(data[..HEADER_LEN].try_into().unwrap()).unwrap();
        let block = decode(&data[HEADER_LEN..][..header.len as usize]);
        for (ms, _) in block.columns.iter().flat_map(|c| &c.samples) {
            let sample = (class as u8, block.boot_id, *ms);
            let known = self.written.insert(sample, header.first_seq);
            assert_eq!(known, None, "{sample:?} is written twice");
        }
        Ok(())
    }
    fn read(&self, class: Class, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.inner.read(class, offset, buf)
    }
    fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
        self.may(2)?;
        self.inner.trim_front(class, new_start)
    }
    fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
        self.may(3)?;
        self.inner.truncate(class, new_end)
    }
    fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.read_meta(slot)
    }
    fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
        self.may(1)?;
        self.inner.write_meta(slot, data)
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    /// So many seconds with a sample of a class in each and a tick after it; the samples are blobs
    /// of so many bytes, or numbers.
    Record(Class, u64, Option<usize>),
    /// A sample of a class, and no tick.
    Sample(Class),
    /// The unit of the class's signal changes.
    Redefine(Class),
    Anchor,
    Flush,
    /// The device sleeps for so many seconds.
    Sleep(u64),
    /// Which kinds of write refuse from now on.
    Refuse(u8),
    /// The writes work, but fail for good after so many bytes.
    Cut(u64),
    Allow,
    /// Restart, whatever the storage does now.
    Restart,
}

fn op() -> impl Strategy<Value = Op> {
    let class = || prop::sample::select(Class::ALL.to_vec());
    let size = prop_oneof![2 => Just(None), 1 => (1usize..16_000).prop_map(Some)];
    prop_oneof![
        8 => (class(), 1u64..40, size).prop_map(|(c, n, s)| Op::Record(c, n, s)),
        2 => (class(), 300u64..500).prop_map(|(c, n)| Op::Record(c, n, None)),
        4 => class().prop_map(Op::Sample),
        2 => class().prop_map(Op::Redefine),
        2 => Just(Op::Anchor),
        1 => Just(Op::Flush),
        1 => (1u64..5_000).prop_map(Op::Sleep),
        4 => (1u8..16).prop_map(Op::Refuse),
        4 => Just(Op::Refuse(15)),
        3 => (0u64..5_000).prop_map(Op::Cut),
        5 => Just(Op::Allow),
        1 => Just(Op::Restart),
    ]
}

struct Boat {
    log: DurableLog<Flaky>,
    rec: Recorder,
    boot: u32,
    now: u64,
    /// The unit of each class's signals since a time, by boot.
    units: BTreeMap<(u8, u32, u64), u32>,
    given: BTreeSet<Sample>,
}

impl Boat {
    fn new(capacity: u64) -> Self {
        let inner = MemStorage::new(capacity);
        let storage = Flaky {
            inner,
            refuses: 0,
            written: BTreeMap::new(),
        };
        let mut boat = Boat {
            log: DurableLog::open(storage).unwrap().0,
            rec: eager(1),
            boot: 1,
            now: 0,
            units: BTreeMap::new(),
            given: BTreeSet::new(),
        };
        // One record is durable, so that an outage has something to be measured from.
        boat.record(Class::P0, None);
        boat.tick();
        boat
    }

    fn unit(&self, class: Class) -> u32 {
        let class = class as u8;
        let before = self
            .units
            .range((class, 0, 0)..=(class, self.boot, u64::MAX));
        before.last().map_or(0, |(_, unit)| *unit)
    }

    fn record(&mut self, class: Class, blob: Option<usize>) {
        self.now += 1_000;
        let (id, value_type, value) = match blob {
            None => (1, ValueType::F64, Value::F64(self.now as f64)),
            Some(len) => (2, ValueType::Blob, Value::Blob(vec![7; len])),
        };
        let def = Define {
            unit: self.unit(class).to_string(),
            ..def(id, value_type)
        };
        self.rec.sample(class, &def, true, self.now, value);
        self.given.insert((class as u8, self.boot, self.now));
    }

    fn tick(&mut self) {
        let _ = self.rec.tick(self.now, &mut self.log, &mut vec![]);
        for class in Class::ALL {
            let left: usize = self.rec.waiting(class);
            assert!(left <= MAX_WAITING_BLOCKS);
        }
    }

    fn restart(self, refuses: u8) -> Self {
        let mut storage = self.log.into_storage();
        storage.inner.power_on();
        // Opening needs to repair the end of a log.
        storage.refuses = 0;
        let (mut log, recovery) = DurableLog::open(storage).unwrap();
        log.storage_mut().refuses = refuses;
        let mut next = Boat {
            log,
            rec: eager(self.boot + 1),
            boot: self.boot + 1,
            now: 7,
            ..self
        };
        let _ = (next.rec).start(&recovery, Restart::PowerCut, 7, &mut next.log, &mut vec![]);
        next
    }

    fn run(mut self, op: Op) -> Self {
        match op {
            Op::Record(class, seconds, blob) => {
                for _ in 0..seconds {
                    self.record(class, blob);
                    self.tick();
                }
            }
            Op::Sample(class) => self.record(class, None),
            Op::Redefine(class) => {
                let unit = self.unit(class) + 1;
                self.units
                    .insert((class as u8, self.boot, self.now + 1), unit);
            }
            Op::Anchor => self.rec.anchor(anchor(self.now)),
            Op::Flush => {
                let _ = self.rec.flush(self.now, &mut self.log, &mut vec![]);
            }
            Op::Sleep(seconds) => self.now += seconds * 1_000,
            Op::Refuse(which) => self.log.storage_mut().refuses = which,
            Op::Cut(bytes) => {
                let storage = self.log.storage_mut();
                storage.refuses = 0;
                storage.inner.power_on();
                storage.inner.cut_power_after(bytes);
            }
            Op::Allow => self.allow(),
            Op::Restart => {
                let refuses = self.log.storage().refuses;
                return self.restart(refuses);
            }
        }
        self
    }

    fn allow(&mut self) {
        let storage = self.log.storage_mut();
        storage.refuses = 0;
        storage.inner.power_on();
    }

    /// The storage works again. Tick until nothing waits, and hold the log against what was given.
    fn check(mut self, roomy: bool) {
        self.allow();
        for _ in 0..2_000 {
            self.now += 1_000;
            self.rec.tick(self.now, &mut self.log, &mut vec![]).unwrap();
        }
        assert!(Class::ALL.iter().all(|&class| self.rec.waiting(class) == 0));
        let mut gaps = gaps_in(&self.log);
        if !roomy {
            // Or owed, in the metadata, until there is room to declare it.
            let owed = Summary::load(self.log.storage()).owed;
            gaps.extend(owed.iter().map(|d| (d.end_boot, d.gap)));
        }
        for class in Class::ALL {
            let kept: BTreeSet<_> = (1..=self.boot)
                .flat_map(|boot| {
                    let times = times(&self.log, class, boot).into_iter();
                    times.map(move |ms| (class as u8, boot, ms))
                })
                .collect();
            for key in self.given.iter().filter(|key| key.0 == class as u8) {
                let (_, boot, ms) = *key;
                let declared = match self.log.storage().written.get(key) {
                    Some(seq) => gaps.iter().any(|(_, g)| {
                        let numbers = g.lost_first_seq..g.lost_first_seq + g.lost_records;
                        g.lost_class == class as u8 && numbers.contains(seq)
                    }),
                    None => covers(&gaps, class, boot, ms),
                };
                assert!(kept.contains(key) || declared, "{key:?} is lost unsaid");
            }
            if roomy {
                check_numbers(&self.log, class);
            }
        }
        if roomy {
            check_definitions(&self.log, |class, boot, ms| {
                let class = class as u8;
                let before = self.units.range((class, 0, 0)..=(class, boot, ms));
                before.last().map_or(0, |(_, unit)| *unit).to_string()
            });
        }
    }
}

fn account(capacity: u64, roomy: bool, ops: Vec<Op>) {
    let mut boat = Boat::new(capacity);
    for op in ops {
        boat = boat.run(op);
    }
    boat.check(roomy);
}

proptest! {
    /// Every sample given is in the log or in a declared gap, no number is both, and all that is
    /// kept can be decoded.
    #[test]
    fn whatever_refuses_each_value_is_kept_or_declared(ops in prop::collection::vec(op(), 1..40)) {
        account(1 << 30, true, ops);
    }

    /// In a store so small that it evicts, a declaration may name a record that is still held.
    #[test]
    fn whatever_refuses_a_full_store_hides_no_loss(
        capacity in 8 * DECLARATION_RESERVE..200_000,
        ops in prop::collection::vec(op(), 1..40),
    ) {
        account(capacity, false, ops);
    }
}
