//! A format 2 log and a recorder, and ways to fill, rot and read them. Each test file uses only
//! some of these.
#![allow(dead_code)]

use sl_core::log::{DurableLog, Recovery};
use sl_core::mem_storage::MemStorage;
use sl_core::record::{HEADER_LEN, Header, OVERHEAD, build};
use sl_core::recorder::{Recorder, RecorderConfig, Restart, Sealed};
use sl_core::storage::Storage;
use sl_proto::block::{Block, Define, Entry, EntryKind};
use sl_proto::ids::Class;
use sl_proto::record::{Gap, GapReason, Kind};
use sl_proto::value::{Value, ValueType};

pub type MemLog = DurableLog<MemStorage>;

pub fn open(capacity: u64) -> MemLog {
    DurableLog::open(MemStorage::new(capacity)).unwrap().0
}

/// The log as the next boot finds it, once the power is back.
pub fn reopen<S: Storage>(log: DurableLog<S>) -> (DurableLog<S>, Recovery) {
    DurableLog::open(log.into_storage()).unwrap()
}

/// A log over `storage`, and the recorder of `boot`.
pub fn open_as(storage: MemStorage, boot: u32) -> (MemLog, Recorder) {
    let log = DurableLog::open(storage).unwrap().0;
    (log, Recorder::new(RecorderConfig::default(), boot).unwrap())
}

pub fn rig(capacity: u64) -> (MemLog, Recorder) {
    open_as(MemStorage::new(capacity), 1)
}

pub fn restart(log: MemLog, boot: u32) -> (MemLog, Recorder) {
    let mut storage = log.into_storage();
    storage.power_on();
    open_as(storage, boot)
}

/// A recorder that seals every open block on each tick.
pub fn eager(boot: u32) -> Recorder {
    let cfg = RecorderConfig {
        seal_ms: 0,
        ..RecorderConfig::default()
    };
    Recorder::new(cfg, boot).unwrap()
}

pub fn def(local_id: u32, value_type: ValueType) -> Define {
    Define {
        local_id,
        stable_key: u64::from(local_id),
        path: format!("p{local_id}"),
        source: 1,
        value_type,
        unit: String::new(),
        kind: Kind::Linear,
        scale: None,
        heartbeat_ms: 60_000,
    }
}

pub fn speed() -> Define {
    Define {
        unit: "m/s".into(),
        ..def(1, ValueType::F64)
    }
}

pub fn note(text: &str) -> Entry {
    Entry {
        mono_ms: 0,
        utc_ms: 1_794_487_144_000,
        kind: EntryKind::Note,
        text: text.into(),
        attachments: Vec::new(),
    }
}

/// Record one blob of `len` bytes into `class`, whatever was recorded before, and tick.
pub fn put<S: Storage>(
    rec: &mut Recorder,
    log: &mut DurableLog<S>,
    class: Class,
    t: u64,
    len: usize,
) -> Vec<Sealed> {
    let def = def(class as u32 + 1, ValueType::Blob);
    rec.sample(class, &def, true, t, Value::Blob(vec![t as u8; len]));
    let mut sealed = Vec::new();
    rec.tick(t, log, &mut sealed).unwrap();
    sealed
}

pub fn decode(encoded: &[u8]) -> Block {
    Block::decode_bounded(encoded, 65_536).unwrap()
}

/// The blocks a class holds. Bytes the test appended itself, which are no block, are left out.
pub fn blocks<S: Storage>(log: &DurableLog<S>, class: Class) -> Vec<Block> {
    let records = log.read_all(class).unwrap();
    records
        .iter()
        .filter_map(|r| Block::decode_bounded(&r.block, 65_536).ok())
        .collect()
}

/// Every gap a readable P0 block carries, with the block's boot.
pub fn gaps_in<S: Storage>(log: &DurableLog<S>) -> Vec<(u32, Gap)> {
    let blocks = blocks(log, Class::P0).into_iter();
    blocks
        .flat_map(|b| b.gaps.into_iter().map(move |gap| (b.boot_id, gap)))
        .collect()
}

pub fn is_declared<S: Storage>(log: &DurableLog<S>, class: Class, seq: u64) -> bool {
    gaps_in(log).iter().any(|(_, g)| {
        g.lost_class == class as u8
            && g.lost_first_seq <= seq
            && seq < g.lost_first_seq + g.lost_records
    })
}

/// The next record to upload whose block can be read.
pub fn peek<S: Storage>(log: &mut DurableLog<S>, class: Class) -> Option<Header> {
    loop {
        let first = *log.unsent(class).unwrap().first()?;
        if !log.read_blocks(class, &[first]).unwrap().is_empty() {
            return Some(first);
        }
    }
}

/// Send everything that reads, as a session does.
pub fn upload<S: Storage>(log: &mut DurableLog<S>) {
    for class in Class::ALL {
        while let Some(record) = peek(log, class) {
            log.mark_sent(class, record.end_seq()).unwrap();
        }
    }
}

/// Put `block`, as long as the record's own, in the place of the one at `offset`, under a checksum
/// that fits it and a header that gives its hash as `hash`.
pub fn rewrite(
    log: &mut MemLog,
    class: Class,
    offset: u64,
    header: &Header,
    block: &[u8],
    hash: [u8; 32],
) {
    assert_eq!(block.len(), header.len as usize);
    let (_, record) = build(
        header.boot_id,
        header.sealed_at_ms,
        header.first_seq,
        header.count,
        header.chain_before,
        hash,
        block,
    );
    let storage = log.storage_mut();
    let end = storage.end(class);
    let from = offset + record.len() as u64;
    let mut after = vec![0; (end - from) as usize];
    storage.read(class, from, &mut after).unwrap();
    storage.truncate(class, offset).unwrap();
    storage.append(class, &record).unwrap();
    storage.append(class, &after).unwrap();
}

pub fn after_an_outage_with(capacity: u64) -> (MemLog, Recorder) {
    let (mut log, mut rec) = rig(capacity);
    rec.sample(Class::P1, &speed(), false, 1_000, Value::F64(1.0));
    rec.flush(5_000, &mut log, &mut vec![]).unwrap();
    restart(log, 2)
}

/// Boot 1 seals one P1 record at 5,000 ms. Boot 2 has opened the log, and not called `start`.
pub fn after_an_outage() -> (MemLog, Recorder) {
    after_an_outage_with(1 << 20)
}

pub fn start(log: &mut MemLog, rec: &mut Recorder, now_ms: u64) {
    let none = Recovery::default();
    rec.start(&none, Restart::PowerCut, now_ms, log, &mut vec![])
        .unwrap();
}

/// Boots 1, 2 and 3, each started at 40 ms and sealing at 5,000 ms.
pub fn after_two_outages() -> (MemLog, Recorder) {
    let (mut log, mut rec) = after_an_outage();
    start(&mut log, &mut rec, 40);
    for boot in [2, 3] {
        if boot == 3 {
            (log, rec) = restart(log, boot);
            start(&mut log, &mut rec, 40);
        }
        rec.sample(Class::P1, &speed(), false, 1_000, Value::F64(1.0));
        rec.flush(5_000, &mut log, &mut vec![]).unwrap();
    }
    (log, rec)
}

fn fill_p0_until(rec: &mut Recorder, log: &mut MemLog, done: impl Fn(&MemLog) -> bool) {
    for _ in 0..1_000 {
        if done(log) {
            return;
        }
        rec.entry(note(&"x".repeat(1_024))).unwrap();
        rec.flush(6_000, log, &mut vec![]).unwrap();
    }
    panic!("the store never came to that");
}

pub fn fill_p0_until_it_evicts(rec: &mut Recorder, log: &mut MemLog) {
    fill_p0_until(rec, log, |log| {
        log.first_retained_seq(Class::P0).unwrap() > 0
    });
}

pub fn fill_p0_until_p2_is_gone(rec: &mut Recorder, log: &mut MemLog) {
    fill_p0_until(rec, log, |log| log.read_all(Class::P2).unwrap().is_empty());
}

/// Rot the block of the P0 record that declares the outage which began in `from_boot`, and read
/// it, so that the log notes the loss.
pub fn rot_the_record_that_carries(log: &mut MemLog, from_boot: u32) {
    let records = log.read_all(Class::P0).unwrap();
    let carrier = records
        .iter()
        .find(|r| {
            let gaps = decode(&r.block).gaps;
            gaps.iter()
                .any(|g| g.from_boot == from_boot && g.lost_records == 0)
        })
        .unwrap();
    let block = carrier.offset + HEADER_LEN as u64;
    log.storage_mut().corrupt(Class::P0, block + 3);
    upload(log);
    assert_eq!(log.undeclared().len(), 1);
}

/// What 8 losses and 4 outages that ended in 4 earlier boots take in the log, with every integer
/// at its widest.
pub fn largest_declaration_bytes() -> u64 {
    let gap = |lost_first_seq, lost_records| Gap {
        reason: GapReason::Corrupt,
        lost_class: 2,
        from_boot: u32::MAX,
        from_mono_ms: u64::MAX,
        to_mono_ms: u64::MAX,
        lost_first_seq,
        lost_records,
    };
    let losses = (0..8).map(|k| gap(u64::MAX - 1_000 * k, u64::MAX));
    let mut blocks = vec![(u32::MAX, losses.collect::<Vec<_>>())];
    blocks.extend((1..=4).map(|k| (u32::MAX - k, vec![gap(u64::MAX, u64::MAX)])));
    blocks
        .into_iter()
        .map(|(boot, gaps)| {
            let mut block = Block::new(boot, u32::MAX, u64::MAX);
            block.gaps = gaps;
            let mut encoded = Vec::new();
            block.encode(&mut encoded).unwrap();
            (OVERHEAD + encoded.len()) as u64
        })
        .sum()
}
