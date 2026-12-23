use proptest::prelude::*;
use sl_core::log::DurableLog;
use sl_core::mem_storage::MemStorage;
use sl_core::record::{HEADER_LEN, OVERHEAD, TRAILER_LEN};
use sl_core::storage::Storage;
use sl_proto::ids::Class;

#[derive(Clone, Debug)]
enum Op {
    Append {
        class: u8,
        count: u32,
        len: usize,
    },
    Ack {
        class: u8,
        quarters: u64,
    },
    Cut {
        bytes: u64,
    },
    /// Power comes back before the device restarts: a write failed, and the storage goes on.
    Recover,
    Reopen,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0u8..3, 1u32..5, 0usize..200).prop_map(|(class, count, len)| Op::Append { class, count, len }),
        2 => (0u8..3, 0u64..5).prop_map(|(class, quarters)| Op::Ack { class, quarters }),
        1 => (0u64..300).prop_map(|bytes| Op::Cut { bytes }),
        1 => Just(Op::Recover),
        1 => Just(Op::Reopen),
    ]
}

/// `(first_seq, count, block)` of each record that should still be in the log.
type Model = [Vec<(u64, u32, Vec<u8>)>; 3];

fn held(log: &DurableLog<MemStorage>, class: Class) -> Vec<(u64, u32, Vec<u8>)> {
    log.read_all(class)
        .unwrap()
        .into_iter()
        .map(|f| (f.header.first_seq, f.header.count, f.block))
        .collect()
}

#[derive(Clone, Debug)]
enum Life {
    Seal {
        count: u32,
    },
    Send {
        most: usize,
    },
    Ack,
    Rot {
        record: usize,
        at: usize,
        bytes: usize,
    },
    Declare,
    Reopen,
}

fn life() -> impl Strategy<Value = Life> {
    prop_oneof![
        6 => (1u32..5).prop_map(|count| Life::Seal { count }),
        3 => (1usize..5).prop_map(|most| Life::Send { most }),
        2 => Just(Life::Ack),
        3 => (any::<usize>(), 0..LEN as usize, 1usize..60).prop_map(|(record, at, bytes)| Life::Rot { record, at, bytes }),
        2 => Just(Life::Declare),
        1 => Just(Life::Reopen),
    ]
}

const BLOCK: &[u8] = b"a sealed block";
const LEN: u64 = (OVERHEAD + BLOCK.len()) as u64;

/// Records of three each in P1, sealed 5 s apart by boot 4.
fn log_of(n: u64) -> DurableLog<MemStorage> {
    let (mut log, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
    for i in 0..n {
        log.append(Class::P1, 4, 5_000 * (i + 1), 3, BLOCK).unwrap();
    }
    log
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    #[test]
    fn the_log_holds_exactly_what_was_durably_appended(ops in proptest::collection::vec(op(), 1..80)) {
        let (mut log, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
        let mut model: Model = Default::default();
        let mut next = [0u64; 3];
        // A mark counts from the ack that brings it, even if its trim then fails.
        let mut marks = [0u64; 3];

        for op in ops {
            match op {
                Op::Append { class, count, len } => {
                    let class = Class::from_u8(class).unwrap();
                    let i = class.index();
                    let block = vec![(next[i] as u8) ^ (i as u8); len];
                    if let Ok(header) = log.append(class, 1, 0, count, &block) {
                        let first_seq = header.first_seq;
                        prop_assert_eq!(first_seq, next[i]);
                        model[i].push((first_seq, count, block));
                        next[i] += u64::from(count);
                    }
                }
                Op::Ack { class, quarters } => {
                    let class = Class::from_u8(class).unwrap();
                    let i = class.index();
                    let mark = next[i] * quarters / 4;
                    marks[i] = marks[i].max(mark);
                    if log.ack(class, mark, mark).is_ok() {
                        model[i].retain(|(first, count, _)| first + u64::from(*count) > marks[i]);
                    }
                }
                Op::Cut { bytes } => log.storage_mut().cut_power_after(bytes),
                Op::Recover => log.storage_mut().power_on(),
                Op::Reopen => {
                    let mut storage = log.into_storage();
                    storage.power_on();
                    let (reopened, recovery) = DurableLog::open(storage).unwrap();
                    log = reopened;
                    prop_assert!(recovery.corrupt.is_empty());
                    for class in Class::ALL {
                        let i = class.index();
                        prop_assert_eq!(held(&log, class), model[i].clone());
                        prop_assert_eq!(log.next_seq(class), next[i]);
                        marks[i] = log.backed_up_next(class);
                    }
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// Spec 8: any one damaged region is declared, or was never sealed, unless it takes the
    /// newest record's header and trailer both.
    #[test]
    fn one_damaged_region_is_never_silent(
        records in 1u64..6,
        at in 0.0f64..1.0,
        len in 1u64..400,
        noise in any::<u8>(),
    ) {
        let mut storage = log_of(records).into_storage();
        let end = storage.end(Class::P1);
        let from = ((end as f64) * at) as u64;
        let to = (from + len).min(end);
        let newest = end - LEN;
        let (header, trailer) = (newest..newest + HEADER_LEN as u64, end - TRAILER_LEN as u64..end);
        prop_assume!(!(from < header.end && to > header.start && from < trailer.end && to > trailer.start));
        for offset in from..to {
            // `corrupt` flips one bit; run it only where the noise says, so regions vary.
            if (offset as u8).wrapping_mul(31) ^ noise != 0 {
                storage.corrupt(Class::P1, offset);
            }
        }
        let (log, recovery) = DurableLog::open(storage).unwrap();
        prop_assert_eq!(log.next_seq(Class::P1), 3 * records);
        let held: Vec<u64> = log.read_all(Class::P1).unwrap().iter().map(|r| r.header.first_seq).collect();
        for i in 0..records {
            let seq = 3 * i;
            let declared = recovery.corrupt.iter().any(|l| l.first_seq <= seq && seq + 3 <= l.end_seq());
            prop_assert!(held.contains(&seq) || declared, "{} is neither held nor declared", seq);
        }
    }

    #[test]
    fn open_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2_000), meta in proptest::collection::vec(any::<u8>(), 0..300)) {
        let mut storage = MemStorage::new(1 << 20);
        storage.append(Class::P0, &bytes).unwrap();
        storage.write_meta(0, &meta).unwrap();
        let _ = DurableLog::open(storage);
    }

    /// Goal 2 of the spec, for the log alone: whatever rots, in whatever order the log is
    /// written, sent, trimmed and reopened, each sealed record is held, or with the server, or
    /// noted as lost; and no sequence number is used twice.
    #[test]
    fn a_sealed_record_is_held_sent_or_noted(ops in proptest::collection::vec(life(), 1..60)) {
        let mut log = log_of(0);
        let mut sealed: Vec<(u64, u64, u64)> = vec![]; // first and end sequence, offset
        let mut rotted: Vec<usize> = vec![];
        let (mut at_server, mut noted) = (vec![], vec![]);
        let mut mark = 0;
        for op in ops.into_iter().chain([Life::Reopen]) {
            match op {
                Life::Seal { count } => {
                    let offset = log.storage().end(Class::P1);
                    let h = log.append(Class::P1, 4, 0, count, BLOCK).unwrap();
                    prop_assert_eq!(h.first_seq, sealed.last().map_or(0, |r| r.1));
                    sealed.push((h.first_seq, h.end_seq(), offset));
                }
                Life::Send { most } => {
                    let mut headers = log.unsent(Class::P1).unwrap();
                    headers.truncate(most);
                    let sent = log.read_blocks(Class::P1, &headers).unwrap().len();
                    for h in &headers[..sent] {
                        at_server.push(h.first_seq);
                        mark = h.end_seq();
                        log.mark_sent(Class::P1, mark).unwrap();
                    }
                }
                Life::Ack => log.ack(Class::P1, mark, mark).unwrap(),
                // One part of a record, once: its header and its trailer both is what the spec
                // accepts as a torn write.
                Life::Rot { record, at, bytes } => {
                    let Some(k) = record.checked_rem(sealed.len()) else { continue };
                    let (part, len) = match at {
                        0..HEADER_LEN => (0, HEADER_LEN),
                        _ if at < HEADER_LEN + BLOCK.len() => (HEADER_LEN, BLOCK.len()),
                        _ => (HEADER_LEN + BLOCK.len(), TRAILER_LEN),
                    };
                    if sealed[k].2 >= log.storage().start(Class::P1) && !rotted.contains(&k) {
                        rotted.push(k);
                        for b in at..(at + bytes).min(part + len) {
                            log.storage_mut().corrupt(Class::P1, sealed[k].2 + b as u64);
                        }
                    }
                }
                Life::Declare => {
                    for lost in log.undeclared() {
                        noted.push(lost);
                        log.release(lost);
                    }
                }
                Life::Reopen => {
                    let (reopened, recovery) = DurableLog::open(log.into_storage()).unwrap();
                    log = reopened;
                    log.rewind(Class::P1, mark).unwrap();
                    prop_assert_eq!(log.next_seq(Class::P1), sealed.last().map_or(0, |r| r.1));
                    let held: Vec<u64> = log.read_all(Class::P1).unwrap().iter().map(|r| r.header.first_seq).collect();
                    for (first, end, _) in &sealed {
                        let lost = noted.iter().chain(&recovery.corrupt).any(|l| l.first_seq <= *first && *end <= l.end_seq());
                        prop_assert!(held.contains(first) || at_server.contains(first) || lost, "{} is lost in silence", first);
                    }
                }
            }
        }
    }
}
