//! The queue of commits waiting for a backup, with a limit on its length.
mod common;

use common::*;
use sl_proto::ids::Class;
use sl_proto::wire::DeviceState;
use sl_server_core::check::{Verdict, check_frame};
use sl_server_core::limits::Limits;
use sl_server_core::machine::{Config, Core};
use sl_server_core::store::{ClassRecord, CommitKind, CommitRequest, DeviceRecord};
use sl_server_core::types::Lsn;

fn limited(unbacked_max: Option<usize>, idle_evict_ms: Option<u64>) -> Core {
    with_config(Config {
        limits: Limits {
            unbacked_max,
            ..Limits::reference()
        },
        idle_evict_ms,
        ..Config::reference(HOST, [1 << 20; 3])
    })
}

/// Commit `n` one-record frames of `class` from sequence 0, under the first epoch, frame `i`
/// at position `100 + i`.
fn commit_frames(core: &mut Core, class: Class, n: u64) {
    let mut prev = START;
    for seq in 0..n {
        let f = frame(prev, class, seq, 1);
        prev = chain_of(&f);
        let out = send(core, 1, f);
        assert_eq!(commits(&out).len(), 1);
        commit_all(core, &out, 100 + seq);
    }
}

/// P0's backup mark as session `sid` hears it once positions up to `lsn` are archived.
fn mark_at(core: &mut Core, sid: u64, lsn: u64) -> u64 {
    core.on_archived(Lsn(lsn));
    acks(&core.take_outputs(), sid)[0].2
}

#[test]
fn the_queue_holds_at_most_the_limit_per_class() {
    let mut core = limited(Some(3), None);
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    commit_frames(&mut core, Class::P0, 2);
    assert_eq!(core.unbacked_len(&DEVICE), Some(2));
    commit_frames(&mut core, Class::P1, 20);
    assert_eq!(core.unbacked_len(&DEVICE), Some(2 + 3));
}

#[test]
fn past_the_limit_a_commit_joins_the_newest_entry() {
    let mut core = limited(Some(3), None);
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    commit_frames(&mut core, Class::P0, 6);
    let marks: Vec<u64> = (99..=105).map(|lsn| mark_at(&mut core, 1, lsn)).collect();
    assert_eq!(
        marks,
        [0, 1, 2, 2, 2, 2, 6],
        "the first two each at its own position, the last four at the position of the last"
    );
    assert_eq!(core.unbacked_len(&DEVICE), Some(0));
}

#[test]
fn the_entry_of_a_loaded_record_counts_toward_the_limit() {
    let mut core = limited(Some(1), None);
    let a = frame(START, Class::P0, 0, 1);
    let b = frame(chain_of(&a), Class::P0, 1, 1);
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some(first_epoch());
    rec.classes[0] = ClassRecord {
        committed_next: 1,
        backed_up_next: 0,
        chain: Some(chain_of(&a)),
        commit_lsn: Lsn(20),
    };
    connect(&mut core, 1, &rec, &first_epoch(), [1, 0, 0], 10);
    assert_eq!(core.unbacked_len(&DEVICE), Some(1));
    let out = send(&mut core, 1, b);
    commit_all(&mut core, &out, 30);
    assert_eq!(core.unbacked_len(&DEVICE), Some(1));
    assert_eq!(mark_at(&mut core, 1, 29), 0);
    assert_eq!(mark_at(&mut core, 1, 30), 2);
}

#[test]
fn a_new_epoch_replaces_a_full_queue() {
    let mut core = limited(Some(2), None);
    let rec = record(DeviceState::Active);
    let old = connect(&mut core, 1, &rec, &[], [0; 3], 10).epoch;
    commit_frames(&mut core, Class::P0, 5);
    // The last sequence with other content: the epoch is retired and the session closed.
    let out = send(&mut core, 1, frame(START, Class::P0, 4, 99));
    assert!(closed(&out, 1));
    commit_all(&mut core, &out, 200);
    core.on_archived(Lsn(200));
    assert!(
        core.take_outputs().is_empty(),
        "a retired epoch takes no backup mark"
    );
    assert_eq!(
        core.unbacked_len(&DEVICE),
        Some(2),
        "nor gives its queue up"
    );

    let w = connect(&mut core, 2, &rec, &old, [5, 0, 0], 210);
    assert_ne!(w.epoch, old);
    assert_eq!(core.unbacked_len(&DEVICE), Some(0));
    let out = send_frame(&mut core, 2, &w, Class::P0, 0);
    commit_all(&mut core, &out, 220);
    assert_eq!(mark_at(&mut core, 2, 219), 0);
    assert_eq!(mark_at(&mut core, 2, 220), 1);
}

#[test]
fn a_full_queue_keeps_a_device_until_its_last_commit_is_archived() {
    let mut core = limited(Some(2), Some(0));
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    commit_frames(&mut core, Class::P0, 5);
    core.on_disconnect(1);
    core.on_archived(Lsn(103));
    assert!(core.is_cached(&DEVICE), "the last commit is not archived");
    core.on_archived(Lsn(104));
    assert!(!core.is_cached(&DEVICE), "archived: now quiet");
}

#[test]
fn a_retired_device_with_a_full_queue_is_evicted_once_its_session_ends() {
    let mut core = limited(Some(2), Some(0));
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    commit_frames(&mut core, Class::P0, 5);
    let out = send(&mut core, 1, frame(START, Class::P0, 4, 99));
    assert!(closed(&out, 1));
    commit_all(&mut core, &out, 200);
    assert!(!core.is_cached(&DEVICE));
}

/// xorshift64*: the property's cases are the same in every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) % n
    }
}

/// A class's first `FRAMES` one-record frames, checked once for every case, and the chain
/// after each.
struct Upload {
    verdicts: Vec<Verdict>,
    chains: Vec<[u8; 32]>,
}

const FRAMES: u64 = 40;

fn upload(class: Class) -> Upload {
    let (mut verdicts, mut chains) = (Vec::new(), Vec::new());
    let mut prev = START;
    for seq in 0..FRAMES {
        let f = frame(prev, class, seq, 1);
        prev = chain_of(&f);
        chains.push(prev);
        verdicts.push(check_frame(
            f,
            &DEVICE,
            &record(DeviceState::Active).public_key,
        ));
    }
    Upload { verdicts, chains }
}

/// A record of the first epoch whose classes committed `next` frames each, the last at
/// position 5, with none backed up.
fn stored(uploads: &[Upload; 3], next: [u64; 3]) -> DeviceRecord {
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some(first_epoch());
    for (i, n) in next.into_iter().enumerate().filter(|(_, n)| *n > 0) {
        rec.classes[i] = ClassRecord {
            committed_next: n,
            backed_up_next: 0,
            chain: Some(uploads[i].chains[n as usize - 1]),
            commit_lsn: Lsn(5),
        };
    }
    rec
}

/// The backup mark of every class once positions up to `lsn` are archived.
fn marks_at(core: &mut Core, lsn: u64) -> [u64; 3] {
    core.on_archived(Lsn(lsn));
    let heard = acks(&core.take_outputs(), 1);
    [heard[0].2, heard[1].2, heard[2].2]
}

/// For any commits and backup positions, a limited queue never states a mark above the
/// unlimited one's, stays within its limit, and ends at the same marks.
#[test]
fn a_limited_queue_never_runs_ahead_and_ends_equal() {
    let uploads = Class::ALL.map(upload);
    let mut later = 0;
    for seed in 1..=300 {
        let mut rng = Rng(seed);
        let limit = 1 + rng.below(5) as usize;
        let mut next = [0; 3].map(|_: u64| rng.below(3));
        let rec = stored(&uploads, next);
        let mut cores = [limited(Some(limit), None), limited(None, None)];
        for core in &mut cores {
            connect(core, 1, &rec, &first_epoch(), next, 1);
        }
        let mut waiting: Vec<CommitRequest> = Vec::new();
        let (mut committed_at, mut archived) = (5, 0);
        for _ in 0..150 {
            match rng.below(8) {
                0..=3 => {
                    let i = rng.below(3) as usize;
                    let Some(verdict) = uploads[i].verdicts.get(next[i] as usize) else {
                        continue;
                    };
                    let [a, b] = cores.each_mut().map(|core| {
                        core.on_checked_frame(1, verdict.clone());
                        commits(&core.take_outputs())
                    });
                    assert_eq!(a, b);
                    assert!(matches!(
                        a[..],
                        [CommitRequest {
                            kind: CommitKind::Frame { .. },
                            ..
                        }]
                    ));
                    waiting.extend(a);
                    next[i] += 1;
                }
                // A group of commits is answered at one position.
                4..=6 => {
                    committed_at += rng.below(3);
                    let group = rng.below(waiting.len() as u64 + 1) as usize;
                    for request in waiting.drain(..group) {
                        for core in &mut cores {
                            answer(core, &request, committed(committed_at));
                        }
                    }
                }
                _ => {
                    // Often a long way behind, sometimes level.
                    archived += rng.below(committed_at - archived + 1);
                    let [low, high] = cores.each_mut().map(|core| marks_at(core, archived));
                    assert!(
                        low.iter().zip(&high).all(|(l, h)| l <= h),
                        "seed {seed}, limit {limit}: {low:?} runs ahead of {high:?}"
                    );
                    later += usize::from(low != high);
                }
            }
            assert!(cores[0].unbacked_len(&DEVICE).unwrap() <= 3 * limit);
        }
        for request in waiting {
            for core in &mut cores {
                answer(core, &request, committed(committed_at));
            }
        }
        for core in &mut cores {
            assert_eq!(marks_at(core, committed_at), next, "seed {seed}");
            assert_eq!(core.unbacked_len(&DEVICE), Some(0));
        }
    }
    assert!(
        later > 0,
        "no case held a mark back: the limit was never reached"
    );
}
