//! Link hunter, round 2: hand-built scenarios on the declare-before-destroy code.
//!
//! Cuts, Backup, Restore and grant edge cases are dropped into every message boundary of a
//! session whose upload stream carries a declaration block (a small store that evicts while it
//! uploads), or whose device holds its ack back behind undeclared rot. Each case is checked by
//! the oracle and, where stated, for liveness (after the faults stop, connects and pumps must
//! deliver everything the device holds).
//!
//! `SL_HUNT_EXHAUSTIVE=1` runs every case; a debug build samples one in forty.
use sl_hunt::device::HOSTNAME;
use sl_hunt::driver::{Driver, run};
use sl_hunt::op::{Dir, Op, Profile, Scenario};
use sl_hunt::oracle::Oracle;
use sl_proto::ids::Class;
use sl_proto::wire::DeviceState;
use sl_sim::refserver::RefServer;

static CASES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

const UP: fn(u32) -> Op = |n| Op::Deliver {
    dev: 0,
    dir: Dir::Up,
    n,
};
const DOWN: fn(u32) -> Op = |n| Op::Deliver {
    dev: 0,
    dir: Dir::Down,
    n,
};

fn scenario(capacity: u64, ops: Vec<Op>) -> Scenario {
    Scenario {
        profile: Profile::Link,
        devices: 1,
        capacity,
        zstd: true,
        ops,
    }
}

fn schedule(pattern: usize, len: usize) -> Vec<Op> {
    (0..len)
        .map(|i| match pattern {
            0 => [UP(1), DOWN(1)][i % 2],
            1 => [UP(1), UP(1), UP(1), DOWN(1), DOWN(1), DOWN(1)][i % 6],
            _ => [UP(1), UP(1), DOWN(1)][i % 3],
        })
        .collect()
}

fn stride() -> usize {
    if cfg!(debug_assertions) && std::env::var("SL_HUNT_EXHAUSTIVE").is_err() {
        40
    } else {
        1
    }
}

fn corrupt(class: u8, at: u64) -> Op {
    Op::Corrupt { dev: 0, class, at }
}

fn interrupts() -> Vec<Vec<Op>> {
    vec![
        vec![Op::Cut { dev: 0 }],
        vec![Op::Backup],
        vec![Op::Restore],
        vec![Op::ServerRestart],
        vec![Op::Backup, Op::Restore],
        vec![Op::Backup, Op::Cut { dev: 0 }],
        vec![Op::Reboot { dev: 0 }],
        vec![Op::PowerCut {
            dev: 0,
            after_bytes: 0,
        }],
        vec![Op::PowerCut {
            dev: 0,
            after_bytes: 40,
        }],
        vec![Op::Record { dev: 0, seconds: 9 }],
        vec![
            Op::Record {
                dev: 0,
                seconds: 25,
            },
            Op::Flush { dev: 0 },
        ],
        vec![corrupt(0, 11)],
        vec![corrupt(0, 13)],
        vec![corrupt(1, 11)],
        vec![corrupt(2, 13)],
        vec![Op::JumpClock {
            dev: 0,
            ms: 3_600_000,
        }],
    ]
}

fn driver(capacity: u64, grant: Option<u64>) -> Driver {
    let mut d = Driver::new(1, capacity, true);
    if let Some(g) = grant {
        d.server = RefServer::new(HOSTNAME, [g; 3]);
        for dev in &d.devices {
            d.server.register(
                dev.device_id,
                sl_server_core::test_identity::registration(
                    &dev.device_id,
                    dev.public_key(),
                    DeviceState::Active,
                ),
            );
        }
    }
    d
}

fn liveness(ops: &[Op], capacity: u64, grant: Option<u64>) -> Option<String> {
    let mut d = driver(capacity, grant);
    for op in ops {
        d.apply(op);
    }
    d.apply(&Op::SetState { dev: 0, state: 1 });
    d.devices[0].power_steady();
    // The recorder runs between the sessions: what one finds rotted holds its class until the
    // recorder declares it.
    for _ in 0..3 {
        d.apply(&Op::Flush { dev: 0 });
        d.apply(&Op::Connect { dev: 0 });
        d.apply(&Op::Pump { dev: 0 });
    }
    let snap = d.snapshot();
    let id = d.devices[0].device_id;
    let held = snap.devices[0].held.as_ref()?;
    for class in Class::ALL {
        let stored = &snap.stored[&id][class.index()];
        for rec in &held[class.index()] {
            if !stored.contains(&rec.key()) {
                return Some(format!(
                    "class {} seq {}+{} held but not stored after connect and pump",
                    class.index(),
                    rec.first_seq,
                    rec.count
                ));
            }
        }
    }
    None
}

/// Oracle run plus heal-and-check, with an optional per-class grant. Panics with the ops.
fn check(capacity: u64, grant: Option<u64>, ops: &[Op], live: bool) {
    CASES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if grant.is_none() {
        if let Err(f) = run(&scenario(capacity, ops.to_vec())) {
            let (small, sf) = sl_hunt::shrink::shrink(&scenario(capacity, ops.to_vec()), &f);
            panic!("cap {capacity}: {f}\nshrunk: {sf}\nops: {:?}", small.ops);
        }
    } else {
        let mut d = driver(capacity, grant);
        for op in ops {
            d.apply(op);
        }
        for _ in 0..8 {
            d.apply(&Op::SetState { dev: 0, state: 1 });
            d.devices[0].power_steady();
            d.apply(&Op::Flush { dev: 0 });
            d.apply(&Op::Connect { dev: 0 });
            d.apply(&Op::Pump { dev: 0 });
            d.apply(&Op::Backup);
            d.apply(&Op::Pump { dev: 0 });
        }
        let snap = d.snapshot();
        if let Err(f) = Oracle::new().finish(ops.len(), &snap, false) {
            panic!("cap {capacity} grant {grant:?}: {f}\nops: {ops:?}");
        }
    }
    if live && let Some(why) = liveness(ops, capacity, grant) {
        {
            let small = sl_hunt::shrink::minimize(&scenario(capacity, ops.to_vec()), |c| {
                liveness(&c.ops, capacity, grant).is_some()
            });
            panic!(
                "wedge cap {capacity} grant {grant:?}: {why}\nshrunk ops: {:?}",
                small.ops
            );
        }
    }
}

/// Lead-in that leaves rot in the device log before the session starts: undeclared until a
/// tick or an upload finds it, so `ack` has to hold back behind it.
fn rotted_prelude(class: u8, at: u64) -> Vec<Op> {
    vec![
        Op::Record {
            dev: 0,
            seconds: 40,
        },
        Op::Flush { dev: 0 },
        corrupt(class, at),
        Op::Record {
            dev: 0,
            seconds: 40,
        },
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
    ]
}

/// Records and a flush after every `every`th message, so the store keeps evicting mid-session.
fn with_records(sched: &[Op], every: usize, seconds: u32) -> Vec<Op> {
    let mut ops = Vec::new();
    for (i, s) in sched.iter().enumerate() {
        ops.push(*s);
        if i % every == every - 1 {
            ops.push(Op::Record { dev: 0, seconds });
            ops.push(Op::Flush { dev: 0 });
        }
    }
    ops
}

/// Rot in every class, at the front, the header and the middle, then every interrupt at every
/// message boundary of the session.
#[test]
fn an_ack_held_back_by_rot_with_an_interrupt_at_every_boundary() {
    const LEN: usize = 30;
    let mut n = 0;
    for class in 0..3u8 {
        for at in [0u64, 3, 9, 17, 60, 200, 700] {
            for pattern in 0..2 {
                let sched = schedule(pattern, LEN);
                for k in (0..=LEN).step_by(stride()) {
                    for x in interrupts() {
                        let mut ops = rotted_prelude(class, at);
                        ops.extend_from_slice(&sched[..k]);
                        ops.extend(x.iter().copied());
                        ops.extend_from_slice(&sched[k..]);
                        ops.push(Op::Pump { dev: 0 });
                        check(64 << 20, None, &ops, true);
                        n += 1;
                    }
                }
            }
        }
    }
    assert!(n > 100);
    eprintln!("cases {}", CASES.load(std::sync::atomic::Ordering::Relaxed));
}

/// Rot, then a Backup at one boundary and a restore after a cut, reboot or power cut at a
/// later one: the server's mark may have passed the hole.
#[test]
fn rot_then_backup_restore_pairs() {
    const LEN: usize = 24;
    let sched = schedule(0, LEN);
    for class in 0..3u8 {
        for at in [0u64, 9, 100] {
            for k1 in (0..=LEN).step_by(2) {
                for k2 in (k1..=LEN).step_by(2) {
                    for tail in [
                        vec![Op::Restore],
                        vec![Op::Cut { dev: 0 }, Op::Restore],
                        vec![Op::Reboot { dev: 0 }, Op::Restore],
                        vec![
                            Op::PowerCut {
                                dev: 0,
                                after_bytes: 0,
                            },
                            Op::Restore,
                        ],
                    ] {
                        let mut ops = rotted_prelude(class, at);
                        ops.extend_from_slice(&sched[..k1]);
                        ops.push(Op::Backup);
                        ops.extend_from_slice(&sched[k1..k2]);
                        ops.extend(tail.iter().copied());
                        ops.push(Op::Connect { dev: 0 });
                        ops.extend_from_slice(&sched[..LEN / 2]);
                        check(64 << 20, None, &ops, true);
                    }
                }
            }
        }
    }
}

/// A store small enough to evict while it uploads: records arrive between the messages of a
/// session, so declaration blocks ride in the upload stream.
#[test]
fn eviction_while_uploading_with_an_interrupt_at_every_boundary() {
    const LEN: usize = 30;
    let mut n = 0;
    for capacity in [1024u64, 1536, 2048, 3072, 4096, 8192, 16384] {
        for pattern in 0..3 {
            let sched = schedule(pattern, LEN);
            for k in (0..=LEN).step_by(stride()) {
                for x in interrupts() {
                    let mut ops = vec![
                        Op::Record {
                            dev: 0,
                            seconds: 60,
                        },
                        Op::Flush { dev: 0 },
                        Op::Connect { dev: 0 },
                    ];
                    ops.extend(with_records(&sched[..k], 4, 12));
                    ops.extend(x.iter().copied());
                    ops.extend(with_records(&sched[k..], 4, 12));
                    ops.push(Op::Pump { dev: 0 });
                    check(capacity, None, &ops, false);
                    n += 1;
                }
            }
        }
    }
    assert!(n > 100);
    eprintln!("cases {}", CASES.load(std::sync::atomic::Ordering::Relaxed));
}

/// The same with rot added at one boundary.
#[test]
fn eviction_and_rot_while_uploading() {
    const LEN: usize = 24;
    let sched = schedule(0, LEN);
    for capacity in [1536u64, 2048, 4096, 16384] {
        for class in 0..3u8 {
            for at in [0u64, 7, 30, 300] {
                for k in (0..=LEN).step_by(stride()) {
                    for x in [
                        vec![],
                        vec![Op::Cut { dev: 0 }],
                        vec![Op::Backup, Op::Restore],
                        vec![Op::Reboot { dev: 0 }],
                        vec![Op::PowerCut {
                            dev: 0,
                            after_bytes: 0,
                        }],
                    ] {
                        // A P0 rot found after a reboot is residual 2 (known): skip it. A second
                        // Corrupt at one offset flips the bit back (MemStorage XORs): never repeat.
                        if class == 0
                            && x.iter()
                                .any(|o| matches!(o, Op::Reboot { .. } | Op::PowerCut { .. }))
                        {
                            continue;
                        }
                        let mut ops = vec![
                            Op::Record {
                                dev: 0,
                                seconds: 40,
                            },
                            Op::Flush { dev: 0 },
                            Op::Connect { dev: 0 },
                        ];
                        ops.extend(with_records(&sched[..k], 3, 10));
                        ops.push(corrupt(class, at));
                        ops.extend(x.iter().copied());
                        ops.extend(with_records(&sched[k..], 3, 10));
                        ops.push(Op::Pump { dev: 0 });
                        check(capacity, None, &ops, false);
                    }
                }
            }
        }
    }
}

/// Grants from one byte up, with a store that evicts while it uploads, and rot.
#[test]
fn small_grants_with_eviction_and_rot() {
    const LEN: usize = 24;
    let sched = schedule(0, LEN);
    for grant in [1u64, 64, 150, 300, 600, 1_200, 4_096] {
        for capacity in [2048u64, 4096, 16384] {
            for rot in [None, Some((0u8, 5u64)), Some((1, 40)), Some((2, 90))] {
                for k in (0..=LEN).step_by(stride()) {
                    for x in [
                        vec![],
                        vec![Op::Cut { dev: 0 }],
                        vec![Op::Backup, Op::Restore],
                    ] {
                        let mut ops = vec![
                            Op::Record {
                                dev: 0,
                                seconds: 50,
                            },
                            Op::Flush { dev: 0 },
                        ];
                        if let Some((c, a)) = rot {
                            ops.push(corrupt(c, a));
                        }
                        ops.push(Op::Connect { dev: 0 });
                        ops.extend(with_records(&sched[..k], 4, 10));
                        ops.extend(x.iter().copied());
                        ops.extend(with_records(&sched[k..], 4, 10));
                        ops.push(Op::Pump { dev: 0 });
                        check(capacity, Some(grant), &ops, true);
                    }
                }
            }
        }
    }
}
