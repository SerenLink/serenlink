//! Link hunter: hand-built scenarios that pass, kept as a record of the ground covered.
//!
//! The loops cut a handshake plus an upload of several frames at every message boundary, in both
//! directions, and drop a server or device event into each gap. Each scenario is checked by
//! the oracle (`run`) and, separately, for liveness: once the faults stop, one connect and
//! pump must deliver everything the device holds, without the heal's eight rounds.
//!
//! `SL_HUNT_EXHAUSTIVE=1` widens the pair loop from a sample to every pair of positions.
use sl_hunt::device::HOSTNAME;
use sl_hunt::driver::{Driver, run};
use sl_hunt::op::{Dir, Op, Profile, Scenario};
use sl_hunt::oracle::Oracle;
use sl_proto::ids::Class;
use sl_proto::wire::{DeviceState, MIN_FRAME_CHARGE, frame_charge};
use sl_sim::refserver::RefServer;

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

/// Events dropped into a message boundary.
fn interrupts() -> Vec<Vec<Op>> {
    vec![
        vec![Op::Cut { dev: 0 }],
        vec![Op::Backup],
        vec![Op::Restore],
        vec![Op::ServerRestart],
        vec![Op::Backup, Op::Restore],
        vec![Op::Backup, Op::Cut { dev: 0 }],
        vec![Op::SetState { dev: 0, state: 2 }],
        vec![Op::SetState { dev: 0, state: 3 }],
        vec![Op::SetState { dev: 0, state: 0 }],
        vec![Op::SetState { dev: 0, state: 1 }],
        vec![Op::Reboot { dev: 0 }],
        vec![Op::PowerCut {
            dev: 0,
            after_bytes: 0,
        }],
        vec![Op::Connect { dev: 0 }],
        vec![Op::Record { dev: 0, seconds: 7 }, Op::Flush { dev: 0 }],
        vec![Op::JumpClock {
            dev: 0,
            ms: 3_600_000,
        }],
    ]
}

/// Single-message deliveries that walk a session through its handshake and upload.
/// `pattern` picks the interleaving: 0 alternates, 1 drains up before down, 2 runs two ups
/// per down.
fn schedule(pattern: usize, len: usize) -> Vec<Op> {
    let mut out = Vec::with_capacity(len);
    let mut i = 0;
    while out.len() < len {
        let op = match pattern {
            0 => [UP(1), DOWN(1)][i % 2],
            1 => [UP(1), UP(1), UP(1), DOWN(1), DOWN(1), DOWN(1)][i % 6],
            _ => [UP(1), UP(1), DOWN(1)][i % 3],
        };
        out.push(op);
        i += 1;
    }
    out
}

/// Enough recorded data for several blocks in each class.
fn prelude() -> Vec<Op> {
    vec![
        Op::Record {
            dev: 0,
            seconds: 40,
        },
        Op::Flush { dev: 0 },
        Op::Record {
            dev: 0,
            seconds: 40,
        },
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
    ]
}

/// After the faults stop: active, connected, pumped. Everything the device holds must now be
/// on the server. Returns a description of what is not.
fn liveness(ops: &[Op], capacity: u64) -> Option<String> {
    let mut d = Driver::new(1, capacity, true);
    for op in ops {
        d.apply(op);
    }
    d.apply(&Op::SetState { dev: 0, state: 1 });
    d.devices[0].power_steady();
    d.apply(&Op::Flush { dev: 0 });
    d.apply(&Op::Connect { dev: 0 });
    d.apply(&Op::Pump { dev: 0 });
    let snap = d.snapshot();
    let id = d.devices[0].device_id;
    let held = snap.devices[0].held.as_ref()?;
    for class in Class::ALL {
        let stored = &snap.stored[&id][class.index()];
        for rec in &held[class.index()] {
            if !stored.contains(&rec.key()) {
                return Some(format!(
                    "class {} seq {}+{} held but not stored after one connect and pump",
                    class.index(),
                    rec.first_seq,
                    rec.count
                ));
            }
        }
    }
    None
}

/// Debug builds (a plain `cargo test`) run every fortieth case; release builds and
/// `SL_HUNT_EXHAUSTIVE` run them all.
fn stride() -> usize {
    if cfg!(debug_assertions) && std::env::var("SL_HUNT_EXHAUSTIVE").is_err() {
        40
    } else {
        1
    }
}

fn check_all(cases: impl Iterator<Item = Vec<Op>>, capacity: u64) -> usize {
    let mut n = 0;
    for ops in cases.step_by(stride()) {
        let s = scenario(capacity, ops.clone());
        if let Err(f) = run(&s) {
            panic!("{f}\nops: {ops:?}");
        }
        if let Some(why) = liveness(&ops, capacity) {
            panic!("wedge: {why}\nops: {ops:?}");
        }
        n += 1;
    }
    n
}

/// Every boundary of a handshake + upload, three interleavings, every interrupt, with the
/// rest of the schedule delivered afterwards (on a link that may now be closed), then a pump.
#[test]
fn one_interrupt_at_every_message_boundary() {
    const LEN: usize = 40;
    let mut cases = Vec::new();
    for pattern in 0..3 {
        let sched = schedule(pattern, LEN);
        for k in 0..=LEN {
            for x in interrupts() {
                let mut ops = prelude();
                ops.extend_from_slice(&sched[..k]);
                ops.extend(x.iter().copied());
                ops.extend_from_slice(&sched[k..]);
                ops.push(Op::Pump { dev: 0 });
                cases.push(ops);
            }
        }
    }
    let n = check_all(cases.into_iter(), 64 << 20);
    assert!(n > 40);
}

/// After an interrupt, reconnect and walk a second session one message at a time, with a
/// second interrupt at every boundary of it.
#[test]
fn two_interrupts_across_two_sessions() {
    const LEN: usize = 24;
    let exhaustive = std::env::var("SL_HUNT_EXHAUSTIVE").is_ok();
    let xs = interrupts();
    let sched = schedule(0, LEN);
    let mut cases = Vec::new();
    for k1 in 0..=LEN {
        for (a, x1) in xs.iter().enumerate() {
            for k2 in 0..=LEN {
                for (b, x2) in xs.iter().enumerate() {
                    // A deterministic sample unless exhaustive.
                    if !exhaustive && (k1 * 31 + a * 7 + k2 * 13 + b * 3) % 23 != 0 {
                        continue;
                    }
                    let mut ops = prelude();
                    ops.extend_from_slice(&sched[..k1]);
                    ops.extend(x1.iter().copied());
                    ops.push(Op::Connect { dev: 0 });
                    ops.extend_from_slice(&sched[..k2]);
                    ops.extend(x2.iter().copied());
                    ops.extend_from_slice(&sched[k2..]);
                    cases.push(ops);
                }
            }
        }
    }
    check_all(cases.into_iter(), 64 << 20);
}

/// Backups landing at every boundary while Acks and Frames are in flight, followed by a
/// cut and a restore at every later boundary: the device must never trim what the restored
/// server lacks.
#[test]
fn backup_then_restore_at_every_pair_of_boundaries() {
    const LEN: usize = 30;
    let sched = schedule(0, LEN);
    let mut cases = Vec::new();
    for k1 in 0..=LEN {
        for k2 in k1..=LEN {
            for tail in [vec![Op::Restore], vec![Op::Cut { dev: 0 }, Op::Restore]] {
                let mut ops = prelude();
                ops.extend_from_slice(&sched[..k1]);
                ops.push(Op::Backup);
                ops.extend_from_slice(&sched[k1..k2]);
                ops.extend(tail.iter().copied());
                ops.push(Op::Connect { dev: 0 });
                ops.extend_from_slice(&sched[..LEN / 2]);
                cases.push(ops);
            }
        }
    }
    check_all(cases.into_iter(), 64 << 20);
}

/// Long recordings without a connection, so the backlog is many times the 64 KiB grant and
/// the session lives on credit handed back, then a cut, backup or restore at every boundary.
/// (`every_grant_size_*` covers grants smaller than any frame.)
#[test]
fn a_backlog_many_times_the_grant() {
    const LEN: usize = 30;
    let sched = schedule(0, LEN);
    let mut cases = Vec::new();
    for seconds in [600u32, 3_000] {
        for k in 0..=LEN {
            for x in [
                vec![Op::Cut { dev: 0 }],
                vec![Op::Backup],
                vec![Op::Backup, Op::Restore],
            ] {
                let mut ops = vec![
                    Op::Record { dev: 0, seconds },
                    Op::Flush { dev: 0 },
                    Op::Connect { dev: 0 },
                ];
                ops.extend_from_slice(&sched[..k]);
                ops.extend(x.iter().copied());
                ops.extend_from_slice(&sched[k..]);
                cases.push(ops);
            }
        }
    }
    check_all(cases.into_iter(), 64 << 20);
}

/// Runs `ops` against a server granting `grant` bytes per class, then heals the way the
/// driver does and checks what it can without the driver's events: nothing held is left
/// unstored, nothing made is lost undeclared, nothing is stored twice.
fn run_with_grant(grant: u64, ops: &[Op], devices: usize) -> Result<(), String> {
    let mut d = driver_with_grant(grant, devices);
    for op in ops {
        d.apply(op);
    }
    for i in 0..devices {
        d.apply(&Op::SetState { dev: i, state: 1 });
        d.devices[i].power_steady();
    }
    for _ in 0..8 {
        for i in 0..devices {
            d.apply(&Op::Flush { dev: i });
            d.apply(&Op::Connect { dev: i });
            d.apply(&Op::Pump { dev: i });
        }
        d.apply(&Op::Backup);
        for i in 0..devices {
            d.apply(&Op::Pump { dev: i });
        }
    }
    let snap = d.snapshot();
    for (key, classes) in &snap.stored {
        for (c, hashes) in classes.iter().enumerate() {
            let mut seen = std::collections::HashSet::new();
            if let Some(h) = hashes.iter().find(|h| !seen.insert(**h)) {
                return Err(format!("device {key:?} class {c}: {h:?} stored twice"));
            }
        }
    }
    Oracle::new()
        .finish(ops.len(), &snap, false)
        .map_err(|f| f.to_string())
}

fn driver_with_grant(grant: u64, devices: usize) -> Driver {
    let mut d = Driver::new(devices, 64 << 20, true);
    d.server = RefServer::new(HOSTNAME, [grant; 3]);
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
    d
}

/// Grants from one byte (every frame is charged more) up past several frames, and either side of
/// the least a frame is charged, with a cut, backup or
/// restore at every boundary of the first session. A grant below one frame must still let one
/// frame through at a time, and the credit handed back must keep the session moving.
#[test]
fn every_grant_size_with_an_interrupt_at_every_boundary() {
    const LEN: usize = 30;
    let sched = schedule(0, LEN);
    for grant in [
        1u64,
        100,
        500,
        1_000,
        MIN_FRAME_CHARGE - 1,
        MIN_FRAME_CHARGE,
        MIN_FRAME_CHARGE + 1,
        2 * MIN_FRAME_CHARGE,
        65_536,
    ] {
        for k in (0..=LEN).step_by(stride()) {
            for x in [
                vec![],
                vec![Op::Cut { dev: 0 }],
                vec![Op::Backup],
                vec![Op::Backup, Op::Restore],
                vec![Op::ServerRestart],
            ] {
                let mut ops = prelude();
                ops.extend_from_slice(&sched[..k]);
                ops.extend(x.iter().copied());
                ops.extend_from_slice(&sched[k..]);
                ops.push(Op::Pump { dev: 0 });
                if let Err(e) = run_with_grant(grant, &ops, 1) {
                    panic!("grant {grant}: {e}\nops: {ops:?}");
                }
            }
        }
    }
}

/// A grant equal to exactly what one frame is charged, and to its length, and one byte either
/// side, for every frame the device sent. After the faults stop one connect and pump must drain the log.
#[test]
fn a_grant_of_exactly_one_frame() {
    let mut probe = Driver::new(1, 64 << 20, true);
    for op in prelude() {
        probe.apply(&op);
    }
    probe.apply(&Op::Pump { dev: 0 });
    let id = probe.devices[0].device_id;
    let mut sizes: Vec<u64> = Class::ALL
        .iter()
        .flat_map(|c| probe.server.frames(&id, *c))
        .flat_map(|row| [row.frame.len() as u64, frame_charge(row.frame.len())])
        .collect();
    sizes.sort_unstable();
    sizes.dedup();
    assert!(!sizes.is_empty());
    for grant in sizes.iter().flat_map(|s| [s - 1, *s, s + 1]) {
        let mut ops = prelude();
        ops.push(Op::Pump { dev: 0 });
        ops.push(Op::Record {
            dev: 0,
            seconds: 30,
        });
        ops.push(Op::Flush { dev: 0 });
        ops.push(Op::Pump { dev: 0 });
        if let Err(e) = run_with_grant(grant, &ops, 1) {
            panic!("grant {grant}: {e}");
        }
        let mut d = driver_with_grant(grant, 1);
        for op in &ops {
            d.apply(op);
        }
        d.apply(&Op::Connect { dev: 0 });
        d.apply(&Op::Pump { dev: 0 });
        let snap = d.snapshot();
        let id = d.devices[0].device_id;
        let held = snap.devices[0].held.as_ref().unwrap();
        for class in Class::ALL {
            for rec in &held[class.index()] {
                assert!(
                    snap.stored[&id][class.index()].contains(&rec.key()),
                    "grant {grant}: class {} seq {} held, not stored",
                    class.index(),
                    rec.first_seq
                );
            }
        }
    }
}
