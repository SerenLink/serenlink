//! Identity hunter's ground: hand-built clone and epoch scenarios, and a stricter loss check
//! than the oracle's, run over generated identity scenarios.
//!
//! The oracle unions gap declarations per device id, and gap ranges carry no epoch, so a gap
//! written by one clone can cover a block another clone lost, and a gap written before a
//! block existed can cover it after its sequence numbers are handed out again. The strict
//! check here accepts a gap only if it travels in a block of a device that also had the lost
//! block, sealed after it.
use std::collections::HashSet;

use sl_hunt::device::{BlockKey, SealRec};
use sl_hunt::driver::{Driver, HEAL_ROUNDS, run};
use sl_hunt::op::{GenOptions, Op, Profile, Scenario, generate};
use sl_proto::ids::Class;
use sl_proto::wire::DeviceState;
use sl_sim::refserver::StoredBlock;

/// Run the ops, then a heal equivalent to the driver's.
pub fn drive(s: &Scenario) -> Driver {
    let mut d = Driver::new(s.devices, s.capacity, s.zstd);
    for op in &s.ops {
        d.apply(op);
    }
    for i in 0..d.devices.len() {
        d.apply(&Op::SetState {
            dev: i,
            state: DeviceState::Active as i32,
        });
        d.apply(&Op::Cut { dev: i });
        d.devices[i].power_steady();
    }
    for _ in 0..HEAL_ROUNDS {
        for i in 0..d.devices.len() {
            d.apply(&Op::Flush { dev: i });
            d.apply(&Op::Connect { dev: i });
            d.apply(&Op::Pump { dev: i });
        }
        d.apply(&Op::Backup);
        for i in 0..d.devices.len() {
            d.apply(&Op::Pump { dev: i });
        }
    }
    d
}

/// Blocks some device made that are neither stored, nor held, nor declared lost. `mode` 0
/// accepts any gap from the device id (the oracle's rule); 1 only a gap carried by a block
/// of a device that also had the lost block; 2 only such a gap sealed after it.
pub fn losses(d: &mut Driver, mode: u8) -> Vec<(usize, SealRec)> {
    losses_except(d, mode, &[])
}

/// As `losses`, but what the devices in `dead` still hold does not count: their storage is
/// gone.
pub fn losses_except(d: &mut Driver, mode: u8, dead: &[usize]) -> Vec<(usize, SealRec)> {
    let snap = d.snapshot();
    let mut out = Vec::new();
    for (di, dev) in snap.devices.iter().enumerate() {
        let id = dev.device_id;
        let held: HashSet<BlockKey> = snap
            .devices
            .iter()
            .enumerate()
            .filter(|(i, v)| !dead.contains(i) && v.device_id == id)
            .map(|(_, v)| v)
            .filter_map(|v| v.held.as_ref())
            .flat_map(|h| h.iter().flatten().map(|r| r.key()))
            .collect();
        for r in &dev.ledger {
            let class = Class::ALL[r.class];
            let stored = d.server.stored(&id, class);
            if stored.iter().any(|b| (b.first_seq, b.hash) == r.key()) || held.contains(&r.key()) {
                continue;
            }
            let covers = |b: &StoredBlock| {
                b.block.gaps.iter().any(|g| {
                    usize::from(g.lost_class) == r.class
                        && g.lost_first_seq <= r.first_seq
                        && g.lost_first_seq.saturating_add(g.lost_records) >= r.end_seq()
                })
            };
            let attributed = |b: &StoredBlock, carrier: Class| {
                mode == 0
                    || snap.devices.iter().filter(|e| e.device_id == id).any(|e| {
                        let pos = |k: BlockKey, c: usize| {
                            e.ledger.iter().position(|x| x.key() == k && x.class == c)
                        };
                        match (
                            pos(r.key(), r.class),
                            pos((b.first_seq, b.hash), carrier.index()),
                        ) {
                            (Some(ri), Some(ci)) => mode == 1 || ci > ri,
                            _ => false,
                        }
                    })
            };
            let declared = Class::ALL.iter().any(|carrier| {
                d.server
                    .stored(&id, *carrier)
                    .iter()
                    .any(|b| covers(b) && attributed(b, *carrier))
            });
            if !declared {
                out.push((di, *r));
            }
        }
    }
    out
}

fn env_mode() -> u8 {
    std::env::var("STRICT")
        .ok()
        .and_then(|m| m.parse().ok())
        .unwrap_or(1)
}

/// Seeds whose scenario passes the oracle but loses a block under the strict check.
fn strict_sweep(seeds: std::ops::Range<u64>, opts: &GenOptions, mode: u8) -> Vec<u64> {
    let mut bad = Vec::new();
    for seed in seeds {
        let s = generate(Profile::Identity, seed, opts);
        if run(&s).is_err() {
            continue;
        }
        if !losses(&mut drive(&s), mode).is_empty() {
            bad.push(seed);
        }
    }
    bad
}

#[test]
fn identity_seeds_lose_nothing_under_the_strict_check() {
    let opts = GenOptions {
        without: vec!["Corrupt".into(), "PowerCut".into()],
        ..GenOptions::default()
    };
    assert_eq!(strict_sweep(0..40, &opts, 2), Vec::<u64>::new());
}

/// One device's life: a handshake and upload message by message, a backup, more data.
fn life() -> Vec<Op> {
    use sl_hunt::op::Dir::{Down, Up};
    let up = |n| Op::Deliver { dev: 0, dir: Up, n };
    let down = |n| Op::Deliver {
        dev: 0,
        dir: Down,
        n,
    };
    vec![
        Op::Record { dev: 0, seconds: 6 },
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
        up(1),
        down(1),
        up(1),
        down(1),
        down(3),
        up(1),
        down(2),
        up(2),
        down(4),
        Op::Backup,
        down(3),
        Op::Record { dev: 0, seconds: 6 },
        Op::Flush { dev: 0 },
        up(3),
        down(6),
        Op::Record { dev: 0, seconds: 3 },
        Op::Flush { dev: 0 },
        Op::Pump { dev: 0 },
    ]
}

/// What the original and its clone (device 1) do after the clone exists: alternate
/// sessions, record different amounts, back up, restore.
fn tails() -> Vec<Vec<Op>> {
    let rec = |dev, seconds| Op::Record { dev, seconds };
    let fl = |dev| Op::Flush { dev };
    let con = |dev| Op::Connect { dev };
    let pump = |dev| Op::Pump { dev };
    vec![
        vec![
            rec(1, 7),
            fl(1),
            con(1),
            pump(1),
            rec(0, 3),
            fl(0),
            con(0),
            pump(0),
            Op::Backup,
        ],
        vec![
            rec(0, 7),
            fl(0),
            con(0),
            pump(0),
            Op::Backup,
            pump(0),
            rec(1, 7),
            fl(1),
            con(1),
            pump(1),
        ],
        vec![
            rec(0, 5),
            rec(1, 5),
            fl(0),
            fl(1),
            con(0),
            pump(0),
            con(1),
            pump(1),
            Op::Backup,
            pump(1),
            con(0),
            pump(0),
            Op::Restore,
            con(1),
            pump(1),
            con(0),
            pump(0),
        ],
        vec![
            rec(1, 12),
            fl(1),
            con(1),
            pump(1),
            Op::Backup,
            pump(1),
            Op::Restore,
            con(0),
            pump(0),
            rec(0, 1),
            fl(0),
            con(0),
            pump(0),
            Op::Backup,
            pump(0),
        ],
        vec![
            con(0),
            con(1),
            pump(0),
            pump(1),
            rec(0, 4),
            rec(1, 4),
            fl(0),
            fl(1),
            pump(0),
            pump(1),
        ],
    ]
}

/// Insert a clone of device 0 at every point of its life, optionally a backup and restore
/// at every other point, and run every tail after it.
#[test]
fn a_clone_at_every_point_of_a_life_loses_nothing() {
    let base = life();
    let mut checked = 0;
    for k in 0..=base.len() {
        for r in std::iter::once(None).chain((0..=base.len()).map(Some)) {
            for tail in tails() {
                let mut ops = base.clone();
                ops.insert(k, Op::CloneDevice { dev: 0 });
                if let Some(r) = r {
                    let at = if r >= k { r + 1 } else { r };
                    ops.insert(at, Op::Restore);
                }
                ops.extend(tail);
                let s = Scenario {
                    profile: Profile::Identity,
                    devices: 1,
                    capacity: 64 << 20,
                    zstd: true,
                    ops,
                };
                if let Err(f) = run(&s) {
                    panic!("{f}\n{}", s.to_test("X", "clone"));
                }
                let lost = losses(&mut drive(&s), 2);
                assert!(lost.is_empty(), "{lost:?}\n{}", s.to_test("X", "clone"));
                checked += 1;
            }
        }
    }
    assert!(checked > 1000);
}

/// Clones made early, then fine-grained interleavings of their sessions: message-by-message
/// delivery, so a Welcome or Ack meant for an evicted session can still reach its device.
fn interleaved(seed: u64, steps: usize, restores: bool) -> Scenario {
    use rand::rngs::SmallRng;
    use rand::{Rng, SeedableRng};
    use sl_hunt::op::Dir;
    let mut rng = SmallRng::seed_from_u64(seed);
    let mut ops = vec![Op::Record { dev: 0, seconds: 4 }, Op::Flush { dev: 0 }];
    let mut n = 1;
    for _ in 0..steps {
        let dev = rng.gen_range(0..n);
        let dir = if rng.gen_bool(0.5) {
            Dir::Up
        } else {
            Dir::Down
        };
        let op = match rng.gen_range(0..100) {
            0..=11 => Op::Record {
                dev,
                seconds: rng.gen_range(1..8),
            },
            12..=19 => Op::Flush { dev },
            20..=31 => Op::Connect { dev },
            32..=71 => Op::Deliver {
                dev,
                dir,
                n: rng.gen_range(1..4),
            },
            72..=77 => Op::Pump { dev },
            78..=81 => Op::Cut { dev },
            82..=88 => Op::Backup,
            89..=91 if restores => Op::Restore,
            92..=95 if n < 4 => {
                n += 1;
                Op::CloneDevice { dev }
            }
            96..=97 => Op::Reboot { dev },
            _ => Op::Deliver { dev, dir, n: 1 },
        };
        ops.push(op);
    }
    Scenario {
        profile: Profile::Identity,
        devices: 1,
        capacity: 64 << 20,
        zstd: true,
        ops,
    }
}

#[test]
fn interleaved_clone_sessions_lose_nothing() {
    for seed in 0..300 {
        let s = interleaved(seed, 120, seed % 2 == 0);
        if let Err(f) = run(&s) {
            panic!("seed {seed}: {f}");
        }
        let lost = losses(&mut drive(&s), 2);
        assert!(lost.is_empty(), "seed {seed}: {lost:?}");
    }
}

/// `INTERLEAVE='a..b;steps'`, for exploration.
#[test]
fn zz_env_interleave() {
    let Ok(spec) = std::env::var("INTERLEAVE") else {
        return;
    };
    let parts: Vec<&str> = spec.split(';').collect();
    let (a, b) = parts[0].split_once("..").unwrap();
    let steps = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(120);
    let mut sigs: std::collections::BTreeMap<String, Vec<u64>> = Default::default();
    for seed in a.parse().unwrap()..b.parse().unwrap() {
        let s = interleaved(seed, steps, seed % 2 == 0);
        let d = drive(&s);
        for alert in &d.server.alerts {
            let kind = format!("{alert:?}");
            let kind = kind.split('(').next().unwrap_or_default();
            sigs.entry(format!("alert {kind}")).or_default().push(seed);
        }
        let key = match run(&s) {
            Err(f) => format!("{}:{}", f.invariant, f.op_kind),
            Ok(_) if !losses(&mut drive(&s), 2).is_empty() => "strict".to_string(),
            Ok(_) => continue,
        };
        sigs.entry(key).or_default().push(seed);
    }
    for (k, v) in sigs {
        println!("{k}: {} seeds, first {:?}", v.len(), &v[..v.len().min(5)]);
    }
}

/// The newest frame rots after it was committed (not backed up). The device reuses its sequence
/// numbers; whether it reconnects before or after recording past the server's mark, with or without
/// a clone in between, nothing is lost.
#[test]
fn a_newest_frame_rotted_after_upload_costs_an_epoch_not_data() {
    use sl_core::storage::Storage;
    let rec = |dev, seconds| Op::Record { dev, seconds };
    let prefix = vec![
        rec(0, 10),
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
        Op::Pump { dev: 0 },
        Op::Backup,
        Op::Pump { dev: 0 },
        rec(0, 10),
        Op::Flush { dev: 0 },
        Op::Pump { dev: 0 },
        Op::Cut { dev: 0 },
    ];
    for class in [Class::P0, Class::P1] {
        let mut probe = Driver::new(1, 64 << 20, true);
        for op in &prefix {
            probe.apply(op);
        }
        let storage = probe.devices[0].log().storage();
        let at = storage.end(class) - storage.start(class) - 1;
        let rot = Op::Corrupt {
            dev: 0,
            class: class.index() as u8,
            at,
        };
        let afters: Vec<Vec<Op>> = vec![
            vec![rec(0, 1)],
            vec![rec(0, 30), Op::Flush { dev: 0 }],
            vec![
                Op::CloneDevice { dev: 0 },
                rec(1, 30),
                Op::Flush { dev: 1 },
                Op::Connect { dev: 1 },
                Op::Pump { dev: 1 },
            ],
            vec![rec(0, 30), Op::Flush { dev: 0 }, Op::Backup, Op::Restore],
        ];
        for after in afters {
            let mut ops = prefix.clone();
            ops.extend([rot, Op::Reboot { dev: 0 }]);
            ops.extend(after);
            ops.extend([Op::Connect { dev: 0 }, Op::Pump { dev: 0 }]);
            let s = Scenario {
                profile: Profile::Identity,
                devices: 1,
                capacity: 64 << 20,
                zstd: true,
                ops,
            };
            if let Err(f) = run(&s) {
                panic!("{f}\n{}", s.to_test("X", "rot"));
            }
            assert!(losses(&mut drive(&s), 2).is_empty());
        }
    }
}

fn env_opts(parts: &[&str]) -> GenOptions {
    GenOptions {
        capacity: parts.get(1).and_then(|c| c.parse().ok()),
        without: parts
            .get(2)
            .map(|w| w.split(',').map(String::from).collect())
            .unwrap_or_default(),
        steps: parts.get(3).and_then(|c| c.parse().ok()),
        ..GenOptions::default()
    }
}

/// `SWEEP='a..b;capacity;Without,Families;steps' STRICT=mode`, for exploration.
#[test]
fn zz_env_sweep() {
    let Ok(spec) = std::env::var("SWEEP") else {
        return;
    };
    let parts: Vec<&str> = spec.split(';').collect();
    let (a, b) = parts[0].split_once("..").unwrap();
    let opts = env_opts(&parts);
    let mut oracle_fail = 0usize;
    let mut bad = Vec::new();
    for seed in a.parse().unwrap()..b.parse().unwrap() {
        let s = generate(Profile::Identity, seed, &opts);
        if run(&s).is_err() {
            oracle_fail += 1;
            continue;
        }
        let l = losses(&mut drive(&s), env_mode());
        if !l.is_empty() {
            println!("seed {seed}: {:?}", l.iter().take(2).collect::<Vec<_>>());
            bad.push(seed);
        }
    }
    println!(
        "oracle failures {oracle_fail}, bad {}: {:?}",
        bad.len(),
        bad
    );
}

/// `SHRINKSEED='seed;capacity;Without;steps' STRICT=mode`, for exploration.
#[test]
fn zz_env_shrink() {
    let Ok(spec) = std::env::var("SHRINKSEED") else {
        return;
    };
    let parts: Vec<&str> = spec.split(';').collect();
    let s = generate(
        Profile::Identity,
        parts[0].parse().unwrap(),
        &env_opts(&parts),
    );
    let mode = env_mode();
    let pred = |c: &Scenario| run(c).is_ok() && !losses(&mut drive(c), mode).is_empty();
    assert!(pred(&s));
    let small = sl_hunt::shrink::minimize(&s, pred);
    println!("{}", small.to_test("X", "strict"));
    println!("{:?}", losses(&mut drive(&small), mode));
}

// Round 2 (declare-before-destroy): clones that evict, the server's HashConflict path, and
// an image restored onto new hardware.

fn hash_conflicts(d: &Driver) -> usize {
    d.server
        .alerts
        .iter()
        .filter(|a| matches!(a, sl_sim::refserver::Alert::HashConflict(..)))
        .count()
}

/// The original uploads, is cloned, and records twenty more seconds; the clone fills an 8 KiB
/// store offline, so it evicts everything older than the original's mark and its first held
/// P0 record starts exactly at it (of all lengths up to 90 seconds, only this one does that). Its lineage check answers `Unknown`, and the server sees a
/// continuation that does not chain: `HashConflict`. Round 1 never got past the lineage check.
fn hash_conflict_prefix(backup: bool) -> Vec<Op> {
    let mut ops = vec![
        Op::Record {
            dev: 0,
            seconds: 10,
        },
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
        Op::Pump { dev: 0 },
    ];
    if backup {
        ops.push(Op::Backup);
    }
    ops.extend([
        Op::CloneDevice { dev: 0 },
        Op::Record {
            dev: 1,
            seconds: 120,
        },
        Op::Flush { dev: 1 },
        Op::Record {
            dev: 0,
            seconds: 20,
        },
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
        Op::Pump { dev: 0 },
        Op::Connect { dev: 1 },
        Op::Pump { dev: 1 },
    ]);
    ops
}

#[test]
fn an_evicting_clone_reaches_hash_conflict_and_loses_nothing() {
    for backup in [false, true] {
        let s = Scenario {
            profile: Profile::Identity,
            devices: 1,
            capacity: 8192,
            zstd: true,
            ops: hash_conflict_prefix(backup),
        };
        let mut d = Driver::new(1, 8192, true);
        for op in &s.ops {
            d.apply(op);
        }
        assert!(
            hash_conflicts(&d) > 0,
            "no HashConflict: {:?}",
            d.server.alerts
        );
        if let Err(f) = run(&s) {
            panic!("{f}");
        }
        assert!(losses(&mut drive(&s), 2).is_empty());
    }
}

/// Clone-and-evict scenarios at a small store: one device, cloned after its first upload,
/// long offline spells, partial deliveries, backups. `fam` adds families: `c` Corrupt, `p`
/// PowerCut, `r` Reboot, `s` Restore, `h` start from the HashConflict prefix.
fn clone_evict(seed: u64, steps: usize, capacity: u64, fam: &str) -> Scenario {
    use rand::rngs::SmallRng;
    use rand::{Rng, SeedableRng};
    use sl_hunt::op::Dir;
    let mut rng = SmallRng::seed_from_u64(seed);
    let mut ops = if fam.contains('h') {
        hash_conflict_prefix(rng.gen_bool(0.5))
    } else {
        let mut ops = vec![
            Op::Record {
                dev: 0,
                seconds: rng.gen_range(1..20),
            },
            Op::Flush { dev: 0 },
            Op::Connect { dev: 0 },
            Op::Pump { dev: 0 },
        ];
        if rng.gen_bool(0.5) {
            ops.push(Op::Backup);
        }
        ops.push(Op::CloneDevice { dev: 0 });
        ops
    };
    let mut n = 2;
    for _ in 0..steps {
        let dev = rng.gen_range(0..n);
        let dir = if rng.gen_bool(0.5) {
            Dir::Up
        } else {
            Dir::Down
        };
        let op = match rng.gen_range(0..100) {
            0..=19 => Op::Record {
                dev,
                seconds: rng.gen_range(1..90),
            },
            20..=27 => Op::Flush { dev },
            28..=39 => Op::Connect { dev },
            40..=51 => Op::Deliver {
                dev,
                dir,
                n: rng.gen_range(1..5),
            },
            52..=63 => Op::Pump { dev },
            64..=67 => Op::Cut { dev },
            68..=74 => Op::Backup,
            75..=77 if fam.contains('s') => Op::Restore,
            78..=80 if n < 4 => {
                n += 1;
                Op::CloneDevice { dev }
            }
            81..=83 if fam.contains('r') => Op::Reboot { dev },
            84..=87 if fam.contains('c') => Op::Corrupt {
                dev,
                class: rng.gen_range(0..3),
                at: rng.gen_range(0..1 << 20),
            },
            88..=90 if fam.contains('p') => Op::PowerCut {
                dev,
                after_bytes: rng.gen_range(0..400),
            },
            91..=93 => Op::JumpClock {
                dev,
                ms: rng.gen_range(1..3_600_000),
            },
            _ => Op::Record {
                dev,
                seconds: rng.gen_range(1..10),
            },
        };
        ops.push(op);
    }
    Scenario {
        profile: Profile::Identity,
        devices: 1,
        capacity,
        zstd: true,
        ops,
    }
}

/// No corruption: the clone ping-pong never loses a block, by the strictest check, with or
/// without restores, power cuts and reboots, and after a HashConflict.
#[test]
fn evicting_clones_lose_nothing() {
    for (fam, capacity) in [("s", 8192), ("spr", 16384), ("h", 8192), ("hspr", 8192)] {
        for seed in 0..12 {
            let s = clone_evict(seed, 80, capacity, fam);
            if let Err(f) = run(&s) {
                panic!("{fam} seed {seed}: {f}");
            }
            let lost = losses(&mut drive(&s), 2);
            assert!(lost.is_empty(), "{fam} seed {seed}: {lost:?}");
        }
    }
}

/// Device 0 lives, is imaged into device 1, and never runs again: an image restored onto
/// new hardware. All later ops are device 1's.
fn image_restore(seed: u64, steps: usize, capacity: u64, fam: &str) -> Scenario {
    use rand::rngs::SmallRng;
    use rand::{Rng, SeedableRng};
    use sl_hunt::op::Dir;
    let mut rng = SmallRng::seed_from_u64(seed);
    let mut ops = Vec::new();
    let step = |rng: &mut SmallRng, dev: usize, ops: &mut Vec<Op>| {
        let dir = if rng.gen_bool(0.5) {
            Dir::Up
        } else {
            Dir::Down
        };
        ops.push(match rng.gen_range(0..100) {
            0..=24 => Op::Record {
                dev,
                seconds: rng.gen_range(1..60),
            },
            25..=31 => Op::Flush { dev },
            32..=43 => Op::Connect { dev },
            44..=53 => Op::Deliver {
                dev,
                dir,
                n: rng.gen_range(1..5),
            },
            54..=65 => Op::Pump { dev },
            66..=69 => Op::Cut { dev },
            70..=77 => Op::Backup,
            78..=80 if fam.contains('s') => Op::Restore,
            81..=83 if fam.contains('r') => Op::Reboot { dev },
            92..=94 if fam.contains('p') => Op::PowerCut {
                dev,
                after_bytes: rng.gen_range(0..400),
            },
            _ => Op::Record {
                dev,
                seconds: rng.gen_range(1..10),
            },
        });
    };
    for _ in 0..rng.gen_range(5..steps) {
        step(&mut rng, 0, &mut ops);
    }
    ops.push(Op::Cut { dev: 0 });
    ops.push(Op::CloneDevice { dev: 0 });
    for _ in 0..steps {
        step(&mut rng, 1, &mut ops);
    }
    Scenario {
        profile: Profile::Identity,
        devices: 1,
        capacity,
        zstd: true,
        ops,
    }
}

/// Run the ops, then a heal of device 1 only, and judge every block either device made: the
/// original's history is the image's. Any gap from the id counts, since nothing else writes
/// under it.
fn image_losses(s: &Scenario) -> Vec<(usize, SealRec)> {
    let mut d = Driver::new(s.devices, s.capacity, s.zstd);
    for op in &s.ops {
        d.apply(op);
    }
    d.apply(&Op::Cut { dev: 1 });
    d.devices[1].power_steady();
    for _ in 0..HEAL_ROUNDS {
        d.apply(&Op::Flush { dev: 1 });
        d.apply(&Op::Connect { dev: 1 });
        d.apply(&Op::Pump { dev: 1 });
        d.apply(&Op::Backup);
        d.apply(&Op::Pump { dev: 1 });
    }
    losses_except(&mut d, 0, &[0])
}

/// Without corruption an image carries every declaration its original made, owed or
/// durable, and loses nothing. With a rotted pre-image declaration it does lose (residual 2:
/// the image's boot never declared those gaps, so its summary cannot repeat them).
#[test]
fn an_image_restored_onto_new_hardware_loses_nothing() {
    for (fam, capacity) in [("", 8192), ("sp", 8192), ("spr", 4096), ("spr", 16384)] {
        for seed in 0..12 {
            let s = image_restore(seed, 60, capacity, fam);
            let lost = image_losses(&s);
            assert!(lost.is_empty(), "{fam} seed {seed}: {lost:?}");
        }
    }
}
