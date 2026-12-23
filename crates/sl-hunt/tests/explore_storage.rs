//! Ground the storage hunter covered that passes: power cuts at every byte offset across seal,
//! flush, ack, trim and metadata writes, and corruption of every byte of every record but
//! the newest (STOR-002) when followed by a reboot (without one it is STOR-001). Then, in
//! small stores, power cuts across an eviction and every capacity around the reserve.
use sl_core::log::DECLARATION_RESERVE;
use sl_core::storage::Storage;
use sl_hunt::driver::{Driver, run};
use sl_hunt::op::{Op, Op::*, Profile, Scenario};
use sl_proto::ids::Class;

const BIG: u64 = 64 << 20;

fn scenario(zstd: bool, ops: Vec<Op>) -> Scenario {
    Scenario {
        profile: Profile::Storage,
        devices: 1,
        capacity: BIG,
        zstd,
        ops,
    }
}

fn sweep(name: &str, cuts: u64, mk: impl Fn(u64) -> Vec<Op>) {
    for zstd in [true, false] {
        // The cuts reach past the last byte written: one later than all of them never comes.
        let mut whole = Driver::new(1, BIG, zstd);
        for op in &mk(cuts) {
            whole.apply(op);
        }
        assert_eq!(
            whole.devices[0].boot_id, 1,
            "{name}: {cuts} cuts fall short"
        );
        for k in 0..cuts {
            if let Err(f) = run(&scenario(zstd, mk(k))) {
                panic!("{name}, cut after {k} bytes, zstd {zstd}: {f}");
            }
        }
    }
}

#[test]
fn power_cut_at_every_offset_while_sealing() {
    // P2 seals its first block at 15 s, and P0 and P1 their third ones at 18 s.
    sweep("seal", 900, |k| {
        vec![
            Record {
                dev: 0,
                seconds: 14,
            },
            PowerCut {
                dev: 0,
                after_bytes: k,
            },
            Record { dev: 0, seconds: 7 },
        ]
    });
    sweep("flush", 700, |k| {
        vec![
            Record { dev: 0, seconds: 3 },
            PowerCut {
                dev: 0,
                after_bytes: k,
            },
            Flush { dev: 0 },
        ]
    });
}

#[test]
fn power_cut_at_every_offset_across_ack_trim_and_metadata() {
    sweep("ack", 1100, |k| {
        vec![
            Record {
                dev: 0,
                seconds: 30,
            },
            Flush { dev: 0 },
            Connect { dev: 0 },
            Pump { dev: 0 },
            PowerCut {
                dev: 0,
                after_bytes: k,
            },
            Backup,
            Pump { dev: 0 },
            Record { dev: 0, seconds: 6 },
        ]
    });
}

/// While records stay in a class, a trim rewrites the metadata only once in 64. Each round here
/// leaves records behind in every class, so the rounds count up to that write, and it is cut at
/// every byte.
#[test]
fn power_cut_at_every_offset_of_the_metadata_write_after_many_trims() {
    let rounds = |n: usize, k: u64| {
        let round = [
            Record {
                dev: 0,
                seconds: 65,
            },
            Pump { dev: 0 },
            Record {
                dev: 0,
                seconds: 16,
            },
        ];
        let mut ops = vec![Connect { dev: 0 }];
        for _ in 0..n {
            ops.extend(round);
            ops.extend([Backup, Pump { dev: 0 }]);
        }
        ops.extend(round);
        ops.extend([
            PowerCut {
                dev: 0,
                after_bytes: k,
            },
            Backup,
            Pump { dev: 0 },
        ]);
        ops
    };
    let writes = |n: usize| {
        let mut d = Driver::new(1, BIG, false);
        for op in &rounds(n, 0) {
            d.apply(op);
        }
        d.devices[0].boot_id > 1
    };
    assert!(!writes(5), "most trims write no metadata");
    let n = (6..30)
        .find(|n| writes(*n))
        .expect("one trim in 64 writes the metadata");
    for zstd in [true, false] {
        for k in 0..250 {
            let mut ops = rounds(n, k);
            ops.push(Record { dev: 0, seconds: 6 });
            if let Err(f) = run(&scenario(zstd, ops)) {
                panic!("round {n}, cut after {k} bytes, zstd {zstd}: {f}");
            }
        }
    }
}

#[test]
fn power_cut_at_every_offset_around_a_welcome() {
    sweep("first welcome", 500, |k| {
        vec![
            Record { dev: 0, seconds: 6 },
            PowerCut {
                dev: 0,
                after_bytes: k,
            },
            Connect { dev: 0 },
            Pump { dev: 0 },
        ]
    });
    sweep("second welcome", 500, |k| {
        vec![
            Record { dev: 0, seconds: 6 },
            Connect { dev: 0 },
            Pump { dev: 0 },
            Backup,
            Pump { dev: 0 },
            Record { dev: 0, seconds: 6 },
            PowerCut {
                dev: 0,
                after_bytes: k,
            },
            Connect { dev: 0 },
            Pump { dev: 0 },
            Backup,
            Pump { dev: 0 },
        ]
    });
}

#[test]
fn corruption_of_any_byte_but_the_newest_record_is_reported_after_a_reboot() {
    for zstd in [true, false] {
        for class in 0..3u8 {
            let mut d = Driver::new(1, BIG, zstd);
            d.apply(&Record {
                dev: 0,
                seconds: 29,
            });
            let c = Class::ALL[usize::from(class)];
            let newest = d.devices[0]
                .log()
                .read_all(c)
                .unwrap()
                .last()
                .unwrap()
                .offset;
            assert!(d.devices[0].log().storage().end(c) > newest);
            for at in 0..newest {
                let cases = [
                    vec![
                        Record {
                            dev: 0,
                            seconds: 29,
                        },
                        Corrupt { dev: 0, class, at },
                        Reboot { dev: 0 },
                    ],
                    vec![
                        Record {
                            dev: 0,
                            seconds: 29,
                        },
                        Connect { dev: 0 },
                        Pump { dev: 0 },
                        Record {
                            dev: 0,
                            seconds: 29,
                        },
                        Backup,
                        Pump { dev: 0 },
                        Corrupt { dev: 0, class, at },
                        Reboot { dev: 0 },
                        Record {
                            dev: 0,
                            seconds: 10,
                        },
                    ],
                ];
                for ops in cases {
                    if let Err(f) = run(&scenario(zstd, ops)) {
                        panic!("class {class} byte {at} zstd {zstd}: {f}");
                    }
                }
            }
        }
    }
}

// Round 2, after declare-before-destroy: the eviction paths in small stores.

fn small(capacity: u64, zstd: bool, ops: Vec<Op>) -> Scenario {
    Scenario {
        capacity,
        ..scenario(zstd, ops)
    }
}

/// A power cut at every byte offset of the writes in a `Record` that fills a small store: the
/// plan, the declaration, the eviction's trims and their metadata writes are each cut.
#[test]
fn power_cut_at_every_offset_across_eviction() {
    for zstd in [false, true] {
        for capacity in [4096u64, 6144] {
            // A flush at the reserve writes 1,376 bytes, evictions and declaration included.
            for b in 0..1400 {
                for tail in [
                    Record {
                        dev: 0,
                        seconds: 30,
                    },
                    Flush { dev: 0 },
                ] {
                    let ops = vec![
                        Record {
                            dev: 0,
                            seconds: 60,
                        },
                        PowerCut {
                            dev: 0,
                            after_bytes: b,
                        },
                        tail,
                        Record {
                            dev: 0,
                            seconds: 20,
                        },
                    ];
                    if let Err(f) = run(&small(capacity, zstd, ops)) {
                        panic!("capacity {capacity}, cut after {b} bytes, zstd {zstd}: {f}");
                    }
                }
            }
        }
    }
}

/// Every capacity from the smallest a store may have, twice the reserve, to a few records past
/// it, with no rot: eviction in every class order, declarations evicting declarations, a flush,
/// an upload and reboots.
#[test]
fn every_capacity_around_the_declaration_reserve() {
    for zstd in [false, true] {
        for capacity in 2 * DECLARATION_RESERVE..4200 {
            for shape in 0..3 {
                let mut ops = vec![Record {
                    dev: 0,
                    seconds: 45,
                }];
                match shape {
                    0 => ops.push(Flush { dev: 0 }),
                    1 => ops.extend([
                        Connect { dev: 0 },
                        Pump { dev: 0 },
                        Backup,
                        Pump { dev: 0 },
                        Record {
                            dev: 0,
                            seconds: 45,
                        },
                    ]),
                    _ => ops.extend([
                        Reboot { dev: 0 },
                        Record {
                            dev: 0,
                            seconds: 45,
                        },
                        Flush { dev: 0 },
                        Reboot { dev: 0 },
                    ]),
                }
                if let Err(f) = run(&small(capacity, zstd, ops)) {
                    panic!("capacity {capacity}, shape {shape}, zstd {zstd}: {f}");
                }
            }
        }
    }
}
