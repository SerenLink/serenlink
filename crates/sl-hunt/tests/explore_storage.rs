//! Ground the storage hunter covered that passes: power cuts at every byte offset across seal,
//! flush, ack, trim and metadata writes, and corruption of every byte of every frame but the
//! newest (STOR-002) when followed by a reboot (without one it is STOR-001). Large stores
//! only: any eviction runs into STOR-003 and STOR-004.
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
        for k in 0..cuts {
            if let Err(f) = run(&scenario(zstd, mk(k))) {
                panic!("{name}, cut after {k} bytes, zstd {zstd}: {f}");
            }
        }
    }
}

#[test]
fn power_cut_at_every_offset_while_sealing() {
    sweep("seal", 1200, |k| {
        vec![
            Record {
                dev: 0,
                seconds: 20,
            },
            PowerCut {
                dev: 0,
                after_bytes: k,
            },
            Record {
                dev: 0,
                seconds: 20,
            },
        ]
    });
    sweep("flush", 1200, |k| {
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
    sweep("ack", 400, |k| {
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
            Record { dev: 0, seconds: 5 },
        ]
    });
    // Enough frames that the trims cross the metadata's once-per-64 write.
    sweep("many trims", 400, |k| {
        vec![
            Record {
                dev: 0,
                seconds: 120,
            },
            Connect { dev: 0 },
            Pump { dev: 0 },
            Backup,
            Pump { dev: 0 },
            Record {
                dev: 0,
                seconds: 30,
            },
            Pump { dev: 0 },
            PowerCut {
                dev: 0,
                after_bytes: k,
            },
            Backup,
            Pump { dev: 0 },
            Record { dev: 0, seconds: 3 },
        ]
    });
}

#[test]
fn power_cut_at_every_offset_around_a_welcome() {
    sweep("first welcome", 400, |k| {
        vec![
            Record { dev: 0, seconds: 5 },
            PowerCut {
                dev: 0,
                after_bytes: k,
            },
            Connect { dev: 0 },
            Pump { dev: 0 },
        ]
    });
    sweep("second welcome", 400, |k| {
        vec![
            Record { dev: 0, seconds: 5 },
            Connect { dev: 0 },
            Pump { dev: 0 },
            Backup,
            Pump { dev: 0 },
            Record { dev: 0, seconds: 5 },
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
fn corruption_of_any_byte_but_the_newest_frame_is_reported_after_a_reboot() {
    for zstd in [true, false] {
        for class in 0..3u8 {
            let mut d = Driver::new(1, BIG, zstd);
            d.apply(&Record {
                dev: 0,
                seconds: 40,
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
                            seconds: 40,
                        },
                        Corrupt { dev: 0, class, at },
                        Reboot { dev: 0 },
                    ],
                    vec![
                        Record {
                            dev: 0,
                            seconds: 40,
                        },
                        Connect { dev: 0 },
                        Pump { dev: 0 },
                        Record {
                            dev: 0,
                            seconds: 40,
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
/// plan, the declaration, the eviction's trims and their metadata writes are each cut. The
/// storage hunt swept 153,600 of these (four capacities, four prefixes, four shapes).
#[test]
fn power_cut_at_every_offset_across_eviction() {
    for zstd in [false, true] {
        for capacity in [1024u64, 2048] {
            for b in 0..1200 {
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

/// Every capacity from just above the reserve to a few frames past it, with no rot: eviction in
/// every class order, declarations evicting declarations, a flush, an upload and reboots.
#[test]
fn every_capacity_around_the_declaration_reserve() {
    for zstd in [false, true] {
        for capacity in 520u64..1700 {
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
