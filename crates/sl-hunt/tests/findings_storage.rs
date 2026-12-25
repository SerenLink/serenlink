//! Findings of the storage hunter. STOR-001 to STOR-004 are fixed by declare-before-destroy
//! (`findings/README.md` says what that is, and what the residuals are), STOR-005 by holding the
//! backup mark at the first undeclared loss, residual 2 by keeping the declared gaps in metadata,
//! residual 1 by the record's trailer, which says what a rotted header no longer can, STOR-008 by
//! declaring an outage that nothing dates from the start of time, and HARNESS-001 in the harness.
//! Their tests guard against them coming back. STOR-006 and STOR-007 are accepted, and their tests
//! say what that comes to. See `findings/STOR-*.md`.
use sl_core::storage::Storage;
use sl_hunt::op::{Op, Profile, Scenario};

fn one_device(capacity: u64, zstd: bool, ops: Vec<Op>) -> Scenario {
    Scenario {
        profile: Profile::Storage,
        devices: 1,
        capacity,
        zstd,
        ops,
    }
}

/// P0 of the first 29 seconds: records of 0..7, 7..13, 13..19 and 19..25. This is the start of
/// the second one's header.
const SECOND_P0: u64 = 235;
/// And of the last one's.
const LAST_P0: u64 = 621;

/// A record whose block rots while the device runs is skipped by the upload scan, the
/// server's mark passes it, and the backup trim removes it. No `Gap` was ever written.
#[test]
fn stor_001_prematuretrim() {
    use sl_hunt::op::Op::*;
    let s = one_device(
        65536,
        true,
        vec![
            Record {
                dev: 0,
                seconds: 11,
            },
            // Byte 110 is in the block of the oldest P0 record; its header stays sound.
            Corrupt {
                dev: 0,
                class: 0,
                at: 110,
            },
        ],
    );
    sl_hunt::check(&s);
}

/// The newest frame of a class rots before upload. On reboot `DurableLog::open` takes it for a
/// torn write, truncates it, and reports nothing.
#[test]
fn stor_002_prematuretrim() {
    use sl_hunt::op::Op::*;
    let s = one_device(
        65536,
        true,
        vec![
            // Fifteen seconds make exactly one P2 record, sealed and durable.
            Record {
                dev: 0,
                seconds: 15,
            },
            // Its header's magic byte.
            Corrupt {
                dev: 0,
                class: 2,
                at: 0,
            },
            Reboot { dev: 0 },
        ],
    );
    sl_hunt::check(&s);
}

/// A clean stop: `flush`, then restart. Sealing P1 or P2 in the flush evicts, and the gap for
/// it landed in a fresh P0 block that this flush, having sealed P0 first, left open. Every length
/// from the first eviction on, so that each class is the one that evicts.
#[test]
fn stor_003_prematuretrim() {
    use sl_hunt::op::Op::*;
    for seconds in 20..90 {
        sl_hunt::check(&one_device(
            4096,
            true,
            vec![
                Record { dev: 0, seconds },
                Flush { dev: 0 },
                Reboot { dev: 0 },
            ],
        ));
    }
}

/// The same with a power cut: the eviction in the last tick of the `Record` is durable, its gap
/// was in the open P0 block, and the next write fails.
#[test]
fn stor_003_power_cut() {
    use sl_hunt::op::Op::*;
    for seconds in 20..90 {
        sl_hunt::check(&one_device(
            4096,
            true,
            vec![
                Record { dev: 0, seconds },
                PowerCut {
                    dev: 0,
                    after_bytes: 0,
                },
                Record { dev: 0, seconds: 6 },
            ],
        ));
    }
}

/// The store stays full, so P0 evicts its own oldest records, and the gaps those
/// carried (P1 and P2 evictions) went with them. No fault at all is involved.
#[test]
fn stor_004_prematuretrim() {
    use sl_hunt::op::Op::*;
    let s = one_device(
        4096,
        true,
        (0..10)
            .map(|_| Record {
                dev: 0,
                seconds: 10,
            })
            .collect(),
    );
    sl_hunt::check(&s);
}

/// A P0 header rots and the upload skips it; the server commits past the hole. The backup Ack
/// was persisted as the metadata's `backed_up_next` while the rot was still undeclared, and the
/// device crashes. `open` reports front losses only from that mark up, so the rot was never
/// found again.
#[test]
fn stor_005_prematuretrim() {
    use sl_hunt::op::Op::*;
    let s = one_device(
        65536,
        false,
        vec![
            Record {
                dev: 0,
                seconds: 29,
            },
            // The version byte of the second P0 record's header.
            Corrupt {
                dev: 0,
                class: 0,
                at: SECOND_P0 + 4,
            },
            Connect { dev: 0 },
            Pump { dev: 0 },
            Backup,
            Pump { dev: 0 },
            Reboot { dev: 0 },
        ],
    );
    sl_hunt::check(&s);
}

/// Seed 319: the restart is a power cut that lets some of the metadata writes land. Which bytes
/// those are is the format's business, so it is cut after every one.
#[test]
fn stor_005_power_cut() {
    use sl_hunt::op::Op::*;
    for after_bytes in 0..900 {
        sl_hunt::check(&one_device(
            65536,
            false,
            vec![
                Record {
                    dev: 0,
                    seconds: 29,
                },
                Corrupt {
                    dev: 0,
                    class: 0,
                    at: SECOND_P0 + 4,
                },
                Connect { dev: 0 },
                Pump { dev: 0 },
                PowerCut {
                    dev: 0,
                    after_bytes,
                },
                Backup,
                Pump { dev: 0 },
                Record { dev: 0, seconds: 6 },
            ],
        ));
    }
}

/// The header of the record that ends at the server's P0 mark rots. At the next Welcome,
/// `lineage` steps over it, takes the hole for a different history, and the device sends a
/// `Resync`: the server raises `Diverged` and starts a new epoch. That is accepted: one alert, and
/// everything the device holds uploaded once more. What must hold is that nothing is lost by it,
/// and that it does not happen again at every session.
#[test]
fn stor_006_rot_at_the_mark_costs_one_alert_and_no_data() {
    use sl_hunt::op::Op::*;
    use sl_server_core::types::Alert;
    let ops = vec![
        Record {
            dev: 0,
            seconds: 29,
        },
        Connect { dev: 0 },
        Pump { dev: 0 },
        Record { dev: 0, seconds: 6 },
        // In the header of the record that ends at the server's mark.
        Corrupt {
            dev: 0,
            class: 0,
            at: LAST_P0 + 1,
        },
        Connect { dev: 0 },
        Pump { dev: 0 },
        Connect { dev: 0 },
        Pump { dev: 0 },
    ];
    let mut d = sl_hunt::driver::Driver::new(1, 65536, false);
    for op in &ops {
        d.apply(op);
    }
    let alerts = &d.server.alerts;
    assert!(matches!(alerts[..], [Alert::Diverged(_)]), "{alerts:?}");
    sl_hunt::check(&one_device(65536, false, ops));
}

/// Flash does not heal: a bit that rots stays rotted. `MemStorage::corrupt` toggles, so two
/// `Corrupt` ops on the same byte used to undo each other, and a record declared lost read again
/// (seed 378). The device now moves a repeat to a byte that has not rotted.
#[test]
fn harness_001_corrupt_heals() {
    use sl_proto::ids::Class;
    let mut d = sl_hunt::device::HuntDevice::new(0, 65536, false);
    d.record(29);
    let held = |d: &sl_hunt::device::HuntDevice| d.log().read_all(Class::P0).unwrap().len();
    let before = held(&d);
    // The second record's header. Twice, as two `Corrupt` ops can.
    d.corrupt(Class::P0, SECOND_P0 + 4);
    d.corrupt(Class::P0, SECOND_P0 + 4);
    assert!(
        held(&d) < before,
        "two hits on one byte left the record readable"
    );
}

/// The same across what reopens or copies the bytes: a reboot, and a clone, which carries the
/// original's rot in its image.
#[test]
fn harness_001_rot_survives_reboot_and_clone() {
    use sl_proto::ids::Class;
    let mut d = sl_hunt::device::HuntDevice::new(0, 65536, false);
    d.record(29);
    // Whether the second record, the one that is hit, reads.
    let reads = |d: &sl_hunt::device::HuntDevice| {
        let records = d.log().read_all(Class::P0).unwrap();
        records.iter().any(|r| r.header.first_seq == 7)
    };
    assert!(reads(&d));
    d.corrupt(Class::P0, SECOND_P0 + 4);
    assert!(!reads(&d));
    d.reboot();
    d.corrupt(Class::P0, SECOND_P0 + 4);
    assert!(!reads(&d), "a hit after a reboot healed the record");
    let mut twin = d.clone_device(1);
    twin.corrupt(Class::P0, SECOND_P0 + 4);
    assert!(!reads(&twin), "a hit on a clone healed the record");
    // Every byte of a class can rot once and no more: nothing ever reads again.
    let len = d.log().storage().end(Class::P0) - d.log().storage().start(Class::P0);
    for at in 0..2 * len {
        d.corrupt(Class::P0, at);
    }
    assert!(
        d.log().read_all(Class::P0).unwrap().is_empty(),
        "hitting every byte twice left a record readable"
    );
}

/// A store well under twice the reserve could end up with only a declaration carrying the losses
/// of this boot. When that rotted, eviction could not free a declaration's worth, so every later
/// one was owed in RAM for good. Accepted: a store must hold twice the reserve
/// (`Recorder::new`), and in the smallest that does, whichever record rots, the losses are told.
#[test]
fn stor_007_the_smallest_store_declares_what_rots() {
    use sl_hunt::op::Op::*;
    const SMALLEST: u64 = 2 * sl_core::log::DECLARATION_RESERVE;
    let class = sl_proto::ids::Class::P0;
    for seconds in (1..60).step_by(3) {
        let record = Record { dev: 0, seconds };
        let mut d = sl_hunt::driver::Driver::new(1, SMALLEST, false);
        d.apply(&record);
        let log = d.devices[0].log();
        let start = log.storage().start(class);
        for held in log.read_all(class).unwrap() {
            let rot = Corrupt {
                dev: 0,
                class: 0,
                at: held.offset - start,
            };
            let more = Record {
                dev: 0,
                seconds: 20,
            };
            sl_hunt::check(&one_device(SMALLEST, false, vec![record, rot]));
            sl_hunt::check(&one_device(SMALLEST, false, vec![record, rot, more]));
        }
    }
}

/// Residual 1 of declare-before-destroy: more than one bit rots in the header of the newest
/// record, and nothing said which sequences it held, so it was cut off as a torn write and never
/// declared. The four scenarios are `storage` seeds 872, 917 and 1139 and `everything` seed 11,
/// shrunk on the last code that failed them. The record's trailer now names its range.
#[test]
fn residual_1_a_rotted_newest_header_is_declared() {
    use sl_hunt::op::Op::*;
    let record = |seconds| Record { dev: 0, seconds };
    let cut = PowerCut {
        dev: 0,
        after_bytes: 0,
    };
    let connect = Connect { dev: 0 };
    let pump = Pump { dev: 0 };
    let flush = Flush { dev: 0 };
    let shapes = [
        ("storage 872", 64 << 20, true, vec![record(19)], 2, vec![]),
        ("storage 917", 65536, true, vec![record(6)], 1, vec![]),
        (
            "storage 1139",
            64 << 20,
            true,
            // One second, for the device no longer seals a block when it connects.
            vec![connect, pump, record(1), flush],
            0,
            vec![cut, record(3)],
        ),
        (
            "everything 11",
            64 << 20,
            false,
            vec![record(7), record(19)],
            2,
            vec![],
        ),
    ];
    for (name, capacity, zstd, before, class, after) in shapes {
        let mut d = sl_hunt::driver::Driver::new(1, capacity, zstd);
        for op in &before {
            d.apply(op);
        }
        let log = d.devices[0].log();
        let held = sl_proto::ids::Class::ALL[usize::from(class)];
        let records = log.read_all(held).unwrap();
        let newest = records
            .last()
            .unwrap_or_else(|| panic!("{name}: no record"));
        let header = newest.offset - log.storage().start(held);
        // The magic, and a second bit in each of the other bytes in turn.
        for second in 1..sl_core::record::HEADER_LEN as u64 {
            let rot = |at| Corrupt { dev: 0, class, at };
            let mut ops = before.clone();
            ops.extend([rot(header), rot(header + second)]);
            ops.extend(after.iter().cloned());
            if let Err(f) = sl_hunt::driver::run(&one_device(capacity, zstd, ops)) {
                panic!("{name}, bytes 0 and {second}: {f}");
            }
        }
    }
}

/// Residual 2 of declare-before-destroy, `everything` seed 203: a block is evicted and declared
/// in a P0 record, the device restarts, and that record rots. The recorder's summary of declared
/// gaps was RAM only, so the restarted boot could not declare them again and the eviction was
/// left undeclared. The summary is now kept in the storage's gaps slots. Each P0 record rots in
/// turn, so the ones that declare do too.
#[test]
fn residual_2_declaration_rots_after_a_restart() {
    use sl_hunt::op::Op::*;
    let before = [
        Record {
            dev: 0,
            seconds: 60,
        },
        Reboot { dev: 0 },
    ];
    let mut d = sl_hunt::driver::Driver::new(1, 6144, true);
    for op in &before {
        d.apply(op);
    }
    let class = sl_proto::ids::Class::P0;
    let start = d.devices[0].log().storage().start(class);
    let records = d.devices[0].log().read_all(class).unwrap();
    assert!(!records.is_empty());
    for record in records {
        let mut ops = before.to_vec();
        ops.extend([
            Corrupt {
                dev: 0,
                class: 0,
                at: record.offset - start + 1,
            },
            Record {
                dev: 0,
                seconds: 11,
            },
        ]);
        sl_hunt::check(&one_device(6144, true, ops));
    }
}

/// The only record a log ever held rots in two bits of its header, before its metadata has named
/// a newest record. The trailer still tells which sequences are lost, but nothing tells the boot
/// and the time, so `last_boot` is `None`. The recorder took the log for a new one and declared no
/// outage. Now it declares one from boot 0, 0 ms, since the log has used a sequence number.
#[test]
fn stor_008_hiddenoutage() {
    use sl_hunt::op::{Edge::*, Op::*};
    let s = one_device(
        65536,
        false,
        vec![
            Connect { dev: 0 },
            Pump { dev: 0 },
            Flush { dev: 0 },
            RotEdge {
                device: 0,
                class: 0,
                part: Header,
                bits: 2,
            },
            Reboot { dev: 0 },
        ],
    );
    sl_hunt::check(&s);
}
