//! Findings of the storage hunter. STOR-001 to STOR-004 are fixed by declare-before-destroy
//! (`findings/README.md` says what that is, and what the residuals are), STOR-005 by holding the
//! backup mark at the first undeclared loss, residual 2 by keeping the declared gaps in metadata,
//! and HARNESS-001 in the harness. Their tests guard against them coming back. The `#[ignore]`d
//! tests are the two findings accepted as they are; see `findings/STOR-*.md`.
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

/// A frame whose payload rots while the device runs is skipped by the upload scan, the
/// server's mark passes it, and the backup trim removes it. No `Gap` is ever written.
#[test]
fn stor_001_prematuretrim() {
    use sl_hunt::op::Op::*;
    let s = one_device(
        65536,
        true,
        vec![
            Record { dev: 0, seconds: 4 },
            // Byte 70 is in the payload of the oldest P0 frame; its header stays sound.
            Corrupt {
                dev: 0,
                class: 0,
                at: 70,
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
            // Fifteen seconds make exactly one P2 frame, sealed and durable.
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
/// it lands in a fresh P0 block that this flush, having sealed P0 first, leaves open.
#[test]
fn stor_003_prematuretrim() {
    use sl_hunt::op::Op::*;
    let s = one_device(
        4096,
        true,
        vec![
            Record {
                dev: 0,
                seconds: 49,
            },
            Flush { dev: 0 },
            Reboot { dev: 0 },
        ],
    );
    sl_hunt::check(&s);
}

/// The same with a power cut: the eviction in the last tick of the `Record` is durable, its gap
/// is in the open P0 block, and the next write fails.
#[test]
fn stor_003_power_cut() {
    use sl_hunt::op::Op::*;
    let s = one_device(
        4096,
        true,
        vec![
            Record {
                dev: 0,
                seconds: 51,
            },
            PowerCut {
                dev: 0,
                after_bytes: 0,
            },
            Record { dev: 0, seconds: 1 },
        ],
    );
    sl_hunt::check(&s);
}

/// The store stays full, so P0 evicts its own oldest frames, and the gap records those frames
/// carried (P1 and P2 evictions) go with them. No fault at all is involved.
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
            // P0 byte 375: the version byte of frame 9..11's header.
            Corrupt {
                dev: 0,
                class: 0,
                at: 423879,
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

/// Seed 319 as shrunk: the restart is a power cut that lets the P1 metadata write land.
#[test]
fn stor_005_power_cut() {
    use sl_hunt::op::Op::*;
    let s = Scenario {
        profile: Profile::Storage,
        devices: 2,
        capacity: 65536,
        zstd: false,
        ops: vec![
            Record {
                dev: 1,
                seconds: 29,
            },
            Corrupt {
                dev: 1,
                class: 0,
                at: 423879,
            },
            Connect { dev: 1 },
            Pump { dev: 1 },
            PowerCut {
                dev: 1,
                after_bytes: 237,
            },
            Backup,
            Pump { dev: 1 },
        ],
    };
    sl_hunt::check(&s);
}

/// The header of the frame that ends at the server's P0 mark rots. At the next Welcome,
/// `lineage` steps over it, takes the hole for a different history, and the device sends a
/// `Resync`: the server raises `Diverged` and starts a new epoch. The oracle allows alerts
/// with `Corrupt`, so this test drives the scenario itself and asks for no `Diverged`.
#[test]
#[ignore = "STOR-006"]
fn stor_006_no_divergence() {
    use sl_hunt::op::Op::*;
    use sl_sim::refserver::Alert;
    let ops = [
        Record {
            dev: 0,
            seconds: 29,
        },
        Connect { dev: 0 },
        Pump { dev: 0 },
        Record { dev: 0, seconds: 5 },
        // P0 byte 1140 is in the header of 27..29, the frame ending at the server's mark (29).
        Corrupt {
            dev: 0,
            class: 0,
            at: 1140,
        },
        Connect { dev: 0 },
        Pump { dev: 0 },
    ];
    let mut d = sl_hunt::driver::Driver::new(1, 65536, false);
    for op in &ops {
        d.apply(op);
    }
    let diverged = d
        .server
        .alerts
        .iter()
        .filter(|a| matches!(a, Alert::Diverged(_)))
        .count();
    assert_eq!(
        diverged, 0,
        "rot at the mark was taken for divergence: {:?}",
        d.server.alerts
    );
}

/// Flash does not heal: a bit that rots stays rotted. `MemStorage::corrupt` toggles, so two
/// `Corrupt` ops on the same byte used to undo each other, and a frame declared lost read again
/// (seed 378). The device now moves a repeat to a byte that has not rotted.
#[test]
fn harness_001_corrupt_heals() {
    use sl_proto::ids::Class;
    let mut d = sl_hunt::device::HuntDevice::new(0, 65536, false);
    d.record(29);
    let held = |d: &sl_hunt::device::HuntDevice| d.log().read_all(Class::P0).unwrap().len();
    let before = held(&d);
    // P0 byte 375: frame 9..11's header. Twice, as two `Corrupt` ops can.
    d.corrupt(Class::P0, 375);
    d.corrupt(Class::P0, 375);
    assert!(
        held(&d) < before,
        "two hits on one byte left the frame readable"
    );
}

/// The same across what reopens or copies the bytes: a reboot, and a clone, which carries the
/// original's rot in its image.
#[test]
fn harness_001_rot_survives_reboot_and_clone() {
    use sl_core::storage::Storage;
    use sl_proto::ids::Class;
    let mut d = sl_hunt::device::HuntDevice::new(0, 65536, false);
    d.record(29);
    // Whether frame 9..11, the one byte 375 is in, reads.
    let reads = |d: &sl_hunt::device::HuntDevice| {
        let frames = d.log().read_all(Class::P0).unwrap();
        frames.iter().any(|f| f.header.first_seq == 9)
    };
    assert!(reads(&d));
    d.corrupt(Class::P0, 375);
    assert!(!reads(&d));
    d.reboot();
    d.corrupt(Class::P0, 375);
    assert!(!reads(&d), "a hit after a reboot healed the frame");
    let mut twin = d.clone_device(1);
    twin.corrupt(Class::P0, 375);
    assert!(!reads(&twin), "a hit on a clone healed the frame");
    // Every byte of a class can rot once and no more: nothing ever reads again.
    let len = d.log().storage().end(Class::P0) - d.log().storage().start(Class::P0);
    for at in 0..2 * len {
        d.corrupt(Class::P0, at);
    }
    assert!(
        d.log().read_all(Class::P0).unwrap().is_empty(),
        "hitting every byte twice left a frame readable"
    );
}

/// A store of 600 bytes, the reserve plus one P0 frame, holds only a declaration carrying every
/// loss of this boot. Its magic byte rots. Eviction cannot see the rotted bytes, and could not
/// free a declaration's worth anyway, so every later declaration is owed in RAM for good.
#[test]
#[ignore = "STOR-007"]
fn stor_007_silentloss() {
    use sl_hunt::op::Op::*;
    let s = one_device(
        600,
        false,
        vec![
            Record { dev: 0, seconds: 6 },
            Corrupt {
                dev: 0,
                class: 0,
                at: 0,
            },
        ],
    );
    sl_hunt::check(&s);
}

/// Residual 2 of declare-before-destroy, `everything` seed 203 shrunk: a P2 block is evicted
/// and declared in a P0 frame (op 26), the device restarts, and that frame rots (the last op).
/// The recorder's summary of declared gaps was RAM only, so the restarted boot could not
/// declare them again and the eviction was left undeclared. The summary is now kept in
/// metadata slots 4 and 5.
#[test]
fn residual_2_declaration_rots_after_a_restart() {
    use sl_hunt::op::Op::*;
    sl_hunt::check(&Scenario {
        profile: Profile::Everything,
        devices: 2,
        capacity: 16384,
        zstd: true,
        ops: vec![
            Record {
                dev: 1,
                seconds: 21,
            },
            Reboot { dev: 1 },
            SetState { dev: 1, state: 2 },
            Record {
                dev: 1,
                seconds: 21,
            },
            Flush { dev: 1 },
            Record {
                dev: 1,
                seconds: 15,
            },
            Record { dev: 1, seconds: 5 },
            PowerCut {
                dev: 1,
                after_bytes: 161,
            },
            Record {
                dev: 1,
                seconds: 19,
            },
            PowerCut {
                dev: 1,
                after_bytes: 370,
            },
            Record {
                dev: 1,
                seconds: 25,
            },
            Record { dev: 1, seconds: 5 },
            Record {
                dev: 1,
                seconds: 10,
            },
            Record {
                dev: 1,
                seconds: 19,
            },
            PowerCut {
                dev: 1,
                after_bytes: 388,
            },
            Flush { dev: 1 },
            Corrupt {
                dev: 1,
                class: 2,
                at: 830445,
            },
            Record { dev: 1, seconds: 8 },
            Record {
                dev: 1,
                seconds: 14,
            },
            PowerCut {
                dev: 1,
                after_bytes: 370,
            },
            Record {
                dev: 1,
                seconds: 24,
            },
            Record { dev: 1, seconds: 3 },
            Record { dev: 1, seconds: 3 },
            Record {
                dev: 1,
                seconds: 11,
            },
            Connect { dev: 1 },
            Pump { dev: 1 },
            Record {
                dev: 1,
                seconds: 13,
            },
            Reboot { dev: 1 },
            PowerCut {
                dev: 1,
                after_bytes: 235,
            },
            Record {
                dev: 1,
                seconds: 21,
            },
            Record {
                dev: 1,
                seconds: 19,
            },
            Record {
                dev: 1,
                seconds: 24,
            },
            Corrupt {
                dev: 1,
                class: 0,
                at: 945478,
            },
        ],
    });
}
